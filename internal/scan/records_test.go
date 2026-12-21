package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umono-cms/ops/internal/fetch"
)

// gitRun runs git with args in dir and returns its trimmed output.
func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return strings.TrimSpace(string(output))
}

// commitGoMod writes a go.mod with content into dir, commits it and returns
// the commit hash.
func commitGoMod(t *testing.T, dir, content string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(content), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "--quiet", "-m", "go.mod")
	return gitRun(t, dir, "rev-parse", "HEAD")
}

func TestScan(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_NAME", "test")
	t.Setenv("GIT_AUTHOR_EMAIL", "test@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "test")
	t.Setenv("GIT_COMMITTER_EMAIL", "test@example.com")

	ctx := context.Background()

	goodDir := t.TempDir()
	gitRun(t, goodDir, "init", "--quiet", "-b", "main")
	released := commitGoMod(t, goodDir, "module good\n\ngo 1.21\n")
	gitRun(t, goodDir, "tag", "v0.1.0")
	latest := commitGoMod(t, goodDir, "module good\n\ngo 1.21\n\ntoolchain go1.21.2\n")

	brokenDir := t.TempDir()
	gitRun(t, brokenDir, "init", "--quiet", "-b", "main")
	brokenMain := commitGoMod(t, brokenDir, "module broken\n\ngo 1.26.0\n")

	fetcher := fetch.Fetcher{Root: t.TempDir(), Timeout: 30 * time.Second}
	results := fetcher.FetchAll(ctx, []fetch.Repo{
		{Name: "good", URL: goodDir},
		{Name: "broken", URL: brokenDir},
	})
	if len(results) != 2 {
		t.Fatalf("FetchAll() returned %d results, want 2: %#v", len(results), results)
	}
	if results[0].Err != nil {
		t.Fatalf("FetchAll() result 0 error = %v, want nil", results[0].Err)
	}
	if results[1].Err != nil {
		t.Fatalf("FetchAll() result 1 error = %v, want nil", results[1].Err)
	}

	results = []fetch.Result{
		results[0],
		{Repo: fetch.Repo{Name: "missing"}, Err: errors.New("unreachable")},
		results[1],
	}

	fixture, err := filepath.Abs("testdata/affected.json")
	if err != nil {
		t.Fatalf("filepath.Abs() error = %v", err)
	}
	body := fmt.Sprintf(`case "$PWD" in */broken/*) echo boom >&2; exit 1;; esac
cat %q
`, fixture)
	scanner := Scanner{Govulncheck: fakeGovulncheck(t, body), Toolchain: "go1.26.11", Timeout: 10 * time.Second}

	modulesFixture, err := filepath.Abs("testdata/modules.json")
	if err != nil {
		t.Fatalf("filepath.Abs() error = %v", err)
	}
	goBody := fmt.Sprintf(`case "$PWD" in */good/v0.1.0) echo "lookup failed" >&2; exit 1;; esac
cat %q
`, modulesFixture)
	scanner.Go = fakeGo(t, goBody)

	records := scanner.Scan(ctx, results)
	if len(records) != 4 {
		t.Fatalf("Scan() returned %d records, want 4: %#v", len(records), records)
	}

	affected := []Vuln{
		{ID: "GO-2021-0113", Module: "golang.org/x/text", FixedVersion: "v0.3.7"},
		{ID: "GO-2026-6859", Module: "stdlib", FixedVersion: "v1.26.11"},
	}
	want := []struct {
		repo      string
		ref       string
		commit    string
		goVersion string
		toolchain string
		vulns     []Vuln
		errText   string
	}{
		{repo: "good", ref: "main", commit: latest, goVersion: "go1.21.2", toolchain: "go1.21.2", vulns: affected},
		{repo: "good", ref: "v0.1.0", commit: released, goVersion: "go1.26.11", toolchain: "", vulns: affected},
		{repo: "missing", errText: "unreachable"},
		{repo: "broken", ref: "main", commit: brokenMain, goVersion: "go1.26.11", toolchain: "", errText: "boom"},
	}

	for i, w := range want {
		got := records[i]
		if got.Repo != w.repo {
			t.Errorf("Scan() record %d repo = %q, want %q", i, got.Repo, w.repo)
		}
		if got.Ref != w.ref {
			t.Errorf("Scan() record %d ref = %q, want %q", i, got.Ref, w.ref)
		}
		if got.Commit != w.commit {
			t.Errorf("Scan() record %d commit = %q, want %q", i, got.Commit, w.commit)
		}
		if got.GoVersion != w.goVersion {
			t.Errorf("Scan() record %d goVersion = %q, want %q", i, got.GoVersion, w.goVersion)
		}
		if got.Toolchain != w.toolchain {
			t.Errorf("Scan() record %d toolchain = %q, want %q", i, got.Toolchain, w.toolchain)
		}
		if !slices.Equal(got.Vulns, w.vulns) {
			t.Errorf("Scan() record %d vulns = %+v, want %+v", i, got.Vulns, w.vulns)
		}
		if w.errText == "" {
			if got.Err != nil {
				t.Errorf("Scan() record %d error = %v, want nil", i, got.Err)
			}
			continue
		}
		if got.Err == nil {
			t.Errorf("Scan() record %d error = nil, want an error containing %q", i, w.errText)
			continue
		}
		if !strings.Contains(got.Err.Error(), w.errText) {
			t.Errorf("Scan() record %d error = %q, want it to contain %q", i, got.Err.Error(), w.errText)
		}
	}

	if got := records[0].Modules; len(got) != 3 {
		t.Errorf("Scan() record 0 modules = %+v, want 3 modules", got)
	}
	if err := records[0].ModulesErr; err != nil {
		t.Errorf("Scan() record 0 modules error = %v, want nil", err)
	}
	if got := records[1].Modules; len(got) != 0 {
		t.Errorf("Scan() record 1 modules = %+v, want none", got)
	}
	if err := records[1].ModulesErr; err == nil {
		t.Error("Scan() record 1 modules error = nil, want an error")
	} else if !strings.Contains(err.Error(), "lookup failed") {
		t.Errorf("Scan() record 1 modules error = %q, want it to contain %q", err.Error(), "lookup failed")
	}
	for _, i := range []int{2, 3} {
		if got := records[i].Modules; len(got) != 0 {
			t.Errorf("Scan() record %d modules = %+v, want none", i, got)
		}
		if err := records[i].ModulesErr; err != nil {
			t.Errorf("Scan() record %d modules error = %v, want nil", i, err)
		}
	}
}

// writeDockerfile writes a Dockerfile with content into dir and commits it.
func writeDockerfile(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(content), 0o644); err != nil {
		t.Fatalf("write Dockerfile: %v", err)
	}
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "--quiet", "-m", "Dockerfile")
}

func TestScanDockerfile(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_NAME", "test")
	t.Setenv("GIT_AUTHOR_EMAIL", "test@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "test")
	t.Setenv("GIT_COMMITTER_EMAIL", "test@example.com")

	ctx := context.Background()

	// umono has a Dockerfile on its main branch, but not on its v0.1.0 tag.
	umonoDir := t.TempDir()
	gitRun(t, umonoDir, "init", "--quiet", "-b", "main")
	commitGoMod(t, umonoDir, "module umono\n\ngo 1.21\n")
	gitRun(t, umonoDir, "tag", "v0.1.0")
	writeDockerfile(t, umonoDir, "FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e\n")

	// docker has a Dockerfile on its main branch, but it is not an Alpine one.
	dockerDir := t.TempDir()
	gitRun(t, dockerDir, "init", "--quiet", "-b", "main")
	commitGoMod(t, dockerDir, "module docker\n\ngo 1.21\n")
	writeDockerfile(t, dockerDir, "FROM debian:12\n")

	// other has a Dockerfile on its main branch, but it is not checked.
	otherDir := t.TempDir()
	gitRun(t, otherDir, "init", "--quiet", "-b", "main")
	commitGoMod(t, otherDir, "module other\n\ngo 1.21\n")
	writeDockerfile(t, otherDir, "FROM debian:12\n")

	fetcher := fetch.Fetcher{Root: t.TempDir(), Timeout: 30 * time.Second}
	results := fetcher.FetchAll(ctx, []fetch.Repo{
		{Name: "umono", URL: umonoDir, Dockerfile: true},
		{Name: "docker", URL: dockerDir, Dockerfile: true},
		{Name: "other", URL: otherDir, Dockerfile: false},
	})
	for i, result := range results {
		if result.Err != nil {
			t.Fatalf("FetchAll() result %d error = %v, want nil", i, result.Err)
		}
	}

	fixture, err := filepath.Abs("testdata/affected.json")
	if err != nil {
		t.Fatalf("filepath.Abs() error = %v", err)
	}
	scanner := Scanner{Govulncheck: fakeGovulncheck(t, fmt.Sprintf("cat %q\n", fixture)), Toolchain: "go1.26.11", Timeout: 10 * time.Second}

	modulesFixture, err := filepath.Abs("testdata/modules.json")
	if err != nil {
		t.Fatalf("filepath.Abs() error = %v", err)
	}
	scanner.Go = fakeGo(t, fmt.Sprintf("cat %q\n", modulesFixture))

	records := scanner.Scan(ctx, results)
	if len(records) != 4 {
		t.Fatalf("Scan() returned %d records, want 4: %#v", len(records), records)
	}

	want := []struct {
		repo     string
		ref      string
		alpine   string
		alpineTo string // a text the Alpine error must contain; "" when there is no error
	}{
		{repo: "umono", ref: "main", alpine: "3.25"},
		{repo: "umono", ref: "v0.1.0"},
		{repo: "docker", ref: "main", alpineTo: "not an Alpine branch"},
		{repo: "other", ref: "main"},
	}

	for i, w := range want {
		got := records[i]
		if got.Repo != w.repo {
			t.Errorf("Scan() record %d repo = %q, want %q", i, got.Repo, w.repo)
		}
		if got.Ref != w.ref {
			t.Errorf("Scan() record %d ref = %q, want %q", i, got.Ref, w.ref)
		}
		if got.Alpine != w.alpine {
			t.Errorf("Scan() record %d alpine = %q, want %q", i, got.Alpine, w.alpine)
		}
		if w.alpineTo == "" {
			if got.AlpineErr != nil {
				t.Errorf("Scan() record %d alpine error = %v, want nil", i, got.AlpineErr)
			}
			continue
		}
		if got.AlpineErr == nil {
			t.Errorf("Scan() record %d alpine error = nil, want an error containing %q", i, w.alpineTo)
			continue
		}
		if !strings.Contains(got.AlpineErr.Error(), w.alpineTo) {
			t.Errorf("Scan() record %d alpine error = %q, want it to contain %q", i, got.AlpineErr.Error(), w.alpineTo)
		}
	}

	if err := records[2].Err; err != nil {
		t.Errorf("Scan() record 2 error = %v, want nil", err)
	}
}
