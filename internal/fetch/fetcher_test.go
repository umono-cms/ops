package fetch

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func run(t *testing.T, dir string, args ...string) string {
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

func commitFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create file directory: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	run(t, dir, "add", "-A")
	run(t, dir, "commit", "--quiet", "-m", name)
	return run(t, dir, "rev-parse", "HEAD")
}

func TestGitTimeout(t *testing.T) {
	script := filepath.Join(t.TempDir(), "git")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	f := Fetcher{
		Root:    t.TempDir(),
		Timeout: 200 * time.Millisecond,
		Git:     script,
	}

	start := time.Now()
	_, err := f.git(context.Background(), nil, "version")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("git() error = nil, want timeout error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("git() error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed >= 5*time.Second {
		t.Fatalf("git() took %v, want less than 5s", elapsed)
	}
}

func TestFetch(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	src := t.TempDir()
	run(t, src, "init", "--quiet", "-b", "main")
	first := commitFile(t, src, "a.txt", "a")
	run(t, src, "tag", "v0.9.9")
	run(t, src, "tag", "-a", "v0.9.10", "-m", "release")
	main := commitFile(t, src, "b.txt", "b")

	root := t.TempDir()
	fetcher := Fetcher{Root: root, Timeout: 30 * time.Second}
	refs, err := fetcher.Fetch(context.Background(), Repo{Name: "repo", URL: src})
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}

	want := []Ref{
		{Name: "main", Commit: main, Dir: filepath.Join(root, "refs", "repo", "main")},
		{Name: "v0.9.10", Commit: first, Dir: filepath.Join(root, "refs", "repo", "v0.9.10")},
	}
	if len(refs) != len(want) {
		t.Fatalf("Fetch() returned %d refs, want %d: %#v", len(refs), len(want), refs)
	}
	for i, wantRef := range want {
		if refs[i] != wantRef {
			t.Errorf("Fetch() ref %d = %#v, want %#v", i, refs[i], wantRef)
		}
	}

	for _, name := range []string{"a.txt", "b.txt"} {
		if _, err := os.Stat(filepath.Join(want[0].Dir, name)); err != nil {
			t.Errorf("main checkout %s: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(want[1].Dir, "a.txt")); err != nil {
		t.Errorf("tag checkout a.txt: %v", err)
	}
	if _, err := os.Stat(filepath.Join(want[1].Dir, "b.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("tag checkout b.txt error = %v, want not exist", err)
	}
}

func TestFetchWithoutTags(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	src := t.TempDir()
	run(t, src, "init", "--quiet", "-b", "main")
	main := commitFile(t, src, "a.txt", "a")

	root := t.TempDir()
	fetcher := Fetcher{Root: root, Timeout: 30 * time.Second}
	refs, err := fetcher.Fetch(context.Background(), Repo{Name: "repo", URL: src})
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}

	want := []Ref{
		{Name: "main", Commit: main, Dir: filepath.Join(root, "refs", "repo", "main")},
	}
	if len(refs) != len(want) {
		t.Fatalf("Fetch() returned %d refs, want %d: %#v", len(refs), len(want), refs)
	}
	for i, wantRef := range want {
		if refs[i].Name != wantRef.Name {
			t.Errorf("Fetch() ref %d name = %q, want %q", i, refs[i].Name, wantRef.Name)
		}
		if refs[i].Commit != wantRef.Commit {
			t.Errorf("Fetch() ref %d commit = %q, want %q", i, refs[i].Commit, wantRef.Commit)
		}
		if refs[i].Dir != wantRef.Dir {
			t.Errorf("Fetch() ref %d dir = %q, want %q", i, refs[i].Dir, wantRef.Dir)
		}
	}
}

func TestFetchAllContinuesAfterAFailure(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	src := t.TempDir()
	run(t, src, "init", "--quiet", "-b", "main")
	commit := commitFile(t, src, "a.txt", "a")

	root := t.TempDir()
	fetcher := Fetcher{Root: root, Timeout: 30 * time.Second}

	repos := []Repo{
		{Name: "missing", URL: filepath.Join(t.TempDir(), "does-not-exist")},
		{Name: "good", URL: src},
	}
	results := fetcher.FetchAll(context.Background(), repos)

	if len(results) != 2 {
		t.Fatalf("FetchAll() returned %d results, want 2: %#v", len(results), results)
	}

	if results[0].Repo.Name != "missing" {
		t.Errorf("FetchAll() result 0 repo = %q, want %q", results[0].Repo.Name, "missing")
	}
	if results[0].Err == nil {
		t.Error("FetchAll() result 0 error = nil, want error")
	}
	if len(results[0].Refs) != 0 {
		t.Errorf("FetchAll() result 0 refs = %#v, want none", results[0].Refs)
	}

	if results[1].Repo.Name != "good" {
		t.Errorf("FetchAll() result 1 repo = %q, want %q", results[1].Repo.Name, "good")
	}
	if results[1].Err != nil {
		t.Errorf("FetchAll() result 1 error = %v, want nil", results[1].Err)
	}
	if len(results[1].Refs) != 1 {
		t.Fatalf("FetchAll() result 1 refs = %#v, want 1 ref", results[1].Refs)
	}
	if results[1].Refs[0].Name != "main" {
		t.Errorf("FetchAll() result 1 ref name = %q, want %q", results[1].Refs[0].Name, "main")
	}
	if results[1].Refs[0].Commit != commit {
		t.Errorf("FetchAll() result 1 ref commit = %q, want %q", results[1].Refs[0].Commit, commit)
	}

	if _, err := os.Stat(filepath.Join(root, "git", "missing.git")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing.git error = %v, want not exist", err)
	}
}

func TestFetchFollowsTheRemote(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	src := t.TempDir()
	run(t, src, "init", "--quiet", "-b", "main")
	old := commitFile(t, src, "a.txt", "a")
	run(t, src, "tag", "v0.9.9")
	moved := commitFile(t, src, "b.txt", "b")
	if old == moved {
		t.Fatal("old and moved commits are equal, want different commits")
	}
	run(t, src, "tag", "v0.9.10")

	root := t.TempDir()
	fetcher := Fetcher{Root: root, Timeout: 30 * time.Second}
	repo := Repo{Name: "repo", URL: src}
	if _, err := fetcher.Fetch(context.Background(), repo); err != nil {
		t.Fatalf("first Fetch() error = %v", err)
	}

	mainDir := filepath.Join(root, "refs", "repo", "main")
	if err := os.WriteFile(filepath.Join(mainDir, "stale.txt"), []byte("stale"), 0o644); err != nil {
		t.Fatalf("write stale file: %v", err)
	}

	run(t, src, "tag", "-d", "v0.9.10")
	run(t, src, "tag", "-f", "v0.9.9", moved)
	run(t, src, "rm", "--quiet", "a.txt")
	run(t, src, "commit", "--quiet", "-m", "remove")
	main := run(t, src, "rev-parse", "HEAD")

	refs, err := fetcher.Fetch(context.Background(), repo)
	if err != nil {
		t.Fatalf("second Fetch() error = %v", err)
	}

	want := []Ref{
		{Name: "main", Commit: main, Dir: mainDir},
		{Name: "v0.9.9", Commit: moved, Dir: filepath.Join(root, "refs", "repo", "v0.9.9")},
	}
	if len(refs) != len(want) {
		t.Fatalf("second Fetch() returned %d refs, want %d: %#v", len(refs), len(want), refs)
	}
	for i, wantRef := range want {
		if refs[i].Name != wantRef.Name {
			t.Errorf("second Fetch() ref %d name = %q, want %q", i, refs[i].Name, wantRef.Name)
		}
		if refs[i].Commit != wantRef.Commit {
			t.Errorf("second Fetch() ref %d commit = %q, want %q", i, refs[i].Commit, wantRef.Commit)
		}
		if refs[i].Dir != wantRef.Dir {
			t.Errorf("second Fetch() ref %d dir = %q, want %q", i, refs[i].Dir, wantRef.Dir)
		}
	}

	if _, err := os.Stat(filepath.Join(mainDir, "b.txt")); err != nil {
		t.Errorf("main checkout b.txt: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mainDir, "a.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("main checkout a.txt error = %v, want not exist", err)
	}
	if _, err := os.Stat(filepath.Join(mainDir, "stale.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("main checkout stale.txt error = %v, want not exist", err)
	}
	if _, err := os.Stat(filepath.Join(root, "refs", "repo", "v0.9.10")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("v0.9.10 checkout error = %v, want not exist", err)
	}
	tagDir := filepath.Join(root, "refs", "repo", "v0.9.9")
	for _, name := range []string{"a.txt", "b.txt"} {
		if _, err := os.Stat(filepath.Join(tagDir, name)); err != nil {
			t.Errorf("tag checkout %s: %v", name, err)
		}
	}
}

// TestFetchUsesTheAddressOfTheRepo checks that an existing clone is fetched
// from the URL of the repo, not from the URL it was cloned from.
func TestFetchUsesTheAddressOfTheRepo(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	oldSrc := t.TempDir()
	run(t, oldSrc, "init", "--quiet", "-b", "main")
	commitFile(t, oldSrc, "a.txt", "a")

	root := t.TempDir()
	fetcher := Fetcher{Root: root, Timeout: 30 * time.Second}
	if _, err := fetcher.Fetch(context.Background(), Repo{Name: "repo", URL: oldSrc}); err != nil {
		t.Fatalf("first Fetch() error = %v", err)
	}

	newSrc := filepath.Join(t.TempDir(), "new")
	run(t, oldSrc, "clone", "--quiet", oldSrc, newSrc)
	main := commitFile(t, newSrc, "b.txt", "b")
	run(t, newSrc, "tag", "v0.1.0")

	if err := os.RemoveAll(oldSrc); err != nil {
		t.Fatalf("remove old source: %v", err)
	}

	refs, err := fetcher.Fetch(context.Background(), Repo{Name: "repo", URL: newSrc})
	if err != nil {
		t.Fatalf("second Fetch() error = %v", err)
	}

	want := []Ref{
		{Name: "main", Commit: main},
		{Name: "v0.1.0", Commit: main},
	}
	if len(refs) != len(want) {
		t.Fatalf("second Fetch() returned %d refs, want %d: %#v", len(refs), len(want), refs)
	}
	for i, wantRef := range want {
		if refs[i].Name != wantRef.Name {
			t.Errorf("second Fetch() ref %d name = %q, want %q", i, refs[i].Name, wantRef.Name)
		}
		if refs[i].Commit != wantRef.Commit {
			t.Errorf("second Fetch() ref %d commit = %q, want %q", i, refs[i].Commit, wantRef.Commit)
		}
	}
}
