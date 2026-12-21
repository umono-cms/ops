package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeGovulncheck writes a shell script that stands in for govulncheck and
// returns its path.
func fakeGovulncheck(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "govulncheck")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatalf("write fake govulncheck: %v", err)
	}
	return path
}

// fakeGo writes a shell script that stands in for go and returns its path.
func fakeGo(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "go")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatalf("write fake go: %v", err)
	}
	return path
}

// writeGoMod writes a go.mod with content into a temporary directory and
// returns that directory.
func writeGoMod(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(content), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	return dir
}

func TestToolchain(t *testing.T) {
	tests := []struct {
		name  string
		gomod string
		want  string
	}{
		{
			name:  "toolchain line",
			gomod: "module x\n\ngo 1.26.0\n\ntoolchain go1.26.11\n",
			want:  "go1.26.11",
		},
		{
			name:  "toolchain line with comment",
			gomod: "module x\ntoolchain go1.21.2 // pinned\n",
			want:  "go1.21.2",
		},
		{
			name:  "no toolchain line",
			gomod: "module x\n\ngo 1.26.0\n",
			want:  "",
		},
		{
			name:  "commented out toolchain line",
			gomod: "module x\n// toolchain go1.21.2\n",
			want:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Toolchain([]byte(tt.gomod)); got != tt.want {
				t.Errorf("Toolchain() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestScanDirUsesTheToolchainOfTheRef(t *testing.T) {
	dir := writeGoMod(t, "module x\n\ngo 1.21\n\ntoolchain go1.21.2\n")
	fixture, err := filepath.Abs("testdata/affected.json")
	if err != nil {
		t.Fatalf("filepath.Abs() error = %v", err)
	}
	log := filepath.Join(t.TempDir(), "log")

	body := fmt.Sprintf(`echo "$GOTOOLCHAIN" > %q
echo "$*" >> %q
pwd >> %q
cat %q
`, log, log, log, fixture)
	scanner := &Scanner{Govulncheck: fakeGovulncheck(t, body), Toolchain: "go1.26.11"}

	goVersion, vulns, err := scanner.ScanDir(context.Background(), dir)
	if err != nil {
		t.Fatalf("ScanDir() error = %v", err)
	}
	if goVersion != "go1.21.2" {
		t.Errorf("ScanDir() goVersion = %q, want %q", goVersion, "go1.21.2")
	}

	want := []Vuln{
		{ID: "GO-2021-0113", Module: "golang.org/x/text", FixedVersion: "v0.3.7"},
		{ID: "GO-2026-6859", Module: "stdlib", FixedVersion: "v1.26.11"},
	}
	if !slices.Equal(vulns, want) {
		t.Errorf("ScanDir() vulns = %+v, want %+v", vulns, want)
	}

	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks() error = %v", err)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	wantLines := []string{"go1.21.2", "-format json ./...", realDir}
	if !slices.Equal(lines, wantLines) {
		t.Errorf("govulncheck call = %q, want %q", lines, wantLines)
	}
}

func TestScanDirWithoutToolchain(t *testing.T) {
	dir := writeGoMod(t, "module x\n\ngo 1.26.0\n")
	fixture, err := filepath.Abs("testdata/clean.json")
	if err != nil {
		t.Fatalf("filepath.Abs() error = %v", err)
	}
	log := filepath.Join(t.TempDir(), "log")

	body := fmt.Sprintf(`echo "$GOTOOLCHAIN" > %q
cat %q
`, log, fixture)
	scanner := &Scanner{Govulncheck: fakeGovulncheck(t, body), Toolchain: "go1.26.11"}

	goVersion, vulns, err := scanner.ScanDir(context.Background(), dir)
	if err != nil {
		t.Fatalf("ScanDir() error = %v", err)
	}
	if goVersion != "go1.26.11" {
		t.Errorf("ScanDir() goVersion = %q, want %q", goVersion, "go1.26.11")
	}
	if len(vulns) != 0 {
		t.Errorf("ScanDir() vulns = %+v, want none", vulns)
	}

	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	if got := strings.TrimRight(string(data), "\n"); got != "go1.26.11" {
		t.Errorf("GOTOOLCHAIN = %q, want %q", got, "go1.26.11")
	}
}

func TestScanDirFails(t *testing.T) {
	dir := writeGoMod(t, "module x\n\ngo 1.26.0\n\ntoolchain go1.26.11\n")
	scanner := &Scanner{Govulncheck: fakeGovulncheck(t, "echo boom >&2\nexit 1\n")}

	goVersion, _, err := scanner.ScanDir(context.Background(), dir)
	if err == nil {
		t.Fatal("ScanDir() error = nil, want error")
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Errorf("ScanDir() error = %q, want it to contain %q", err.Error(), "boom")
	}
	if goVersion != "go1.26.11" {
		t.Errorf("ScanDir() goVersion = %q, want %q", goVersion, "go1.26.11")
	}
}

func TestScanDirTimeout(t *testing.T) {
	dir := writeGoMod(t, "module x\n\ngo 1.26.0\n\ntoolchain go1.26.11\n")
	scanner := &Scanner{Govulncheck: fakeGovulncheck(t, "sleep 30\n"), Timeout: 200 * time.Millisecond}

	start := time.Now()
	_, _, err := scanner.ScanDir(context.Background(), dir)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("ScanDir() error = nil, want timeout error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ScanDir() error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed >= 5*time.Second {
		t.Fatalf("ScanDir() took %v, want less than 5s", elapsed)
	}
}

func TestScanDirWithoutGoMod(t *testing.T) {
	dir := t.TempDir()
	scanner := &Scanner{Govulncheck: fakeGovulncheck(t, "exit 0\n")}

	_, _, err := scanner.ScanDir(context.Background(), dir)
	if err == nil {
		t.Fatal("ScanDir() error = nil, want error")
	}
}

func TestModulesDir(t *testing.T) {
	dir := t.TempDir()
	fixture, err := filepath.Abs("testdata/modules.json")
	if err != nil {
		t.Fatalf("filepath.Abs() error = %v", err)
	}
	log := filepath.Join(t.TempDir(), "log")

	body := fmt.Sprintf(`echo "$GOTOOLCHAIN $*" > %q
cat %q
`, log, fixture)
	scanner := &Scanner{Go: fakeGo(t, body)}

	modules, err := scanner.ModulesDir(context.Background(), dir, "go1.26.11")
	if err != nil {
		t.Fatalf("ModulesDir() error = %v", err)
	}
	if len(modules) != 3 {
		t.Fatalf("ModulesDir() modules = %+v, want 3 modules", modules)
	}

	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	want := "go1.26.11 list -m -u -json -mod=readonly all"
	if got := strings.TrimRight(string(data), "\n"); got != want {
		t.Errorf("go list call = %q, want %q", got, want)
	}
}

func TestModulesDirFails(t *testing.T) {
	dir := t.TempDir()
	scanner := &Scanner{Go: fakeGo(t, "echo boom >&2\nexit 1\n")}

	_, err := scanner.ModulesDir(context.Background(), dir, "go1.26.11")
	if err == nil {
		t.Fatal("ModulesDir() error = nil, want error")
	}
	if !strings.Contains(err.Error(), "go list") {
		t.Errorf("ModulesDir() error = %q, want it to contain %q", err.Error(), "go list")
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Errorf("ModulesDir() error = %q, want it to contain %q", err.Error(), "boom")
	}
}
