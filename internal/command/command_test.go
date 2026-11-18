package command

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

func TestRunTimeout(t *testing.T) {
	script := filepath.Join(t.TempDir(), "sleepy")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	start := time.Now()
	_, err := Run(context.Background(), 200*time.Millisecond, "", nil, script)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Run() error = nil, want timeout error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed >= 5*time.Second {
		t.Fatalf("Run() took %v, want less than 5s", elapsed)
	}
}

func TestRunOutputAndEnv(t *testing.T) {
	dir := t.TempDir()
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("eval symlinks: %v", err)
	}

	out, err := Run(context.Background(), 0, dir, []string{"OPS_TEST=value"}, "/bin/sh", "-c", "pwd; echo $OPS_TEST")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	want := realDir + "\nvalue\n"
	if string(out) != want {
		t.Fatalf("Run() output = %q, want %q", string(out), want)
	}
}

func TestRunError(t *testing.T) {
	_, err := Run(context.Background(), 0, "", nil, "/bin/sh", "-c", "echo broken >&2; exit 3")
	if err == nil {
		t.Fatal("Run() error = nil, want error")
	}
	if !strings.Contains(err.Error(), "broken") {
		t.Fatalf("Run() error = %q, want it to contain %q", err.Error(), "broken")
	}

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("Run() error = %v, want *exec.ExitError", err)
	}
	if exitErr.ExitCode() != 3 {
		t.Fatalf("Run() exit code = %d, want 3", exitErr.ExitCode())
	}
}
