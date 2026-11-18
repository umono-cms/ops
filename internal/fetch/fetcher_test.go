package fetch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
