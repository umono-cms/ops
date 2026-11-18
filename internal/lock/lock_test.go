package lock

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireWaits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")

	release1, err := Acquire(path)
	if err != nil {
		t.Fatalf("Acquire() error = %v", err)
	}

	locked := make(chan struct{}, 1)
	go func() {
		release2, err := Acquire(path)
		if err != nil {
			t.Errorf("Acquire() error = %v", err)
			return
		}
		locked <- struct{}{}
		if err := release2(); err != nil {
			t.Errorf("release() error = %v", err)
		}
	}()

	select {
	case <-locked:
		t.Fatal("Acquire() took the lock while another run held it")
	case <-time.After(200 * time.Millisecond):
	}

	if err := release1(); err != nil {
		t.Fatalf("release() error = %v", err)
	}

	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		t.Fatal("Acquire() did not take the lock after it was released")
	}
}

func TestAcquireCreatesTheFileWithMode600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")

	release, err := Acquire(path)
	if err != nil {
		t.Fatalf("Acquire() error = %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("os.Stat() error = %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("mode = %v, want %v", got, os.FileMode(0o600))
	}

	if err := release(); err != nil {
		t.Errorf("release() error = %v", err)
	}
}

func TestAcquireInAMissingDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "lock")

	release, err := Acquire(path)
	if err == nil {
		release()
		t.Fatal("Acquire() error = nil, want error")
	}
}
