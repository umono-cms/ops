// Package lock makes sure that only one run of ops works at a time.
package lock

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// Acquire takes the lock of the file at path, creating the file with mode
// 600 when it is missing. When another run holds the lock, Acquire waits
// until it is released, so a run started by hand while the timer's run
// works starts after it. The lock is released by release, and also by the
// kernel when the process ends.
func Acquire(path string) (release func() error, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", path, err)
	}

	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EINTR) {
			f.Close()
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
	}

	return func() error {
		unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		closeErr := f.Close()
		if unlockErr != nil {
			return unlockErr
		}
		return closeErr
	}, nil
}
