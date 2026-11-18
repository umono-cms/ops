package fetch

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// Fetcher keeps a bare clone of each repository under Root/git/<name>.git
// and checks out its refs under Root/refs/<name>/<ref>.
type Fetcher struct {
	Root    string
	Timeout time.Duration // limit for each git command; no limit when zero
	Git     string        // git binary; "git" when empty
}

// git runs git with args and returns its trimmed standard output.
// extraEnv entries are added to the environment.
func (f *Fetcher) git(ctx context.Context, extraEnv []string, args ...string) (string, error) {
	if f.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, f.Timeout)
		defer cancel()
	}

	gitBinary := f.Git
	if gitBinary == "" {
		gitBinary = "git"
	}

	cmd := exec.CommandContext(ctx, gitBinary, args...)
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_SSH_COMMAND=ssh -o BatchMode=yes",
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = time.Second

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}

	return strings.TrimSpace(stdout.String()), nil
}
