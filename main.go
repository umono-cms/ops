// Command ops runs Umono's scheduled infrastructure jobs on the VPS.
//
// Usage:
//
//	ops run      scan and send one e-mail with the new vulnerabilities, the new fixed versions, the new deprecated modules and retracted versions, the new Go versions near or past the end of the support, the new Alpine branches near or past the end of the support, what failed and, when it is due, the weekly summary
//	ops summary  scan and send the summary now; the time of the weekly summary does not change
package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/umono-cms/ops/internal/alpine"
	"github.com/umono-cms/ops/internal/fetch"
	"github.com/umono-cms/ops/internal/gosupport"
	"github.com/umono-cms/ops/internal/lock"
	"github.com/umono-cms/ops/internal/mail"
	"github.com/umono-cms/ops/internal/notify"
	runner "github.com/umono-cms/ops/internal/run"
	"github.com/umono-cms/ops/internal/scan"
)

// goMod is ops's own go.mod. Its toolchain line is the Go of the refs whose
// go.mod has no toolchain line. runtime.Version is not used: it is the Go
// that built the binary and can carry a suffix such as -X:nodwarf5.
//
//go:embed go.mod
var goMod []byte

// The limits of the external commands. The TimeoutStartSec of
// systemd/ops.service is above all of them together (see main_test.go).
const (
	gitTimeout         = 2 * time.Minute  // each git command
	govulncheckTimeout = 10 * time.Minute // each ref
	goListTimeout      = 2 * time.Minute  // each go list run
	goDevTimeout       = time.Minute      // the request for the supported Go versions
	alpineTimeout      = time.Minute      // the request for the Alpine branches
	smtpTimeout        = time.Minute      // each e-mail
)

const usage = "usage: ops run | ops summary\n"

func main() { os.Exit(realMain(os.Args[1:], os.Stderr)) }

// realMain runs the subcommand in args and returns the exit code: 0 when
// everything worked, 1 on any error, 2 on a wrong usage. Errors go to
// stderr, which systemd writes to the journal.
func realMain(args []string, stderr io.Writer) int {
	if len(args) != 1 || (args[0] != "run" && args[0] != "summary") {
		fmt.Fprint(stderr, usage)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	if err := runJob(ctx, args[0]); err != nil {
		fmt.Fprintf(stderr, "ops: %v\n", err)
		return 1
	}

	return 0
}

// runJob runs the subcommand command and returns the first error it meets.
// The errors are written to the journal by realMain, not by e-mail: without
// the SMTP settings no e-mail can be sent at all.
func runJob(ctx context.Context, command string) error {
	toolchain := scan.Toolchain(goMod)
	if toolchain == "" {
		return errors.New("the embedded go.mod has no toolchain line")
	}

	statePath, err := notify.DefaultPath()
	if err != nil {
		return err
	}

	stateDir := filepath.Dir(statePath)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}

	// The lock is taken before anything else: only one run of ops works at
	// a time, the run of the timer and the one started by hand.
	release, err := lock.Acquire(filepath.Join(stateDir, "lock"))
	if err != nil {
		return err
	}
	defer release()

	configPath, err := mail.DefaultConfigPath()
	if err != nil {
		return err
	}

	config, err := mail.LoadConfig(configPath)
	if err != nil {
		return err
	}

	passwordPath, err := mail.DefaultPasswordPath()
	if err != nil {
		return err
	}

	password, err := mail.ReadPassword(passwordPath)
	if err != nil {
		return err
	}

	root, err := fetch.DefaultRoot()
	if err != nil {
		return err
	}

	fetcher := &fetch.Fetcher{Root: root, Timeout: gitTimeout}
	scanner := &scan.Scanner{Toolchain: toolchain, Timeout: govulncheckTimeout, ListTimeout: goListTimeout}
	sender := mail.Sender{Config: config, Password: password, Timeout: smtpTimeout}
	client := &http.Client{Timeout: goDevTimeout}
	alpineClient := &http.Client{Timeout: alpineTimeout}

	r := runner.Runner{
		StatePath: statePath,
		Scan: func(ctx context.Context) []scan.Record {
			return scanner.Scan(ctx, fetcher.FetchAll(ctx, fetch.Repos))
		},
		Supported: func(ctx context.Context) ([]string, error) {
			return gosupport.Fetch(ctx, client, gosupport.URL)
		},
		Branches: func(ctx context.Context) ([]alpine.Branch, error) {
			return alpine.Fetch(ctx, alpineClient, alpine.URL)
		},
		Send: sender.Send,
		Now:  time.Now,
	}

	if command == "run" {
		return r.Run(ctx)
	}

	return r.Summary(ctx)
}
