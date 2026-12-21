package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umono-cms/ops/internal/fetch"
	"github.com/umono-cms/ops/internal/scan"
)

func TestEmbeddedGoModHasAToolchain(t *testing.T) {
	toolchain := scan.Toolchain(goMod)
	if toolchain == "" {
		t.Fatal("scan.Toolchain(goMod) is empty, want the toolchain of the embedded go.mod")
	}

	if !strings.HasPrefix(toolchain, "go1.") {
		t.Errorf("scan.Toolchain(goMod) = %q, want a version that starts with %q", toolchain, "go1.")
	}
}

func TestUsage(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "no arguments", args: nil},
		{name: "unknown subcommand", args: []string{"scan"}},
		{name: "too many arguments", args: []string{"run", "extra"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var buf bytes.Buffer

			if code := realMain(test.args, &buf); code != 2 {
				t.Errorf("realMain(%q) = %d, want 2", test.args, code)
			}

			if !strings.Contains(buf.String(), "usage: ops run | ops summary") {
				t.Errorf("realMain(%q) wrote %q, want the usage", test.args, buf.String())
			}
		})
	}
}

func TestServiceTimeoutIsAboveTheCommandTimeouts(t *testing.T) {
	lines := unitLines(t, "systemd/ops.service")

	var timeout time.Duration
	found := false
	for _, line := range lines {
		value, ok := strings.CutPrefix(line, "TimeoutStartSec=")
		if !ok {
			continue
		}

		parsed, err := time.ParseDuration(value)
		if err != nil {
			t.Fatalf("parse the timeout %q of systemd/ops.service: %v", value, err)
		}

		timeout = parsed
		found = true
	}

	if !found {
		t.Fatal("systemd/ops.service has no TimeoutStartSec line")
	}

	// Per repository at most six git commands (clone or fetch, for-each-ref,
	// and rev-parse and checkout for main and the release tag), two refs to
	// scan, each with a govulncheck and a go list run, one request for the
	// supported Go versions and one for the Alpine branches per run and room
	// for 20 e-mails.
	worst := time.Duration(len(fetch.Repos))*(6*gitTimeout+2*govulncheckTimeout+2*goListTimeout) + goDevTimeout + alpineTimeout + 20*smtpTimeout

	if timeout <= worst {
		t.Errorf("the TimeoutStartSec of systemd/ops.service = %v, want more than %v", timeout, worst)
	}
}

func TestUnits(t *testing.T) {
	service := unitLines(t, "systemd/ops.service")
	for _, want := range []string{"Type=oneshot", "ExecStart=%h/go/bin/ops run"} {
		if !slices.Contains(service, want) {
			t.Errorf("systemd/ops.service has no line %q", want)
		}
	}

	if !hasLineWithPrefix(service, "Environment=PATH=") {
		t.Errorf("systemd/ops.service has no line that starts with %q", "Environment=PATH=")
	}

	timer := unitLines(t, "systemd/ops.timer")
	for _, want := range []string{"OnCalendar=*-*-* 00/6:00:00", "Persistent=true", "WantedBy=timers.target"} {
		if !slices.Contains(timer, want) {
			t.Errorf("systemd/ops.timer has no line %q", want)
		}
	}
}

// unitLines returns the lines of the unit file at path, trimmed.
func unitLines(t *testing.T, path string) []string {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSpace(line)
	}

	return lines
}

// hasLineWithPrefix reports whether lines has a line that starts with prefix.
func hasLineWithPrefix(lines []string, prefix string) bool {
	for _, line := range lines {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}

	return false
}
