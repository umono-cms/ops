package mail

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/umono-cms/ops/internal/notify"
	"github.com/umono-cms/ops/internal/scan"
)

func TestRunMessageEverySection(t *testing.T) {
	report := Report{
		Notifications: []notify.Notification{
			{
				ID:  "GO-2023-2102",
				New: true,
				Affected: []notify.Affected{
					{Repo: "umono", Ref: "main", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
					{Repo: "umono", Ref: "main", Module: "stdlib"},
				},
			},
			{
				ID:       "GO-2022-0646",
				NewFixes: []string{"github.com/aws/aws-sdk-go"},
				Affected: []notify.Affected{
					{Repo: "cli", Ref: "v0.3.0", Module: "github.com/aws/aws-sdk-go", FixedVersion: "v1.56.0"},
				},
			},
		},
		Records: []scan.Record{
			{
				Repo: "umono",
				Ref:  "main",
				Vulns: []scan.Vuln{
					{ID: "GO-2023-2102", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
					{ID: "GO-2023-2102", Module: "stdlib"},
				},
			},
			{
				Repo: "cli",
				Ref:  "v0.3.0",
				Vulns: []scan.Vuln{
					{ID: "GO-2022-0646", Module: "github.com/aws/aws-sdk-go", FixedVersion: "v1.56.0"},
					{ID: "GO-2026-6859", Module: "stdlib", FixedVersion: "v1.26.11"},
				},
			},
			{Repo: "registry", Err: errors.New("git fetch: exit status 128")},
		},
		Errors:  []error{errors.New("save the state: disk full")},
		Summary: true,
		Scanned: time.Date(2026, 11, 18, 9, 0, 0, 0, time.FixedZone("TRT", 3*60*60)),
	}

	want := Message{
		Subject: "[ops] 1 new vulnerability, 1 fixed version available, scan failed, weekly summary",
		Body: "New vulnerabilities:\n" +
			"\n" +
			"GO-2023-2102\n" +
			"https://pkg.go.dev/vuln/GO-2023-2102\n" +
			"- umono main: golang.org/x/net, fixed in v0.17.0\n" +
			"- umono main: stdlib, no fixed version yet\n" +
			"\n" +
			"Fixed versions available:\n" +
			"\n" +
			"GO-2022-0646\n" +
			"https://pkg.go.dev/vuln/GO-2022-0646\n" +
			"- cli v0.3.0: github.com/aws/aws-sdk-go, fixed in v1.56.0\n" +
			"\n" +
			"Refs that could not be fetched or scanned:\n" +
			"\n" +
			"- registry: the repository could not be fetched: git fetch: exit status 128\n" +
			"\n" +
			"Other errors:\n" +
			"\n" +
			"- save the state: disk full\n" +
			"\n" +
			"Weekly summary:\n" +
			"\n" +
			"Scan of 2026-11-18 06:00 UTC.\n" +
			"\n" +
			"Scanned refs:\n" +
			"- umono main\n" +
			"- cli v0.3.0\n" +
			"\n" +
			"Vulnerabilities that still affect a ref, besides those above:\n" +
			"\n" +
			"GO-2026-6859\n" +
			"https://pkg.go.dev/vuln/GO-2026-6859\n" +
			"- cli v0.3.0: stdlib, fixed in v1.26.11\n" +
			"\n" +
			"Deprecated modules and retracted versions:\n" +
			"- none\n",
	}

	got, ok := RunMessage(report)
	if !ok {
		t.Fatalf("RunMessage() ok = false, want true")
	}
	if got != want {
		t.Errorf("RunMessage() = %q, want %q", got, want)
	}

	if _, err := got.format("ops@example.com", "dev@example.org", time.Now(), "<id@example.com>"); err != nil {
		t.Errorf("format() error = %v", err)
	}
}

func TestRunMessageNothingToShow(t *testing.T) {
	report := Report{
		Records: []scan.Record{
			{Repo: "umono", Ref: "main", Commit: "0123456789abcdef"},
		},
	}

	got, ok := RunMessage(report)
	if ok {
		t.Errorf("RunMessage() ok = true, want false")
	}
	if want := (Message{}); got != want {
		t.Errorf("RunMessage() = %q, want %q", got, want)
	}
}

func TestRunMessageSubjectCounts(t *testing.T) {
	report := Report{
		Notifications: []notify.Notification{
			{
				ID:  "GO-2023-2102",
				New: true,
				Affected: []notify.Affected{
					{Repo: "umono", Ref: "main", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
				},
			},
			{
				ID:  "GO-2026-6859",
				New: true,
				Affected: []notify.Affected{
					{Repo: "cli", Ref: "v0.3.0", Module: "stdlib", FixedVersion: "v1.26.11"},
				},
			},
			{
				ID:       "GO-2022-0646",
				NewFixes: []string{"github.com/aws/aws-sdk-go"},
				Affected: []notify.Affected{
					{Repo: "cli", Ref: "v0.3.0", Module: "github.com/aws/aws-sdk-go", FixedVersion: "v1.56.0"},
				},
			},
			{
				ID:       "GO-2024-0001",
				NewFixes: []string{"golang.org/x/net"},
				Affected: []notify.Affected{
					{Repo: "umono", Ref: "main", Module: "golang.org/x/net", FixedVersion: "v0.18.0"},
				},
			},
		},
	}

	want := Message{
		Subject: "[ops] 2 new vulnerabilities, 2 fixed versions available",
		Body: "New vulnerabilities:\n" +
			"\n" +
			"GO-2023-2102\n" +
			"https://pkg.go.dev/vuln/GO-2023-2102\n" +
			"- umono main: golang.org/x/net, fixed in v0.17.0\n" +
			"\n" +
			"GO-2026-6859\n" +
			"https://pkg.go.dev/vuln/GO-2026-6859\n" +
			"- cli v0.3.0: stdlib, fixed in v1.26.11\n" +
			"\n" +
			"Fixed versions available:\n" +
			"\n" +
			"GO-2022-0646\n" +
			"https://pkg.go.dev/vuln/GO-2022-0646\n" +
			"- cli v0.3.0: github.com/aws/aws-sdk-go, fixed in v1.56.0\n" +
			"\n" +
			"GO-2024-0001\n" +
			"https://pkg.go.dev/vuln/GO-2024-0001\n" +
			"- umono main: golang.org/x/net, fixed in v0.18.0\n",
	}

	got, ok := RunMessage(report)
	if !ok {
		t.Fatalf("RunMessage() ok = false, want true")
	}
	if got != want {
		t.Errorf("RunMessage() = %q, want %q", got, want)
	}
}

func TestRunMessageSubjectHasNoID(t *testing.T) {
	report := Report{
		Notifications: []notify.Notification{
			{
				ID:  "GO-2023-2102",
				New: true,
				Affected: []notify.Affected{
					{Repo: "umono", Ref: "main", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
				},
			},
			{
				ID:       "GO-2022-0646",
				NewFixes: []string{"github.com/aws/aws-sdk-go"},
				Affected: []notify.Affected{
					{Repo: "cli", Ref: "v0.3.0", Module: "github.com/aws/aws-sdk-go", FixedVersion: "v1.56.0"},
				},
			},
		},
	}

	got, ok := RunMessage(report)
	if !ok {
		t.Fatalf("RunMessage() ok = false, want true")
	}
	if strings.Contains(got.Subject, "GO-") {
		t.Errorf("RunMessage() subject = %q, want no ID in it", got.Subject)
	}

	if _, err := got.format("ops@example.com", "dev@example.org", time.Now(), "<id@example.com>"); err != nil {
		t.Errorf("format() error = %v", err)
	}
}

func TestRunMessageStrangeID(t *testing.T) {
	report := Report{
		Notifications: []notify.Notification{
			{
				ID:  "GO-2023-2102\r\nBcc: a@example.com",
				New: true,
				Affected: []notify.Affected{
					{Repo: "umono", Ref: "main", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
				},
			},
		},
	}

	got, ok := RunMessage(report)
	if !ok {
		t.Fatalf("RunMessage() ok = false, want true")
	}
	if strings.Contains(got.Body, "pkg.go.dev") {
		t.Errorf("RunMessage() body = %q, want no pkg.go.dev line", got.Body)
	}
	if !strings.Contains(got.Body, "GO-2023-2102\r\nBcc: a@example.com") {
		t.Errorf("RunMessage() body = %q, want the ID in it", got.Body)
	}

	if _, err := got.format("ops@example.com", "dev@example.org", time.Now(), "<id@example.com>"); err != nil {
		t.Errorf("format() error = %v", err)
	}
}

func TestRunMessageOnlySummary(t *testing.T) {
	report := Report{
		Records: []scan.Record{
			{Repo: "umono", Ref: "main", Commit: "0123456789abcdef"},
		},
		Summary: true,
		Scanned: time.Date(2026, 11, 18, 9, 0, 0, 0, time.FixedZone("TRT", 3*60*60)),
	}

	want := Message{
		Subject: "[ops] weekly summary",
		Body: "Weekly summary:\n" +
			"\n" +
			"Scan of 2026-11-18 06:00 UTC.\n" +
			"\n" +
			"Scanned refs:\n" +
			"- umono main at 0123456789ab\n" +
			"\n" +
			"Vulnerabilities that still affect a ref:\n" +
			"- none\n" +
			"\n" +
			"Deprecated modules and retracted versions:\n" +
			"- none\n",
	}

	got, ok := RunMessage(report)
	if !ok {
		t.Fatalf("RunMessage() ok = false, want true")
	}
	if got != want {
		t.Errorf("RunMessage() = %q, want %q", got, want)
	}
}

func TestRunMessageModules(t *testing.T) {
	report := Report{
		Modules: []notify.ModuleFinding{
			{Repo: "cli", Ref: "main", Module: "github.com/golang/protobuf", Version: "v1.5.4", Message: "Use google.golang.org/protobuf."},
			{Repo: "umono", Ref: "main", Module: "github.com/golang/protobuf", Version: "v1.5.4", Message: "Use google.golang.org/protobuf."},
			{Repo: "umono", Ref: "main", Module: "example.com/both", Version: "v0.3.0", Retracted: true, Message: "Broken.\nUse v0.3.1."},
		},
	}

	want := Message{
		Subject: "[ops] 1 deprecated module, 1 retracted version",
		Body: "Deprecated modules and retracted versions:\n\n" +
			"- cli main: github.com/golang/protobuf v1.5.4 is deprecated: Use google.golang.org/protobuf.\n" +
			"- umono main: github.com/golang/protobuf v1.5.4 is deprecated: Use google.golang.org/protobuf.\n" +
			"- umono main: example.com/both v0.3.0 is retracted: Broken.\n" +
			"  Use v0.3.1.\n",
	}

	got, ok := RunMessage(report)
	if !ok {
		t.Fatalf("RunMessage() ok = false, want true")
	}
	if got != want {
		t.Errorf("RunMessage() = %q, want %q", got, want)
	}
}

func TestRunMessageSummaryModules(t *testing.T) {
	report := Report{
		Modules: []notify.ModuleFinding{
			{Repo: "umono", Ref: "main", Module: "github.com/golang/protobuf", Version: "v1.5.4", Message: "Use google.golang.org/protobuf."},
		},
		Records: []scan.Record{
			{
				Repo:   "umono",
				Ref:    "main",
				Commit: "0123456789abcdef",
				Modules: []scan.Module{
					{Path: "github.com/golang/protobuf", Version: "v1.5.4", Deprecated: "Use google.golang.org/protobuf."},
					{Path: "example.com/old", Version: "v1.0.0", Deprecated: "Unmaintained."},
				},
			},
		},
		Summary: true,
		Scanned: time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC),
	}

	wantSubject := "[ops] 1 deprecated module, weekly summary"
	wantEnd := "Deprecated modules and retracted versions, besides those above:\n" +
		"- umono main: example.com/old v1.0.0 is deprecated: Unmaintained.\n"

	got, ok := RunMessage(report)
	if !ok {
		t.Fatalf("RunMessage() ok = false, want true")
	}
	if got.Subject != wantSubject {
		t.Errorf("RunMessage() subject = %q, want %q", got.Subject, wantSubject)
	}
	if !strings.HasSuffix(got.Body, wantEnd) {
		t.Errorf("RunMessage() body = %q, want it to end in %q", got.Body, wantEnd)
	}
	if count := strings.Count(got.Body, "github.com/golang/protobuf"); count != 1 {
		t.Errorf("RunMessage() body mentions github.com/golang/protobuf %d times, want 1", count)
	}
}

func TestRunMessageOnlyErrors(t *testing.T) {
	report := Report{
		Errors: []error{
			nil,
			errors.New("read state.json: permission denied"),
		},
	}

	want := Message{
		Subject: "[ops] scan failed",
		Body: "Other errors:\n" +
			"\n" +
			"- read state.json: permission denied\n",
	}

	got, ok := RunMessage(report)
	if !ok {
		t.Fatalf("RunMessage() ok = false, want true")
	}
	if got != want {
		t.Errorf("RunMessage() = %q, want %q", got, want)
	}
}

func TestRunMessageFailures(t *testing.T) {
	report := Report{
		Records: []scan.Record{
			{Repo: "umono", Ref: "main", Commit: "0123456789abcdef"},
			{Repo: "registry", Err: errors.New("git fetch: exit status 128: Permission denied (publickey).\nfatal: Could not read from remote repository.")},
			{Repo: "cli", Ref: "main", Commit: "fedcba9876543210", Err: errors.New("govulncheck: signal: killed")},
		},
		Errors: []error{errors.New("state: parse /x/state.json: unexpected end of JSON input")},
	}

	want := Message{
		Subject: "[ops] scan failed",
		Body: "Refs that could not be fetched or scanned:\n\n" +
			"- registry: the repository could not be fetched: git fetch: exit status 128: Permission denied (publickey).\n" +
			"  fatal: Could not read from remote repository.\n" +
			"- cli main at fedcba987654: govulncheck: signal: killed\n" +
			"\n" +
			"Other errors:\n\n" +
			"- state: parse /x/state.json: unexpected end of JSON input\n",
	}

	got, ok := RunMessage(report)
	if !ok {
		t.Fatalf("RunMessage() ok = false, want true")
	}
	if got != want {
		t.Errorf("RunMessage() = %q, want %q", got, want)
	}

	if _, err := got.format("ops@example.com", "dev@example.org", time.Now(), "<id@example.com>"); err != nil {
		t.Errorf("format() error = %v", err)
	}
}
