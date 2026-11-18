package mail

import (
	"errors"
	"testing"
	"time"

	"github.com/umono-cms/ops/internal/notify"
	"github.com/umono-cms/ops/internal/scan"
)

func TestNotificationMessageNew(t *testing.T) {
	notification := notify.Notification{
		ID:  "GO-2023-2102",
		New: true,
		Affected: []notify.Affected{
			{Repo: "umono", Ref: "main", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
			{Repo: "umono", Ref: "main", Module: "stdlib"},
		},
	}

	want := Message{
		Subject: "[ops] GO-2023-2102: new vulnerability",
		Body: "GO-2023-2102 affects these refs.\n\n" +
			"https://pkg.go.dev/vuln/GO-2023-2102\n\n" +
			"Affected:\n" +
			"- umono main: golang.org/x/net, fixed in v0.17.0\n" +
			"- umono main: stdlib, no fixed version yet\n",
	}

	got := NotificationMessage(notification)
	if got != want {
		t.Errorf("NotificationMessage() = %q, want %q", got, want)
	}

	if _, err := got.format("ops@example.com", "dev@example.org", time.Now(), "<id@example.com>"); err != nil {
		t.Errorf("format() error = %v", err)
	}
}

func TestNotificationMessageNewFixes(t *testing.T) {
	notification := notify.Notification{
		ID:       "GO-2022-0646",
		NewFixes: []string{"github.com/aws/aws-sdk-go"},
		Affected: []notify.Affected{
			{Repo: "cli", Ref: "v0.3.0", Module: "github.com/aws/aws-sdk-go", FixedVersion: "v1.56.0"},
		},
	}

	want := Message{
		Subject: "[ops] GO-2022-0646: fixed version available",
		Body: "GO-2022-0646 has a new fixed version for github.com/aws/aws-sdk-go.\n\n" +
			"https://pkg.go.dev/vuln/GO-2022-0646\n\n" +
			"Affected:\n" +
			"- cli v0.3.0: github.com/aws/aws-sdk-go, fixed in v1.56.0\n",
	}

	got := NotificationMessage(notification)
	if got != want {
		t.Errorf("NotificationMessage() = %q, want %q", got, want)
	}

	if _, err := got.format("ops@example.com", "dev@example.org", time.Now(), "<id@example.com>"); err != nil {
		t.Errorf("format() error = %v", err)
	}
}

func TestNotificationMessageStrangeID(t *testing.T) {
	notification := notify.Notification{
		ID:  "GO-2023-2102\r\nBcc: a@example.com",
		New: true,
		Affected: []notify.Affected{
			{Repo: "umono", Ref: "main", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
		},
	}

	want := Message{
		Subject: "[ops] new vulnerability",
		Body: "GO-2023-2102\r\nBcc: a@example.com affects these refs.\n\n" +
			"Affected:\n" +
			"- umono main: golang.org/x/net, fixed in v0.17.0\n",
	}

	got := NotificationMessage(notification)
	if got != want {
		t.Errorf("NotificationMessage() = %q, want %q", got, want)
	}

	if _, err := got.format("ops@example.com", "dev@example.org", time.Now(), "<id@example.com>"); err != nil {
		t.Errorf("format() error = %v", err)
	}
}

func TestFailureMessage(t *testing.T) {
	records := []scan.Record{
		{Repo: "umono", Ref: "main", Commit: "0123456789abcdef"},
		{Repo: "registry", Err: errors.New("git fetch: exit status 128: Permission denied (publickey).\nfatal: Could not read from remote repository.")},
		{Repo: "cli", Ref: "main", Commit: "fedcba9876543210", Err: errors.New("govulncheck: signal: killed")},
	}
	errs := []error{errors.New("state: parse /x/state.json: unexpected end of JSON input")}

	want := Message{
		Subject: "[ops] scan failed",
		Body: "These refs could not be fetched or scanned:\n\n" +
			"- registry: the repository could not be fetched: git fetch: exit status 128: Permission denied (publickey).\n" +
			"  fatal: Could not read from remote repository.\n" +
			"- cli main at fedcba987654: govulncheck: signal: killed\n" +
			"\n" +
			"Other errors:\n\n" +
			"- state: parse /x/state.json: unexpected end of JSON input\n",
	}

	got, ok := FailureMessage(records, errs)
	if !ok {
		t.Fatalf("FailureMessage() ok = false, want true")
	}
	if got != want {
		t.Errorf("FailureMessage() = %q, want %q", got, want)
	}

	if _, err := got.format("ops@example.com", "dev@example.org", time.Now(), "<id@example.com>"); err != nil {
		t.Errorf("format() error = %v", err)
	}
}

func TestFailureMessageNothingFailed(t *testing.T) {
	records := []scan.Record{
		{Repo: "umono", Ref: "main", Commit: "0123456789abcdef"},
	}
	errs := []error{nil}

	got, ok := FailureMessage(records, errs)
	if ok {
		t.Errorf("FailureMessage() ok = true, want false")
	}
	if want := (Message{}); got != want {
		t.Errorf("FailureMessage() = %q, want %q", got, want)
	}
}

func TestFailureMessageOnlyOtherErrors(t *testing.T) {
	records := []scan.Record{
		{Repo: "umono", Ref: "main", Commit: "0123456789abcdef"},
	}
	errs := []error{errors.New("state: parse /x/state.json: unexpected end of JSON input")}

	want := Message{
		Subject: "[ops] scan failed",
		Body: "Other errors:\n\n" +
			"- state: parse /x/state.json: unexpected end of JSON input\n",
	}

	got, ok := FailureMessage(records, errs)
	if !ok {
		t.Fatalf("FailureMessage() ok = false, want true")
	}
	if got != want {
		t.Errorf("FailureMessage() = %q, want %q", got, want)
	}

	if _, err := got.format("ops@example.com", "dev@example.org", time.Now(), "<id@example.com>"); err != nil {
		t.Errorf("format() error = %v", err)
	}
}
