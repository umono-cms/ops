package mail

import (
	"errors"
	"testing"
	"time"

	"github.com/umono-cms/ops/internal/scan"
)

func TestSummaryMessage(t *testing.T) {
	scanned := time.Date(2026, 11, 18, 9, 0, 0, 0, time.FixedZone("TRT", 3*60*60))
	records := []scan.Record{
		{Repo: "umono", Ref: "main", Commit: "0123456789abcdef", GoVersion: "go1.26.11"},
		{Repo: "cli", Ref: "v0.3.0", Commit: "fedcba9876543210", GoVersion: "go1.26.6", Vulns: []scan.Vuln{
			{ID: "GO-2026-6859", Module: "stdlib", FixedVersion: "v1.26.11"},
			{ID: "GO-2022-0646", Module: "github.com/aws/aws-sdk-go"},
		}},
		{Repo: "cli", Ref: "main", Commit: "aaaaaaaaaaaabbbb", GoVersion: "go1.26.11", Vulns: []scan.Vuln{
			{ID: "GO-2022-0646", Module: "github.com/aws/aws-sdk-go"},
		}},
		{Repo: "registry", Err: errors.New("git fetch: exit status 128\nfatal: Could not read from remote repository.")},
		{Repo: "compono", Ref: "main", Commit: "1111111111112222", Err: errors.New("govulncheck: signal: killed")},
	}

	want := Message{
		Subject: "[ops] weekly summary",
		Body: "Scan of 2026-11-18 06:00 UTC.\n\n" +
			"Scanned refs:\n" +
			"- umono main at 0123456789ab with go1.26.11\n" +
			"- cli v0.3.0 at fedcba987654 with go1.26.6\n" +
			"- cli main at aaaaaaaaaaaa with go1.26.11\n" +
			"\n" +
			"Vulnerabilities that still affect a ref:\n" +
			"- GO-2022-0646\n" +
			"  cli main: github.com/aws/aws-sdk-go, no fixed version yet\n" +
			"  cli v0.3.0: github.com/aws/aws-sdk-go, no fixed version yet\n" +
			"- GO-2026-6859\n" +
			"  cli v0.3.0: stdlib, fixed in v1.26.11\n" +
			"\n" +
			"Refs that could not be fetched or scanned:\n" +
			"- registry: the repository could not be fetched: git fetch: exit status 128\n" +
			"  fatal: Could not read from remote repository.\n" +
			"- compono main at 111111111111: govulncheck: signal: killed\n",
	}

	got := SummaryMessage(records, scanned)
	if got != want {
		t.Errorf("SummaryMessage() = %q, want %q", got, want)
	}
}

func TestSummaryMessageEverythingFailed(t *testing.T) {
	scanned := time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC)
	records := []scan.Record{
		{Repo: "umono", Err: errors.New("dial tcp: no route to host")},
	}

	want := Message{
		Subject: "[ops] weekly summary",
		Body: "Scan of 2026-11-18 06:00 UTC.\n\n" +
			"Scanned refs:\n" +
			"- none\n" +
			"\n" +
			"Vulnerabilities that still affect a ref:\n" +
			"- none\n" +
			"\n" +
			"Refs that could not be fetched or scanned:\n" +
			"- umono: the repository could not be fetched: dial tcp: no route to host\n",
	}

	got := SummaryMessage(records, scanned)
	if got != want {
		t.Errorf("SummaryMessage() = %q, want %q", got, want)
	}
}

func TestSummaryMessageNoRecords(t *testing.T) {
	scanned := time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC)

	want := Message{
		Subject: "[ops] weekly summary",
		Body: "Scan of 2026-11-18 06:00 UTC.\n\n" +
			"Scanned refs:\n" +
			"- none\n" +
			"\n" +
			"Vulnerabilities that still affect a ref:\n" +
			"- none\n" +
			"\n" +
			"Refs that could not be fetched or scanned:\n" +
			"- none\n",
	}

	got := SummaryMessage(nil, scanned)
	if got != want {
		t.Errorf("SummaryMessage() = %q, want %q", got, want)
	}

	if _, err := got.format("ops@example.com", "dev@example.org", time.Now(), "<id@example.com>"); err != nil {
		t.Errorf("format() error = %v", err)
	}
}
