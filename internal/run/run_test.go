package run

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umono-cms/ops/internal/mail"
	"github.com/umono-cms/ops/internal/notify"
	"github.com/umono-cms/ops/internal/scan"
)

// now is the time of every run of the tests.
var now = time.Date(2026, 11, 18, 6, 0, 3, 0, time.UTC)

// fakeSender sends the e-mails to a slice instead of to the network. It has
// no mutex: the tests run one run at a time.
type fakeSender struct {
	sent []mail.Message
	// fail decides whether an e-mail fails. A failing e-mail is not
	// recorded in sent.
	fail func(m mail.Message) bool
}

func (s *fakeSender) send(m mail.Message) error {
	if s.fail != nil && s.fail(m) {
		return errors.New("smtp: connection refused")
	}

	s.sent = append(s.sent, m)

	return nil
}

// subjects returns the subjects of the e-mails that were sent.
func (s *fakeSender) subjects() []string {
	subjects := make([]string, 0, len(s.sent))
	for _, m := range s.sent {
		subjects = append(subjects, m.Subject)
	}

	return subjects
}

// records is a scan of one ref with one vulnerability.
func records() []scan.Record {
	return []scan.Record{{
		Repo:      "cli",
		Ref:       "main",
		Commit:    "fedcba9876543210",
		GoVersion: "go1.26.6",
		Vulns: []scan.Vuln{{
			ID:           "GO-2026-6859",
			Module:       "stdlib",
			FixedVersion: "v1.26.11",
		}},
	}}
}

// twoVulns is a scan of one ref with two vulnerabilities.
func twoVulns() []scan.Record {
	return []scan.Record{{
		Repo:      "cli",
		Ref:       "main",
		Commit:    "fedcba9876543210",
		GoVersion: "go1.26.6",
		Vulns: []scan.Vuln{{
			ID:     "GO-2022-0646",
			Module: "github.com/aws/aws-sdk-go",
		}, {
			ID:           "GO-2026-6859",
			Module:       "stdlib",
			FixedVersion: "v1.26.11",
		}},
	}}
}

// newRunner returns a Runner that scans records and sends with sender.
func newRunner(t *testing.T, path string, scanned []scan.Record, sender *fakeSender) Runner {
	t.Helper()

	return Runner{
		StatePath: path,
		Scan: func(ctx context.Context) []scan.Record {
			return scanned
		},
		Send: func(ctx context.Context, m mail.Message) error {
			return sender.send(m)
		},
		Now: func() time.Time {
			return now
		},
	}
}

func TestRunFirstRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	sender := &fakeSender{}
	runner := newRunner(t, path, records(), sender)

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want := []string{"[ops] GO-2026-6859: new vulnerability", "[ops] weekly summary"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	state, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}

	wantVulns := map[string]map[string]string{"GO-2026-6859": {"stdlib": "v1.26.11"}}
	if !reflect.DeepEqual(state.Vulns, wantVulns) {
		t.Errorf("Run() saved Vulns = %v, want %v", state.Vulns, wantVulns)
	}
	if !state.Summary.Equal(now) {
		t.Errorf("Run() saved Summary = %v, want %v", state.Summary, now)
	}
}

func TestRunNotificationNotSent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	sender := &fakeSender{
		fail: func(m mail.Message) bool {
			return m.Subject == "[ops] GO-2026-6859: new vulnerability"
		},
	}
	runner := newRunner(t, path, records(), sender)

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "send the notification of GO-2026-6859") {
		t.Errorf("Run() = %v, want an error about GO-2026-6859", err)
	}

	want := []string{"[ops] weekly summary", "[ops] scan failed"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	var failure mail.Message
	for _, m := range sender.sent {
		if m.Subject == "[ops] scan failed" {
			failure = m
		}
	}
	if !strings.Contains(failure.Body, "send the notification of GO-2026-6859") {
		t.Errorf("Run() sent the failure e-mail %q, want it to report GO-2026-6859", failure.Body)
	}

	state, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if _, ok := state.Vulns["GO-2026-6859"]; ok {
		t.Errorf("Run() saved Vulns = %v, want no GO-2026-6859", state.Vulns)
	}

	// The next run sends the notification again and no summary, because
	// the summary of the first run is on the same day.
	second := &fakeSender{}
	runner = newRunner(t, path, records(), second)

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want = []string{"[ops] GO-2026-6859: new vulnerability"}
	if got := second.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}
}

func TestRunStateCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatalf("WriteFile() = %v, want nil", err)
	}

	sender := &fakeSender{}
	runner := newRunner(t, path, records(), sender)

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}

	want := []string{"[ops] scan failed"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() = %v, want nil", err)
	}
	if string(data) != "not json" {
		t.Errorf("Run() wrote %q to the state, want it unchanged", data)
	}
}

func TestRunSavesTheStateForEachEmail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	sender := &fakeSender{
		fail: func(m mail.Message) bool {
			return m.Subject == "[ops] GO-2026-6859: new vulnerability"
		},
	}
	runner := newRunner(t, path, twoVulns(), sender)

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "send the notification of GO-2026-6859") {
		t.Errorf("Run() = %v, want an error about GO-2026-6859", err)
	}

	state, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}

	// Every e-mail saves its own state: the e-mail that was sent is
	// remembered and the e-mail that failed is sent again next time.
	if _, ok := state.Vulns["GO-2022-0646"]; !ok {
		t.Errorf("Run() saved Vulns = %v, want GO-2022-0646", state.Vulns)
	}
	if _, ok := state.Vulns["GO-2026-6859"]; ok {
		t.Errorf("Run() saved Vulns = %v, want no GO-2026-6859", state.Vulns)
	}
}

// TestRunSavesBeforeTheNextEmail checks that the state is saved right after
// every e-mail and before the next one is sent: a run that is killed halfway
// does not send the e-mails that were sent again.
func TestRunSavesBeforeTheNextEmail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	// Every e-mail reads the state from the disk: it holds the
	// vulnerabilities of the e-mails that were sent before it.
	var seen []string
	runner := Runner{
		StatePath: path,
		Scan: func(ctx context.Context) []scan.Record {
			return twoVulns()
		},
		Send: func(ctx context.Context, m mail.Message) error {
			saved, err := notify.Load(path)
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}

			ids := make([]string, 0, len(saved.Vulns))
			for id := range saved.Vulns {
				ids = append(ids, id)
			}
			slices.Sort(ids)

			seen = append(seen, m.Subject+" | "+strings.Join(ids, ","))

			return nil
		},
		Now: func() time.Time {
			return now
		},
	}

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want := []string{
		"[ops] GO-2022-0646: new vulnerability | ",
		"[ops] GO-2026-6859: new vulnerability | GO-2022-0646",
	}
	if !slices.Equal(seen, want) {
		t.Errorf("Run() sent %v, want %v", seen, want)
	}

	saved, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}

	for _, id := range []string{"GO-2022-0646", "GO-2026-6859"} {
		if _, ok := saved.Vulns[id]; !ok {
			t.Errorf("Run() saved Vulns = %v, want %s", saved.Vulns, id)
		}
	}
}

func TestRunRefThatCouldNotBeScanned(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	scanned := []scan.Record{{
		Repo:      "umono",
		Ref:       "main",
		Commit:    "0123456789abcdef",
		GoVersion: "go1.26.11",
	}, {
		Repo: "registry",
		Err:  errors.New("git fetch: exit status 128"),
	}}
	sender := &fakeSender{}
	runner := newRunner(t, path, scanned, sender)

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "registry: git fetch: exit status 128") {
		t.Errorf("Run() = %v, want an error about registry", err)
	}

	want := []string{"[ops] weekly summary", "[ops] scan failed"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	var failure mail.Message
	for _, m := range sender.sent {
		if m.Subject == "[ops] scan failed" {
			failure = m
		}
	}
	if !strings.Contains(failure.Body, "- registry: the repository could not be fetched: git fetch: exit status 128") {
		t.Errorf("Run() sent the failure e-mail %q, want it to report registry", failure.Body)
	}

	// The summary was sent, so it is marked and the next run sends none.
	state, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if !state.Summary.Equal(now) {
		t.Errorf("Run() saved Summary = %v, want %v", state.Summary, now)
	}
}

func TestRunSummaryNotDue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{"GO-2026-6859": {"stdlib": "v1.26.11"}},
		Summary: now.AddDate(0, 0, -6),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	sender := &fakeSender{}
	runner := newRunner(t, path, records(), sender)

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}
	if got := sender.subjects(); len(got) != 0 {
		t.Errorf("Run() sent %v, want nothing", got)
	}

	saved, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if !saved.Summary.Equal(now.AddDate(0, 0, -6)) {
		t.Errorf("Run() saved Summary = %v, want %v", saved.Summary, now.AddDate(0, 0, -6))
	}
}

func TestRunDoesNotScanWithoutAState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("WriteFile() = %v, want nil", err)
	}

	scanned := false
	sender := &fakeSender{}
	runner := Runner{
		StatePath: path,
		Scan: func(ctx context.Context) []scan.Record {
			scanned = true
			return records()
		},
		Send: func(ctx context.Context, m mail.Message) error {
			return sender.send(m)
		},
		Now: func() time.Time {
			return now
		},
	}

	if err := runner.Run(context.Background()); err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if scanned {
		t.Error("Run() scanned, want no scan without a state")
	}
}

func TestSummaryDoesNotChangeTheState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := notify.Save(path, notify.State{Summary: now.AddDate(0, 0, -6)}); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() = %v, want nil", err)
	}

	sender := &fakeSender{}
	runner := newRunner(t, path, records(), sender)

	if err := runner.Summary(context.Background()); err != nil {
		t.Fatalf("Summary() = %v, want nil", err)
	}

	want := []string{"[ops] weekly summary"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Summary() sent %v, want %v", got, want)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() = %v, want nil", err)
	}
	if !bytes.Equal(after, before) {
		t.Errorf("Summary() wrote %q to the state, want it unchanged", after)
	}

	// A summary without a state does not create one.
	missing := filepath.Join(t.TempDir(), "state.json")
	sender = &fakeSender{}
	runner = newRunner(t, missing, records(), sender)

	if err := runner.Summary(context.Background()); err != nil {
		t.Fatalf("Summary() = %v, want nil", err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stat(%s) = %v, want fs.ErrNotExist", missing, err)
	}
}

func TestSummaryWithAFailedRef(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	scanned := []scan.Record{{
		Repo: "registry",
		Err:  errors.New("git fetch: exit status 128"),
	}}
	sender := &fakeSender{}
	runner := newRunner(t, path, scanned, sender)

	err := runner.Summary(context.Background())
	if err == nil {
		t.Fatal("Summary() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "registry: git fetch: exit status 128") {
		t.Errorf("Summary() = %v, want an error about registry", err)
	}

	want := []string{"[ops] weekly summary"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Summary() sent %v, want %v", got, want)
	}

	// A sender that always fails returns the error of the sending.
	sender = &fakeSender{fail: func(m mail.Message) bool { return true }}
	runner = newRunner(t, path, scanned, sender)

	err = runner.Summary(context.Background())
	if err == nil {
		t.Fatal("Summary() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "send the summary") {
		t.Errorf("Summary() = %v, want an error about the sending", err)
	}
}
