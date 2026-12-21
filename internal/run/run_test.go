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

	"github.com/umono-cms/ops/internal/alpine"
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

// vulnerabilityLines returns the lines of a body that write a
// vulnerability, without the links to pkg.go.dev, which repeat the ID of the
// vulnerability in their URL.
func vulnerabilityLines(body string) string {
	var kept []string
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "https://pkg.go.dev/vuln/") {
			continue
		}

		kept = append(kept, line)
	}

	return strings.Join(kept, "\n")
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

// deprecatedModules is a scan of one ref without vulnerabilities that uses
// one deprecated module.
func deprecatedModules() []scan.Record {
	return []scan.Record{{
		Repo:      "cli",
		Ref:       "main",
		Commit:    "fedcba9876543210",
		GoVersion: "go1.26.6",
		Modules: []scan.Module{{
			Path:       "github.com/golang/protobuf",
			Version:    "v1.5.4",
			Deprecated: "Use google.golang.org/protobuf.",
		}},
	}}
}

// oldToolchain is a scan of one ref without vulnerabilities whose toolchain
// is supported, but not the newest minor.
func oldToolchain() []scan.Record {
	return []scan.Record{{
		Repo:      "cli",
		Ref:       "main",
		Commit:    "fedcba9876543210",
		GoVersion: "go1.26.12",
		Toolchain: "go1.26.12",
	}}
}

// alpineBranch is a scan of one ref whose base image is the Alpine branch
// 3.21.
func alpineBranch() []scan.Record {
	return []scan.Record{{
		Repo:      "umono",
		Ref:       "main",
		Commit:    "0123456789abcdef",
		GoVersion: "go1.27.5",
		Alpine:    "3.21",
	}}
}

// branches returns the Alpine branches to read: 3.25, whose support of the
// main repository ends on the first of November 2028, and 3.21, whose support
// of the main repository ends on ending.
func branches(ending time.Time) func(ctx context.Context) ([]alpine.Branch, error) {
	return func(ctx context.Context) ([]alpine.Branch, error) {
		return []alpine.Branch{{
			Name: "3.25",
			EOL:  time.Date(2028, 11, 1, 0, 0, 0, 0, time.UTC),
		}, {
			Name: "3.21",
			EOL:  ending,
		}}, nil
	}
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

	want := []string{"[ops] 1 new vulnerability, weekly summary"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	// The summary leaves out the vulnerability that the e-mail tells
	// above, so the ID is written only once.
	if got := strings.Count(vulnerabilityLines(sender.sent[0].Body), "GO-2026-6859"); got != 1 {
		t.Errorf("Run() sent GO-2026-6859 %d times in the body, want 1", got)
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

// TestRunEmailNotSent checks that a run that cannot send its e-mail changes
// nothing: the state stays as it was and the next run sends the same e-mail
// again.
func TestRunEmailNotSent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{"GO-2022-0646": {"github.com/aws/aws-sdk-go": ""}},
		Summary: now.AddDate(0, 0, -7),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() = %v, want nil", err)
	}

	scanned := []scan.Record{{
		Repo:      "cli",
		Ref:       "main",
		Commit:    "fedcba9876543210",
		GoVersion: "go1.26.6",
		Vulns: []scan.Vuln{{
			ID:           "GO-2022-0646",
			Module:       "github.com/aws/aws-sdk-go",
			FixedVersion: "v1.56.0",
		}, {
			ID:           "GO-2026-6859",
			Module:       "stdlib",
			FixedVersion: "v1.26.11",
		}},
	}}

	sender := &fakeSender{fail: func(m mail.Message) bool { return true }}
	runner := newRunner(t, path, scanned, sender)

	err = runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "send the e-mail") {
		t.Errorf("Run() = %v, want an error about the sending", err)
	}
	if got := sender.subjects(); len(got) != 0 {
		t.Errorf("Run() sent %v, want nothing", got)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() = %v, want nil", err)
	}
	if !bytes.Equal(after, before) {
		t.Errorf("Run() wrote %q to the state, want it unchanged", after)
	}

	// The next run sends the e-mail and saves the state.
	second := &fakeSender{}
	runner = newRunner(t, path, scanned, second)

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want := []string{"[ops] 1 new vulnerability, 1 fixed version available, weekly summary"}
	if got := second.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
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
	if !saved.Summary.Equal(now) {
		t.Errorf("Run() saved Summary = %v, want %v", saved.Summary, now)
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

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	if !strings.Contains(sender.sent[0].Body, "Other errors:") {
		t.Errorf("Run() sent the body %q, want it to report the other errors", sender.sent[0].Body)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() = %v, want nil", err)
	}
	if string(data) != "not json" {
		t.Errorf("Run() wrote %q to the state, want it unchanged", data)
	}
}

// TestRunSavesAfterTheEmail checks that the state is saved only after the
// e-mail is sent: the e-mail of a run does not see the vulnerabilities of
// that same run.
func TestRunSavesAfterTheEmail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")

	// The e-mail reads the state from the disk: nothing of this run is
	// saved yet.
	var seen []bool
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

			seen = append(seen, len(saved.Vulns) > 0)

			return nil
		},
		Now: func() time.Time {
			return now
		},
	}

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want := []bool{false}
	if !slices.Equal(seen, want) {
		t.Errorf("Run() sent the e-mail with the state %v, want %v", seen, want)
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

	want := []string{"[ops] scan failed, weekly summary"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	if !strings.Contains(sender.sent[0].Body, "- registry: the repository could not be fetched: git fetch: exit status 128") {
		t.Errorf("Run() sent the body %q, want it to report registry", sender.sent[0].Body)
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

// TestRunOneEmailForEverything checks that one run sends one e-mail that
// tells everything: the new vulnerabilities, the new fixed versions, the
// refs that could not be fetched or scanned and the weekly summary.
func TestRunOneEmailForEverything(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{"GO-2022-0646": {"github.com/aws/aws-sdk-go": ""}},
		Summary: now.AddDate(0, 0, -7),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	scanned := []scan.Record{{
		Repo:      "cli",
		Ref:       "main",
		Commit:    "fedcba9876543210",
		GoVersion: "go1.26.6",
		Vulns: []scan.Vuln{{
			ID:           "GO-2022-0646",
			Module:       "github.com/aws/aws-sdk-go",
			FixedVersion: "v1.56.0",
		}, {
			ID:           "GO-2026-6859",
			Module:       "stdlib",
			FixedVersion: "v1.26.11",
		}},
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

	want := []string{"[ops] 1 new vulnerability, 1 fixed version available, scan failed, weekly summary"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	if strings.Contains(sender.sent[0].Subject, "GO-") {
		t.Errorf("Run() sent the subject %q, want no vulnerability ID in it", sender.sent[0].Subject)
	}

	for _, part := range []string{
		"New vulnerabilities:",
		"Fixed versions available:",
		"Refs that could not be fetched or scanned:",
		"Weekly summary:",
	} {
		if !strings.Contains(sender.sent[0].Body, part) {
			t.Errorf("Run() sent the body %q, want it to hold %q", sender.sent[0].Body, part)
		}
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

	if got := saved.Vulns["GO-2022-0646"]["github.com/aws/aws-sdk-go"]; got != "v1.56.0" {
		t.Errorf("Run() saved the fixed version %q of GO-2022-0646, want %q", got, "v1.56.0")
	}
	if !saved.Summary.Equal(now) {
		t.Errorf("Run() saved Summary = %v, want %v", saved.Summary, now)
	}
}

// TestRunStateCannotBeSaved checks that a run that cannot save the state
// sends its e-mail anyway and tells the error: the next run sends the same
// e-mail again, because nothing was saved.
func TestRunStateCannotBeSaved(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("Mkdir() = %v, want nil", err)
	}
	t.Cleanup(func() {
		os.Chmod(dir, 0o700)
	})

	path := filepath.Join(dir, "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("Chmod() = %v, want nil", err)
	}

	sender := &fakeSender{}
	runner := newRunner(t, path, records(), sender)

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "save the state") {
		t.Errorf("Run() = %v, want an error about saving the state", err)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	// The state was not saved, so the next run sends the same e-mail again.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod() = %v, want nil", err)
	}

	second := &fakeSender{}
	runner = newRunner(t, path, records(), second)

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want := []string{"[ops] 1 new vulnerability"}
	if got := second.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(second.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(second.sent))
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

	want := []string{"[ops] scan failed, weekly summary"}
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

// TestRunModules checks that a run tells the deprecated modules that were
// seen for the first time and that it reports them only once.
func TestRunModules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	sender := &fakeSender{}
	runner := newRunner(t, path, deprecatedModules(), sender)

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want := []string{"[ops] 1 deprecated module"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	saved, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}

	wantDeprecated := []string{"github.com/golang/protobuf"}
	if !slices.Equal(saved.Deprecated, wantDeprecated) {
		t.Errorf("Run() saved Deprecated = %v, want %v", saved.Deprecated, wantDeprecated)
	}

	// The deprecated module was reported, so the next run sends nothing.
	second := &fakeSender{}
	runner = newRunner(t, path, deprecatedModules(), second)

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	if got := second.subjects(); len(got) != 0 {
		t.Errorf("Run() sent %v, want nothing", got)
	}
}

// TestRunModulesNotSent checks that a run that cannot send its e-mail marks
// nothing: the deprecated modules are told again by the next run.
func TestRunModulesNotSent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	sender := &fakeSender{fail: func(m mail.Message) bool { return true }}
	runner := newRunner(t, path, deprecatedModules(), sender)

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "send the e-mail") {
		t.Errorf("Run() = %v, want an error about the sending", err)
	}

	if got := sender.subjects(); len(got) != 0 {
		t.Errorf("Run() sent %v, want nothing", got)
	}

	saved, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if len(saved.Deprecated) != 0 {
		t.Errorf("Run() saved Deprecated = %v, want nothing", saved.Deprecated)
	}

	// The next run sends the e-mail and saves the state.
	second := &fakeSender{}
	runner = newRunner(t, path, deprecatedModules(), second)

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want := []string{"[ops] 1 deprecated module"}
	if got := second.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}
}

// TestRunModulesCannotBeRead checks that a run whose modules could not be
// read tells the error and that it keeps the vulnerabilities of the ref.
func TestRunModulesCannotBeRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	scanned := records()
	scanned[0].ModulesErr = errors.New("go list: exit status 1: lookup failed")

	sender := &fakeSender{}
	runner := newRunner(t, path, scanned, sender)

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "cli main: read the modules: go list: exit status 1: lookup failed") {
		t.Errorf("Run() = %v, want an error about the modules", err)
	}

	want := []string{"[ops] 1 new vulnerability, scan failed"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	for _, part := range []string{
		"Other errors:",
		"cli main: read the modules: go list: exit status 1: lookup failed",
	} {
		if !strings.Contains(sender.sent[0].Body, part) {
			t.Errorf("Run() sent the body %q, want it to hold %q", sender.sent[0].Body, part)
		}
	}

	saved, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}

	wantVulns := map[string]map[string]string{"GO-2026-6859": {"stdlib": "v1.26.11"}}
	if !reflect.DeepEqual(saved.Vulns, wantVulns) {
		t.Errorf("Run() saved Vulns = %v, want %v", saved.Vulns, wantVulns)
	}
}

// TestRunGo checks that a run tells the Go versions near the end of the
// support and that it reports every stage of a minor only once.
func TestRunGo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	sender := &fakeSender{}
	runner := newRunner(t, path, oldToolchain(), sender)
	runner.Supported = func(ctx context.Context) ([]string, error) {
		return []string{"go1.27.5", "go1.26.12"}, nil
	}

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want := []string{"[ops] 1 Go minor near the end of support"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	wantBody := "- cli main: go1.26.12, support ends with the next Go minor (supported: go1.27.5, go1.26.12)"
	if !strings.Contains(sender.sent[0].Body, wantBody) {
		t.Errorf("Run() sent the body %q, want it to hold %q", sender.sent[0].Body, wantBody)
	}

	saved, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}

	wantEnding := []string{"go1.26"}
	if !slices.Equal(saved.GoEnding, wantEnding) {
		t.Errorf("Run() saved GoEnding = %v, want %v", saved.GoEnding, wantEnding)
	}
	if saved.GoEnded != nil {
		t.Errorf("Run() saved GoEnded = %v, want nothing", saved.GoEnded)
	}

	// The Go version was reported, so the next run sends nothing.
	second := &fakeSender{}
	runner = newRunner(t, path, oldToolchain(), second)
	runner.Supported = func(ctx context.Context) ([]string, error) {
		return []string{"go1.27.5", "go1.26.12"}, nil
	}

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	if got := second.subjects(); len(got) != 0 {
		t.Errorf("Run() sent %v, want nothing", got)
	}

	// The minor is not supported anymore: the run tells it.
	third := &fakeSender{}
	runner = newRunner(t, path, oldToolchain(), third)
	runner.Supported = func(ctx context.Context) ([]string, error) {
		return []string{"go1.28.1", "go1.27.6"}, nil
	}

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want = []string{"[ops] 1 unsupported Go minor"}
	if got := third.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(third.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(third.sent))
	}

	saved, err = notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}

	if !slices.Equal(saved.GoEnding, wantEnding) {
		t.Errorf("Run() saved GoEnding = %v, want %v", saved.GoEnding, wantEnding)
	}

	wantEnded := []string{"go1.26"}
	if !slices.Equal(saved.GoEnded, wantEnded) {
		t.Errorf("Run() saved GoEnded = %v, want %v", saved.GoEnded, wantEnded)
	}
}

// TestRunGoNotSent checks that a run that cannot send its e-mail marks
// nothing: the Go versions are told again by the next run.
func TestRunGoNotSent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	sender := &fakeSender{fail: func(m mail.Message) bool { return true }}
	runner := newRunner(t, path, oldToolchain(), sender)
	runner.Supported = func(ctx context.Context) ([]string, error) {
		return []string{"go1.27.5", "go1.26.12"}, nil
	}

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "send the e-mail") {
		t.Errorf("Run() = %v, want an error about the sending", err)
	}

	if got := sender.subjects(); len(got) != 0 {
		t.Errorf("Run() sent %v, want nothing", got)
	}

	saved, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if saved.GoEnding != nil {
		t.Errorf("Run() saved GoEnding = %v, want nothing", saved.GoEnding)
	}

	// The next run sends the e-mail and saves the state.
	second := &fakeSender{}
	runner = newRunner(t, path, oldToolchain(), second)
	runner.Supported = func(ctx context.Context) ([]string, error) {
		return []string{"go1.27.5", "go1.26.12"}, nil
	}

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want := []string{"[ops] 1 Go minor near the end of support"}
	if got := second.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}
}

// TestRunGoCannotBeRead checks that a run whose supported Go versions could
// not be read tells the error and that it marks nothing.
func TestRunGoCannotBeRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	sender := &fakeSender{}
	runner := newRunner(t, path, oldToolchain(), sender)
	runner.Supported = func(ctx context.Context) ([]string, error) {
		return nil, errors.New("GET https://go.dev/dl/?mode=json: 503 Service Unavailable")
	}

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "read the supported Go versions: GET https://go.dev/dl/?mode=json: 503 Service Unavailable") {
		t.Errorf("Run() = %v, want an error about the supported Go versions", err)
	}

	want := []string{"[ops] scan failed"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	for _, part := range []string{
		"Other errors:",
		"read the supported Go versions: GET https://go.dev/dl/?mode=json: 503 Service Unavailable",
	} {
		if !strings.Contains(sender.sent[0].Body, part) {
			t.Errorf("Run() sent the body %q, want it to hold %q", sender.sent[0].Body, part)
		}
	}

	saved, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if saved.GoEnding != nil {
		t.Errorf("Run() saved GoEnding = %v, want nothing", saved.GoEnding)
	}
}

// TestRunWithoutToolchain checks that a run tells nothing about a ref whose
// go.mod has no toolchain line.
func TestRunWithoutToolchain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	scanned := []scan.Record{{
		Repo:      "cli",
		Ref:       "main",
		Commit:    "fedcba9876543210",
		GoVersion: "go1.21.0",
	}}

	sender := &fakeSender{}
	runner := newRunner(t, path, scanned, sender)
	runner.Supported = func(ctx context.Context) ([]string, error) {
		return []string{"go1.27.5", "go1.26.12"}, nil
	}

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	if got := sender.subjects(); len(got) != 0 {
		t.Errorf("Run() sent %v, want nothing", got)
	}
}

// TestSummaryGo checks that the summary tells the Go versions near or past
// the end of the support and that it does not change the state.
func TestSummaryGo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := notify.Save(path, notify.State{Summary: now.AddDate(0, 0, -6)}); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() = %v, want nil", err)
	}

	sender := &fakeSender{}
	runner := newRunner(t, path, oldToolchain(), sender)
	runner.Supported = func(ctx context.Context) ([]string, error) {
		return []string{"go1.27.5", "go1.26.12"}, nil
	}

	if err := runner.Summary(context.Background()); err != nil {
		t.Fatalf("Summary() = %v, want nil", err)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Summary() sent %d e-mails, want 1", len(sender.sent))
	}

	wantBody := "Go versions near or past the end of support:\n" +
		"- cli main: go1.26.12, support ends with the next Go minor (supported: go1.27.5, go1.26.12)\n"
	if !strings.Contains(sender.sent[0].Body, wantBody) {
		t.Errorf("Summary() sent the body %q, want it to hold %q", sender.sent[0].Body, wantBody)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() = %v, want nil", err)
	}
	if !bytes.Equal(after, before) {
		t.Errorf("Summary() wrote %q to the state, want it unchanged", after)
	}
}

// TestRunAlpine checks that a run tells the Alpine branches near the end of
// the support and that it reports every stage of a branch only once.
func TestRunAlpine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	sender := &fakeSender{}
	runner := newRunner(t, path, alpineBranch(), sender)
	runner.Branches = branches(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want := []string{"[ops] 1 Alpine branch near the end of support"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	wantBody := "- umono main: Alpine 3.21, support of the main repository ends on 2027-02-01 (supported: 3.25, 3.21)"
	if !strings.Contains(sender.sent[0].Body, wantBody) {
		t.Errorf("Run() sent the body %q, want it to hold %q", sender.sent[0].Body, wantBody)
	}

	saved, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}

	wantEnding := []string{"3.21"}
	if !slices.Equal(saved.AlpineEnding, wantEnding) {
		t.Errorf("Run() saved AlpineEnding = %v, want %v", saved.AlpineEnding, wantEnding)
	}
	if saved.AlpineEnded != nil {
		t.Errorf("Run() saved AlpineEnded = %v, want nothing", saved.AlpineEnded)
	}

	// The Alpine branch was reported, so the next run sends nothing.
	second := &fakeSender{}
	runner = newRunner(t, path, alpineBranch(), second)
	runner.Branches = branches(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	if got := second.subjects(); len(got) != 0 {
		t.Errorf("Run() sent %v, want nothing", got)
	}

	// The branch is not supported anymore: the run tells it.
	third := &fakeSender{}
	runner = newRunner(t, path, alpineBranch(), third)
	runner.Branches = branches(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want = []string{"[ops] 1 unsupported Alpine branch"}
	if got := third.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(third.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(third.sent))
	}

	saved, err = notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}

	if !slices.Equal(saved.AlpineEnding, wantEnding) {
		t.Errorf("Run() saved AlpineEnding = %v, want %v", saved.AlpineEnding, wantEnding)
	}

	wantEnded := []string{"3.21"}
	if !slices.Equal(saved.AlpineEnded, wantEnded) {
		t.Errorf("Run() saved AlpineEnded = %v, want %v", saved.AlpineEnded, wantEnded)
	}
}

// TestRunAlpineNotSent checks that a run that cannot send its e-mail marks
// nothing: the Alpine branches are told again by the next run.
func TestRunAlpineNotSent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	sender := &fakeSender{fail: func(m mail.Message) bool { return true }}
	runner := newRunner(t, path, alpineBranch(), sender)
	runner.Branches = branches(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "send the e-mail") {
		t.Errorf("Run() = %v, want an error about the sending", err)
	}

	if got := sender.subjects(); len(got) != 0 {
		t.Errorf("Run() sent %v, want nothing", got)
	}

	saved, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if saved.AlpineEnding != nil {
		t.Errorf("Run() saved AlpineEnding = %v, want nothing", saved.AlpineEnding)
	}

	// The next run sends the e-mail and saves the state.
	second := &fakeSender{}
	runner = newRunner(t, path, alpineBranch(), second)
	runner.Branches = branches(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	want := []string{"[ops] 1 Alpine branch near the end of support"}
	if got := second.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}
}

// TestRunAlpineCannotBeRead checks that a run whose Alpine branches could
// not be read tells the error and that it marks nothing.
func TestRunAlpineCannotBeRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	sender := &fakeSender{}
	runner := newRunner(t, path, alpineBranch(), sender)
	runner.Branches = func(ctx context.Context) ([]alpine.Branch, error) {
		return nil, errors.New("GET https://alpinelinux.org/releases.json: 503 Service Unavailable")
	}

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "read the Alpine branches: GET https://alpinelinux.org/releases.json: 503 Service Unavailable") {
		t.Errorf("Run() = %v, want an error about the Alpine branches", err)
	}

	want := []string{"[ops] scan failed"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	for _, part := range []string{
		"Other errors:",
		"read the Alpine branches: GET https://alpinelinux.org/releases.json: 503 Service Unavailable",
	} {
		if !strings.Contains(sender.sent[0].Body, part) {
			t.Errorf("Run() sent the body %q, want it to hold %q", sender.sent[0].Body, part)
		}
	}

	saved, err := notify.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if saved.AlpineEnding != nil {
		t.Errorf("Run() saved AlpineEnding = %v, want nothing", saved.AlpineEnding)
	}
}

// TestRunDockerfileNotAnAlpineBranch checks that a run whose Dockerfile has
// no Alpine branch tells the error.
func TestRunDockerfileNotAnAlpineBranch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	scanned := []scan.Record{{
		Repo:      "umono",
		Ref:       "main",
		GoVersion: "go1.27.5",
		AlpineErr: errors.New("FROM debian:12: not an Alpine branch"),
	}}

	sender := &fakeSender{}
	runner := newRunner(t, path, scanned, sender)
	runner.Branches = branches(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))

	err := runner.Run(context.Background())
	if err == nil {
		t.Fatal("Run() = nil, want an error")
	}
	if !strings.Contains(err.Error(), "umono main: read the Alpine branch of the Dockerfile: FROM debian:12: not an Alpine branch") {
		t.Errorf("Run() = %v, want an error about the Alpine branch of the Dockerfile", err)
	}

	want := []string{"[ops] scan failed"}
	if got := sender.subjects(); !slices.Equal(got, want) {
		t.Errorf("Run() sent %v, want %v", got, want)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Run() sent %d e-mails, want 1", len(sender.sent))
	}

	if !strings.Contains(sender.sent[0].Body, "umono main: read the Alpine branch of the Dockerfile: FROM debian:12: not an Alpine branch") {
		t.Errorf("Run() sent the body %q, want it to hold the error of the Dockerfile", sender.sent[0].Body)
	}
}

// TestRunWithoutDockerfile checks that a run tells nothing about a ref whose
// repo has no Dockerfile.
func TestRunWithoutDockerfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := notify.State{
		Vulns:   map[string]map[string]string{},
		Summary: now.AddDate(0, 0, -1),
	}
	if err := notify.Save(path, state); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	scanned := []scan.Record{{
		Repo:      "umono",
		Ref:       "main",
		GoVersion: "go1.27.5",
	}}

	sender := &fakeSender{}
	runner := newRunner(t, path, scanned, sender)
	runner.Branches = branches(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	if got := sender.subjects(); len(got) != 0 {
		t.Errorf("Run() sent %v, want nothing", got)
	}
}

// TestSummaryAlpine checks that the summary tells the Alpine branches near
// or past the end of the support and that it does not change the state.
func TestSummaryAlpine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := notify.Save(path, notify.State{Summary: now.AddDate(0, 0, -6)}); err != nil {
		t.Fatalf("Save() = %v, want nil", err)
	}

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() = %v, want nil", err)
	}

	sender := &fakeSender{}
	runner := newRunner(t, path, alpineBranch(), sender)
	runner.Branches = branches(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))

	if err := runner.Summary(context.Background()); err != nil {
		t.Fatalf("Summary() = %v, want nil", err)
	}

	if len(sender.sent) != 1 {
		t.Fatalf("Summary() sent %d e-mails, want 1", len(sender.sent))
	}

	wantBody := "Alpine branches near or past the end of support:\n" +
		"- umono main: Alpine 3.21, support of the main repository ends on 2027-02-01 (supported: 3.25, 3.21)\n"
	if !strings.Contains(sender.sent[0].Body, wantBody) {
		t.Errorf("Summary() sent the body %q, want it to hold %q", sender.sent[0].Body, wantBody)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() = %v, want nil", err)
	}
	if !bytes.Equal(after, before) {
		t.Errorf("Summary() wrote %q to the state, want it unchanged", after)
	}
}
