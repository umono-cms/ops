package notify

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/umono-cms/ops/internal/alpine"
	"github.com/umono-cms/ops/internal/scan"
)

// alpineBranches returns the release branches of Alpine that the Alpine tests
// use.
func alpineBranches() []alpine.Branch {
	return []alpine.Branch{
		{Name: "3.25", EOL: time.Date(2028, 11, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "3.21", EOL: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "3.20", EOL: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)},
	}
}

// alpineNow is the moment the Alpine tests use.
func alpineNow() time.Time {
	return time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
}

// alpineSupported returns the supported Alpine branches that the Alpine tests
// use.
func alpineSupported() []string {
	return []string{"3.25", "3.21"}
}

// alpineRecords returns the records with the Alpine branches that the Alpine
// tests use.
func alpineRecords() []scan.Record {
	return []scan.Record{
		{Repo: "umono", Ref: "v0.11.0", Alpine: "3.20"},
		{Repo: "umono", Ref: "main", Alpine: "3.21"},
		{Repo: "compono", Ref: "main", Alpine: ""},
		{Repo: "umono", Ref: "v0.10.0", Alpine: "3.25"},
		{Repo: "registry", Ref: "main", Alpine: "3.20", Err: errors.New("govulncheck: timeout")},
		{
			Repo:      "themecore",
			Ref:       "main",
			AlpineErr: errors.New("FROM debian:12: not an Alpine branch"),
		},
		{Repo: "cli", Ref: "main", Alpine: "3.19"},
	}
}

func TestAlpineFindings(t *testing.T) {
	supported := alpineSupported()

	findings, errs := AlpineFindings(alpineRecords(), alpineBranches(), alpineNow())
	want := []AlpineFinding{
		{
			Repo:      "umono",
			Ref:       "main",
			Branch:    "3.21",
			EOL:       time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC),
			Supported: supported,
		},
		{
			Repo:      "umono",
			Ref:       "v0.11.0",
			Branch:    "3.20",
			Ended:     true,
			EOL:       time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
			Supported: supported,
		},
	}
	if !reflect.DeepEqual(findings, want) {
		t.Errorf("AlpineFindings() = %+v, want %+v", findings, want)
	}

	if len(errs) != 2 {
		t.Fatalf("AlpineFindings() errors = %v, want 2 errors", errs)
	}
	if want := "themecore main: read the Alpine branch of the Dockerfile: FROM debian:12: not an Alpine branch"; !strings.Contains(errs[0].Error(), want) {
		t.Errorf("AlpineFindings() error = %q, want it to contain %q", errs[0], want)
	}
	if want := "cli main: check the Alpine branch: 3.19: not an Alpine branch"; !strings.Contains(errs[1].Error(), want) {
		t.Errorf("AlpineFindings() error = %q, want it to contain %q", errs[1], want)
	}
}

func TestAlpineFindingsNoBranches(t *testing.T) {
	findings, errs := AlpineFindings(alpineRecords(), nil, alpineNow())
	if len(findings) != 0 {
		t.Errorf("AlpineFindings() = %+v, want no findings", findings)
	}
	if len(errs) != 1 {
		t.Fatalf("AlpineFindings() errors = %v, want 1 error", errs)
	}
	if want := "themecore main: read the Alpine branch of the Dockerfile: FROM debian:12: not an Alpine branch"; !strings.Contains(errs[0].Error(), want) {
		t.Errorf("AlpineFindings() error = %q, want it to contain %q", errs[0], want)
	}
}

func TestSelectAlpine(t *testing.T) {
	findings, _ := AlpineFindings(alpineRecords(), alpineBranches(), alpineNow())

	t.Run("ending is reported", func(t *testing.T) {
		state := State{Vulns: map[string]map[string]string{}, AlpineEnding: []string{"3.21"}}

		got := SelectAlpine(state, findings)
		want := []AlpineFinding{findings[1]}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SelectAlpine() = %+v, want %+v", got, want)
		}
	})

	t.Run("ended is reported", func(t *testing.T) {
		state := State{Vulns: map[string]map[string]string{}, AlpineEnded: []string{"3.20"}}

		got := SelectAlpine(state, findings)
		want := []AlpineFinding{findings[0]}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SelectAlpine() = %+v, want %+v", got, want)
		}
	})

	t.Run("an empty state selects every finding", func(t *testing.T) {
		got := SelectAlpine(State{}, findings)
		want := findings
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SelectAlpine() = %+v, want %+v", got, want)
		}
	})
}

func TestMarkAlpine(t *testing.T) {
	findings, _ := AlpineFindings(alpineRecords(), alpineBranches(), alpineNow())

	state := State{Vulns: map[string]map[string]string{}, AlpineEnding: []string{"3.18"}}
	next := MarkAlpine(state, findings)
	want := State{
		Vulns:        map[string]map[string]string{},
		AlpineEnding: []string{"3.18", "3.21"},
		AlpineEnded:  []string{"3.20"},
	}
	if !reflect.DeepEqual(next, want) {
		t.Errorf("MarkAlpine() = %+v, want %+v", next, want)
	}

	wantState := State{Vulns: map[string]map[string]string{}, AlpineEnding: []string{"3.18"}}
	if !reflect.DeepEqual(state, wantState) {
		t.Errorf("MarkAlpine() changed state = %+v, want %+v", state, wantState)
	}

	again := MarkAlpine(next, findings)
	if !reflect.DeepEqual(again, want) {
		t.Errorf("MarkAlpine() = %+v, want %+v", again, want)
	}
}
