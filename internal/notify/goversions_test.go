package notify

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/umono-cms/ops/internal/scan"
)

// goRecords returns the records with the toolchains that the Go tests use.
func goRecords() []scan.Record {
	return []scan.Record{
		{Repo: "umono", Ref: "main", Toolchain: "go1.27.5"},
		{Repo: "umono", Ref: "v0.10.0", Toolchain: "go1.26.12"},
		{Repo: "cli", Ref: "main", Toolchain: "go1.25.8"},
		{Repo: "compono", Ref: "v0.8.0", Toolchain: ""},
		{Repo: "registry", Ref: "main", Toolchain: "go1.24.1", Err: errors.New("govulncheck: timeout")},
		{Repo: "themecore", Ref: "main", Toolchain: "devel"},
	}
}

// goSupported returns the supported Go versions that the Go tests use.
func goSupported() []string {
	return []string{"go1.27.5", "go1.26.12"}
}

func TestGoFindings(t *testing.T) {
	supported := goSupported()

	findings, errs := GoFindings(goRecords(), supported)
	want := []GoFinding{
		{
			Repo:      "cli",
			Ref:       "main",
			Toolchain: "go1.25.8",
			Ended:     true,
			Supported: supported,
		},
		{
			Repo:      "umono",
			Ref:       "v0.10.0",
			Toolchain: "go1.26.12",
			Supported: supported,
		},
	}
	if !reflect.DeepEqual(findings, want) {
		t.Errorf("GoFindings() = %+v, want %+v", findings, want)
	}

	if len(errs) != 1 {
		t.Fatalf("GoFindings() errors = %v, want 1 error", errs)
	}
	if want := "themecore main: check the Go version: devel: not a Go version"; !strings.Contains(errs[0].Error(), want) {
		t.Errorf("GoFindings() error = %q, want it to contain %q", errs[0], want)
	}
}

func TestGoFindingsNoSupported(t *testing.T) {
	findings, errs := GoFindings(goRecords(), nil)
	if len(findings) != 0 {
		t.Errorf("GoFindings() = %+v, want no findings", findings)
	}
	if len(errs) != 1 {
		t.Errorf("GoFindings() errors = %v, want 1 error", errs)
	}
}

func TestGoFindingKey(t *testing.T) {
	tests := []struct {
		toolchain string
		want      string
	}{
		{toolchain: "go1.26.12", want: "go1.26"},
		{toolchain: "go1.26.0", want: "go1.26"},
		{toolchain: "go1.9.2", want: "go1.9"},
	}

	for _, test := range tests {
		t.Run(test.toolchain, func(t *testing.T) {
			finding := GoFinding{Toolchain: test.toolchain}
			if got := finding.Key(); got != test.want {
				t.Errorf("Key() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSelectGo(t *testing.T) {
	supported := goSupported()
	findings, _ := GoFindings(goRecords(), supported)

	t.Run("ended is reported", func(t *testing.T) {
		state := State{Vulns: map[string]map[string]string{}, GoEnded: []string{"go1.25"}}

		got := SelectGo(state, findings)
		want := []GoFinding{findings[1]}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SelectGo() = %+v, want %+v", got, want)
		}
	})

	t.Run("ending does not cover ended", func(t *testing.T) {
		state := State{Vulns: map[string]map[string]string{}, GoEnding: []string{"go1.25"}}

		got := SelectGo(state, findings)
		want := findings
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SelectGo() = %+v, want %+v", got, want)
		}
	})

	t.Run("empty state", func(t *testing.T) {
		got := SelectGo(State{}, findings)
		want := findings
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SelectGo() = %+v, want %+v", got, want)
		}
	})
}

func TestMarkGo(t *testing.T) {
	supported := goSupported()
	findings, _ := GoFindings(goRecords(), supported)
	findings = append(findings, GoFinding{
		Repo:      "registry",
		Ref:       "main",
		Toolchain: "go1.26.11",
		Supported: supported,
	})

	state := State{Vulns: map[string]map[string]string{}, GoEnding: []string{"go1.24"}}
	next := MarkGo(state, findings)
	want := State{
		Vulns:    map[string]map[string]string{},
		GoEnding: []string{"go1.24", "go1.26"},
		GoEnded:  []string{"go1.25"},
	}
	if !reflect.DeepEqual(next, want) {
		t.Errorf("MarkGo() = %+v, want %+v", next, want)
	}

	wantState := State{Vulns: map[string]map[string]string{}, GoEnding: []string{"go1.24"}}
	if !reflect.DeepEqual(state, wantState) {
		t.Errorf("MarkGo() changed state = %+v, want %+v", state, wantState)
	}
}
