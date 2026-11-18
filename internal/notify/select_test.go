package notify

import (
	"errors"
	"reflect"
	"testing"

	"github.com/umono-cms/ops/internal/scan"
)

func rec(repo, ref string, vulns ...scan.Vuln) scan.Record {
	return scan.Record{Repo: repo, Ref: ref, Vulns: vulns}
}

func TestSelectNewVulnerabilityInTwoRefs(t *testing.T) {
	vuln := scan.Vuln{ID: "GO-2026-6859", Module: "stdlib", FixedVersion: "v1.26.11"}
	records := []scan.Record{
		rec("umono", "main", vuln),
		rec("umono", "v0.9.3", vuln),
	}
	state := State{Vulns: map[string]map[string]string{}}

	got, next := Select(state, records)
	want := []Notification{{
		ID:  "GO-2026-6859",
		New: true,
		Affected: []Affected{
			{Repo: "umono", Ref: "main", Module: "stdlib", FixedVersion: "v1.26.11"},
			{Repo: "umono", Ref: "v0.9.3", Module: "stdlib", FixedVersion: "v1.26.11"},
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}

	wantNext := State{Vulns: map[string]map[string]string{
		"GO-2026-6859": {"stdlib": "v1.26.11"},
	}}
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("Select() next = %+v, want %+v", next, wantNext)
	}

	got, _ = Select(next, records)
	if len(got) != 0 {
		t.Errorf("Select() = %+v, want %+v", got, []Notification(nil))
	}
}

func TestSelectNewVulnerabilityInTwoModules(t *testing.T) {
	records := []scan.Record{
		rec("umono", "main",
			scan.Vuln{ID: "GO-2023-2102", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
			scan.Vuln{ID: "GO-2023-2102", Module: "stdlib", FixedVersion: "v1.21.3"},
		),
	}
	state := State{Vulns: map[string]map[string]string{}}

	got, next := Select(state, records)
	want := []Notification{{
		ID:  "GO-2023-2102",
		New: true,
		Affected: []Affected{
			{Repo: "umono", Ref: "main", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
			{Repo: "umono", Ref: "main", Module: "stdlib", FixedVersion: "v1.21.3"},
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}

	wantNext := State{Vulns: map[string]map[string]string{
		"GO-2023-2102": {
			"golang.org/x/net": "v0.17.0",
			"stdlib":           "v1.21.3",
		},
	}}
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("Select() next = %+v, want %+v", next, wantNext)
	}
}

func TestSelectFixedVersionAppears(t *testing.T) {
	state := State{Vulns: map[string]map[string]string{}}
	records := []scan.Record{
		rec("umono", "main", scan.Vuln{ID: "GO-2022-0646", Module: "github.com/aws/aws-sdk-go"}),
	}

	got, next := Select(state, records)
	want := []Notification{{
		ID:  "GO-2022-0646",
		New: true,
		Affected: []Affected{
			{Repo: "umono", Ref: "main", Module: "github.com/aws/aws-sdk-go"},
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}

	wantNext := State{Vulns: map[string]map[string]string{
		"GO-2022-0646": {"github.com/aws/aws-sdk-go": ""},
	}}
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("Select() next = %+v, want %+v", next, wantNext)
	}

	got, next = Select(next, records)
	if len(got) != 0 {
		t.Errorf("Select() = %+v, want %+v", got, []Notification(nil))
	}
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("Select() next = %+v, want %+v", next, wantNext)
	}

	fixed := []scan.Record{
		rec("umono", "main", scan.Vuln{ID: "GO-2022-0646", Module: "github.com/aws/aws-sdk-go", FixedVersion: "v1.56.0"}),
	}

	got, next = Select(next, fixed)
	want = []Notification{{
		ID:       "GO-2022-0646",
		New:      false,
		NewFixes: []string{"github.com/aws/aws-sdk-go"},
		Affected: []Affected{
			{Repo: "umono", Ref: "main", Module: "github.com/aws/aws-sdk-go", FixedVersion: "v1.56.0"},
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}

	wantNext = State{Vulns: map[string]map[string]string{
		"GO-2022-0646": {"github.com/aws/aws-sdk-go": "v1.56.0"},
	}}
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("Select() next = %+v, want %+v", next, wantNext)
	}

	got, _ = Select(next, fixed)
	if len(got) != 0 {
		t.Errorf("Select() = %+v, want %+v", got, []Notification(nil))
	}
}

func TestSelectFixedVersionOfASecondModuleAppears(t *testing.T) {
	state := State{Vulns: map[string]map[string]string{
		"GO-2023-2102": {"stdlib": "v1.21.3"},
	}}
	records := []scan.Record{
		rec("umono", "main",
			scan.Vuln{ID: "GO-2023-2102", Module: "golang.org/x/net"},
			scan.Vuln{ID: "GO-2023-2102", Module: "stdlib", FixedVersion: "v1.21.3"},
		),
	}

	got, next := Select(state, records)
	want := []Notification(nil)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}

	wantNext := State{Vulns: map[string]map[string]string{
		"GO-2023-2102": {
			"golang.org/x/net": "",
			"stdlib":           "v1.21.3",
		},
	}}
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("Select() next = %+v, want %+v", next, wantNext)
	}

	fixed := []scan.Record{
		rec("umono", "main",
			scan.Vuln{ID: "GO-2023-2102", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
			scan.Vuln{ID: "GO-2023-2102", Module: "stdlib", FixedVersion: "v1.21.3"},
		),
	}

	got, next = Select(next, fixed)
	want = []Notification{{
		ID:       "GO-2023-2102",
		New:      false,
		NewFixes: []string{"golang.org/x/net"},
		Affected: []Affected{
			{Repo: "umono", Ref: "main", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
			{Repo: "umono", Ref: "main", Module: "stdlib", FixedVersion: "v1.21.3"},
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}

	wantNext = State{Vulns: map[string]map[string]string{
		"GO-2023-2102": {
			"golang.org/x/net": "v0.17.0",
			"stdlib":           "v1.21.3",
		},
	}}
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("Select() next = %+v, want %+v", next, wantNext)
	}
}

func TestSelectKnownVulnerabilityInANewModuleWithAFix(t *testing.T) {
	state := State{Vulns: map[string]map[string]string{
		"GO-2023-2102": {"stdlib": "v1.21.3"},
	}}
	records := []scan.Record{
		rec("registry", "main",
			scan.Vuln{ID: "GO-2023-2102", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
		),
	}

	got, _ := Select(state, records)
	want := []Notification{{
		ID:       "GO-2023-2102",
		New:      false,
		NewFixes: []string{"golang.org/x/net"},
		Affected: []Affected{
			{Repo: "registry", Ref: "main", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}
}

func TestSelectRefThatCouldNotBeScanned(t *testing.T) {
	state := State{Vulns: map[string]map[string]string{
		"GO-2026-6859": {"stdlib": "v1.26.11"},
	}}
	records := []scan.Record{
		{Repo: "cli", Ref: "main", Err: errors.New("govulncheck: timeout")},
	}

	got, next := Select(state, records)
	want := []Notification(nil)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}
	if !reflect.DeepEqual(next, state) {
		t.Errorf("Select() next = %+v, want %+v", next, state)
	}

	got, _ = Select(next, []scan.Record{
		rec("cli", "main",
			scan.Vuln{ID: "GO-2026-6859", Module: "stdlib", FixedVersion: "v1.26.11"},
		),
	})
	want = []Notification(nil)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}
}

func TestSelectDoesNotChangeState(t *testing.T) {
	state := State{Vulns: map[string]map[string]string{
		"GO-2022-0646": {"github.com/aws/aws-sdk-go": ""},
	}}
	records := []scan.Record{
		rec("umono", "main",
			scan.Vuln{ID: "GO-2022-0646", Module: "github.com/aws/aws-sdk-go", FixedVersion: "v1.56.0"},
			scan.Vuln{ID: "GO-2026-6859", Module: "stdlib", FixedVersion: "v1.26.11"},
		),
	}

	_, _ = Select(state, records)

	wantState := State{Vulns: map[string]map[string]string{
		"GO-2022-0646": {"github.com/aws/aws-sdk-go": ""},
	}}
	if !reflect.DeepEqual(state, wantState) {
		t.Errorf("Select() state = %+v, want %+v", state, wantState)
	}

	got, _ := Select(State{}, records)
	want := []Notification{
		{
			ID:  "GO-2022-0646",
			New: true,
			Affected: []Affected{
				{Repo: "umono", Ref: "main", Module: "github.com/aws/aws-sdk-go", FixedVersion: "v1.56.0"},
			},
		},
		{
			ID:  "GO-2026-6859",
			New: true,
			Affected: []Affected{
				{Repo: "umono", Ref: "main", Module: "stdlib", FixedVersion: "v1.26.11"},
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}
}
