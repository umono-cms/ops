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

func markAll(state State, notifications []Notification) State {
	for _, n := range notifications {
		state = Mark(state, n)
	}

	return state
}

func TestSelectNewVulnerabilityInTwoRefs(t *testing.T) {
	vuln := scan.Vuln{ID: "GO-2026-6859", Module: "stdlib", FixedVersion: "v1.26.11"}
	records := []scan.Record{
		rec("umono", "main", vuln),
		rec("umono", "v0.9.3", vuln),
	}
	state := State{Vulns: map[string]map[string]string{}}

	got := Select(state, records)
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
	next := markAll(state, got)
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("markAll() next = %+v, want %+v", next, wantNext)
	}

	got = Select(next, records)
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

	got := Select(state, records)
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
	next := markAll(state, got)
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("markAll() next = %+v, want %+v", next, wantNext)
	}
}

func TestSelectFixedVersionAppears(t *testing.T) {
	state := State{Vulns: map[string]map[string]string{}}
	records := []scan.Record{
		rec("umono", "main", scan.Vuln{ID: "GO-2022-0646", Module: "github.com/aws/aws-sdk-go"}),
	}

	got := Select(state, records)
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
	next := markAll(state, got)
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("markAll() next = %+v, want %+v", next, wantNext)
	}

	got = Select(next, records)
	if len(got) != 0 {
		t.Errorf("Select() = %+v, want %+v", got, []Notification(nil))
	}
	next = markAll(next, got)
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("markAll() next = %+v, want %+v", next, wantNext)
	}

	fixed := []scan.Record{
		rec("umono", "main", scan.Vuln{ID: "GO-2022-0646", Module: "github.com/aws/aws-sdk-go", FixedVersion: "v1.56.0"}),
	}

	got = Select(next, fixed)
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
	next = markAll(next, got)
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("markAll() next = %+v, want %+v", next, wantNext)
	}

	got = Select(next, fixed)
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

	got := Select(state, records)
	want := []Notification(nil)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}

	wantNext := State{Vulns: map[string]map[string]string{
		"GO-2023-2102": {"stdlib": "v1.21.3"},
	}}
	next := markAll(state, got)
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("markAll() next = %+v, want %+v", next, wantNext)
	}

	fixed := []scan.Record{
		rec("umono", "main",
			scan.Vuln{ID: "GO-2023-2102", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
			scan.Vuln{ID: "GO-2023-2102", Module: "stdlib", FixedVersion: "v1.21.3"},
		),
	}

	got = Select(next, fixed)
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
	next = markAll(next, got)
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("markAll() next = %+v, want %+v", next, wantNext)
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

	got := Select(state, records)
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

	got := Select(state, records)
	want := []Notification(nil)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}
	next := markAll(state, got)
	if !reflect.DeepEqual(next, state) {
		t.Errorf("markAll() next = %+v, want %+v", next, state)
	}

	got = Select(next, []scan.Record{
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

	got := Select(state, records)
	_ = markAll(state, got)

	wantState := State{Vulns: map[string]map[string]string{
		"GO-2022-0646": {"github.com/aws/aws-sdk-go": ""},
	}}
	if !reflect.DeepEqual(state, wantState) {
		t.Errorf("Select() or Mark() changed state = %+v, want %+v", state, wantState)
	}

	got = Select(State{}, records)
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

func TestMarkOnlyTheSentNotification(t *testing.T) {
	state := State{Vulns: map[string]map[string]string{}}
	records := []scan.Record{
		rec("umono", "main",
			scan.Vuln{ID: "GO-2023-2102", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
			scan.Vuln{ID: "GO-2023-2102", Module: "stdlib", FixedVersion: "v1.21.3"},
			scan.Vuln{ID: "GO-2026-6859", Module: "stdlib", FixedVersion: "v1.26.11"},
		),
	}

	got := Select(state, records)
	if len(got) != 2 {
		t.Fatalf("Select() = %+v, want 2 notifications", got)
	}
	unsent := got[0]

	// The e-mail of got[0] could not be sent, so only got[1] is marked.
	next := Mark(state, got[1])
	wantNext := State{Vulns: map[string]map[string]string{
		"GO-2026-6859": {"stdlib": "v1.26.11"},
	}}
	if !reflect.DeepEqual(next, wantNext) {
		t.Errorf("Mark() next = %+v, want %+v", next, wantNext)
	}

	got = Select(next, records)
	want := []Notification{unsent}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Select() = %+v, want %+v", got, want)
	}
}

func TestMarkKeepsAReportedFixedVersion(t *testing.T) {
	state := State{Vulns: map[string]map[string]string{
		"GO-2023-2102": {"stdlib": "v1.21.3"},
	}}
	n := Notification{
		ID:       "GO-2023-2102",
		NewFixes: []string{"golang.org/x/net"},
		Affected: []Affected{
			{Repo: "umono", Ref: "main", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
			{Repo: "umono", Ref: "main", Module: "stdlib", FixedVersion: "v1.21.4"},
		},
	}

	got := Mark(state, n)
	want := State{Vulns: map[string]map[string]string{
		"GO-2023-2102": {
			"golang.org/x/net": "v0.17.0",
			"stdlib":           "v1.21.3",
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Mark() = %+v, want %+v", got, want)
	}
}

func TestMarkWithoutAState(t *testing.T) {
	n := Notification{
		ID:  "GO-2022-0646",
		New: true,
		Affected: []Affected{
			{Repo: "umono", Ref: "main", Module: "github.com/aws/aws-sdk-go"},
		},
	}

	var got State
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("Mark() panicked: %v", r)
			}
		}()
		got = Mark(State{}, n)
	}()

	want := State{Vulns: map[string]map[string]string{
		"GO-2022-0646": {"github.com/aws/aws-sdk-go": ""},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Mark() = %+v, want %+v", got, want)
	}
}
