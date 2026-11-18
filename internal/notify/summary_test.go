package notify

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSummaryDueWithoutASummary(t *testing.T) {
	state := State{Vulns: map[string]map[string]string{}}
	now := time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC)

	if !SummaryDue(state, now) {
		t.Error("SummaryDue() = false, want true")
	}
}

func TestSummaryDue(t *testing.T) {
	trt := time.FixedZone("TRT", 3*60*60)

	tests := []struct {
		name string
		last time.Time
		now  time.Time
		want bool
	}{
		{
			name: "seven dates later, seconds earlier",
			last: time.Date(2026, 11, 18, 6, 0, 5, 0, time.UTC),
			now:  time.Date(2026, 11, 25, 6, 0, 1, 0, time.UTC),
			want: true,
		},
		{
			name: "seven dates later, before midnight",
			last: time.Date(2026, 11, 18, 23, 59, 0, 0, time.UTC),
			now:  time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC),
			want: true,
		},
		{
			name: "six dates later",
			last: time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC),
			now:  time.Date(2026, 11, 24, 23, 59, 59, 0, time.UTC),
			want: false,
		},
		{
			name: "the same day",
			last: time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC),
			now:  time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC),
			want: false,
		},
		{
			name: "the last summary is in another zone",
			last: time.Date(2026, 11, 19, 1, 0, 0, 0, trt),
			now:  time.Date(2026, 11, 25, 0, 30, 0, 0, time.UTC),
			want: true,
		},
		{
			name: "much later",
			last: time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC),
			now:  time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC),
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := State{
				Vulns:   map[string]map[string]string{},
				Summary: tt.last,
			}

			if got := SummaryDue(state, tt.now); got != tt.want {
				t.Errorf("SummaryDue() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMarkSummary(t *testing.T) {
	trt := time.FixedZone("TRT", 3*60*60)
	state := State{Vulns: map[string]map[string]string{
		"GO-2026-6859": {"stdlib": "v1.26.11"},
	}}

	next := MarkSummary(state, time.Date(2026, 11, 18, 9, 0, 0, 0, trt))

	want := time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC)
	if !next.Summary.Equal(want) {
		t.Errorf("MarkSummary() Summary = %v, want %v", next.Summary, want)
	}
	if next.Summary.Location() != time.UTC {
		t.Errorf("MarkSummary() Summary location = %v, want %v", next.Summary.Location(), time.UTC)
	}
	if !reflect.DeepEqual(next.Vulns, state.Vulns) {
		t.Errorf("MarkSummary() Vulns = %v, want %v", next.Vulns, state.Vulns)
	}
	if !state.Summary.IsZero() {
		t.Errorf("MarkSummary() changed the state Summary = %v, want the zero time", state.Summary)
	}

	if SummaryDue(next, time.Date(2026, 11, 24, 23, 0, 0, 0, time.UTC)) {
		t.Error("SummaryDue() = true, want false")
	}
	if !SummaryDue(next, time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)) {
		t.Error("SummaryDue() = false, want true")
	}
}

func TestMarkKeepsTheSummary(t *testing.T) {
	s := State{
		Vulns:   map[string]map[string]string{},
		Summary: time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC),
	}

	next := Mark(s, Notification{
		ID:  "GO-2026-6859",
		New: true,
		Affected: []Affected{
			{Repo: "cli", Ref: "main", Module: "stdlib", FixedVersion: "v1.26.11"},
		},
	})

	if !next.Summary.Equal(s.Summary) {
		t.Errorf("Mark() Summary = %v, want %v", next.Summary, s.Summary)
	}
}

func TestSaveAndLoadSummary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	want := State{
		Vulns: map[string]map[string]string{
			"GO-2026-6859": {"stdlib": "v1.26.11"},
		},
		Summary: time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC),
	}

	if err := Save(path, want); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Load() = %+v, want %+v", got, want)
	}

	// A state without a summary does not write the field at all.
	plain := filepath.Join(dir, "plain.json")
	if err := Save(plain, State{Vulns: map[string]map[string]string{}}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	data, err := os.ReadFile(plain)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if strings.Contains(string(data), "summary") {
		t.Errorf("Save() wrote %s, want no summary field", data)
	}
}
