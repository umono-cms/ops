package notify

import (
	"errors"
	"reflect"
	"testing"

	"github.com/umono-cms/ops/internal/scan"
)

// moduleRecords returns the records with the deprecated modules and retracted
// versions that the module tests use.
func moduleRecords() []scan.Record {
	return []scan.Record{
		{
			Repo: "umono",
			Ref:  "main",
			Modules: []scan.Module{
				{
					Path:       "github.com/golang/protobuf",
					Version:    "v1.5.4",
					Deprecated: "Use google.golang.org/protobuf.",
				},
				{
					Path:       "example.com/both",
					Version:    "v0.3.0",
					Deprecated: "Unmaintained.",
					Retracted:  []string{"Broken.", "Use v0.3.1."},
				},
			},
		},
		{
			Repo: "cli",
			Ref:  "main",
			Modules: []scan.Module{
				{
					Path:      "example.com/both",
					Version:   "v0.3.0",
					Retracted: []string{"Broken."},
				},
			},
		},
		{
			Repo:    "registry",
			Ref:     "main",
			Modules: []scan.Module{{Path: "example.com/ignored", Version: "v1.0.0", Deprecated: "Ignored."}},
			Err:     errors.New("govulncheck: timeout"),
		},
	}
}

func TestModuleFindings(t *testing.T) {
	got := ModuleFindings(moduleRecords())
	want := []ModuleFinding{
		{
			Repo:      "cli",
			Ref:       "main",
			Module:    "example.com/both",
			Version:   "v0.3.0",
			Retracted: true,
			Message:   "Broken.",
		},
		{
			Repo:    "umono",
			Ref:     "main",
			Module:  "example.com/both",
			Version: "v0.3.0",
			Message: "Unmaintained.",
		},
		{
			Repo:      "umono",
			Ref:       "main",
			Module:    "example.com/both",
			Version:   "v0.3.0",
			Retracted: true,
			Message:   "Broken.; Use v0.3.1.",
		},
		{
			Repo:    "umono",
			Ref:     "main",
			Module:  "github.com/golang/protobuf",
			Version: "v1.5.4",
			Message: "Use google.golang.org/protobuf.",
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ModuleFindings() = %+v, want %+v", got, want)
	}
}

func TestModuleFindingKey(t *testing.T) {
	tests := []struct {
		name    string
		finding ModuleFinding
		want    string
	}{
		{
			name: "deprecated",
			finding: ModuleFinding{
				Repo:    "umono",
				Ref:     "main",
				Module:  "example.com/both",
				Version: "v0.3.0",
				Message: "Unmaintained.",
			},
			want: "example.com/both",
		},
		{
			name: "retracted",
			finding: ModuleFinding{
				Repo:      "umono",
				Ref:       "main",
				Module:    "example.com/both",
				Version:   "v0.3.0",
				Retracted: true,
				Message:   "Broken.",
			},
			want: "example.com/both@v0.3.0",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.finding.Key(); got != test.want {
				t.Errorf("Key() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSelectModules(t *testing.T) {
	t.Run("reported modules are skipped", func(t *testing.T) {
		state := State{
			Vulns:      map[string]map[string]string{},
			Deprecated: []string{"github.com/golang/protobuf"},
			Retracted:  []string{"example.com/both@v0.3.0"},
		}

		got := SelectModules(state, moduleRecords())
		want := []ModuleFinding{
			{
				Repo:    "umono",
				Ref:     "main",
				Module:  "example.com/both",
				Version: "v0.3.0",
				Message: "Unmaintained.",
			},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SelectModules() = %+v, want %+v", got, want)
		}
	})

	t.Run("an empty state selects every finding", func(t *testing.T) {
		got := SelectModules(State{Vulns: map[string]map[string]string{}}, moduleRecords())
		want := ModuleFindings(moduleRecords())
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SelectModules() = %+v, want %+v", got, want)
		}
	})

	t.Run("a deprecated module is not selected again", func(t *testing.T) {
		state := State{
			Vulns:      map[string]map[string]string{},
			Deprecated: []string{"example.com/both"},
		}

		got := SelectModules(state, moduleRecords())
		want := []ModuleFinding{
			{
				Repo:      "cli",
				Ref:       "main",
				Module:    "example.com/both",
				Version:   "v0.3.0",
				Retracted: true,
				Message:   "Broken.",
			},
			{
				Repo:      "umono",
				Ref:       "main",
				Module:    "example.com/both",
				Version:   "v0.3.0",
				Retracted: true,
				Message:   "Broken.; Use v0.3.1.",
			},
			{
				Repo:    "umono",
				Ref:     "main",
				Module:  "github.com/golang/protobuf",
				Version: "v1.5.4",
				Message: "Use google.golang.org/protobuf.",
			},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SelectModules() = %+v, want %+v", got, want)
		}
	})
}

func TestMarkModules(t *testing.T) {
	state := State{
		Vulns:      map[string]map[string]string{},
		Deprecated: []string{"z.example/old"},
	}
	findings := ModuleFindings(moduleRecords())

	got := MarkModules(state, findings)
	want := State{
		Vulns:      map[string]map[string]string{},
		Deprecated: []string{"example.com/both", "github.com/golang/protobuf", "z.example/old"},
		Retracted:  []string{"example.com/both@v0.3.0"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("MarkModules() = %+v, want %+v", got, want)
	}

	wantState := State{
		Vulns:      map[string]map[string]string{},
		Deprecated: []string{"z.example/old"},
	}
	if !reflect.DeepEqual(state, wantState) {
		t.Errorf("MarkModules() changed state = %+v, want %+v", state, wantState)
	}
}
