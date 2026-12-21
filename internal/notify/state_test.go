package notify

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLoadMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")

	state, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if state.Vulns == nil {
		t.Fatal("Load() Vulns = nil, want an empty map")
	}
	if len(state.Vulns) != 0 {
		t.Errorf("Load() Vulns = %v, want an empty map", state.Vulns)
	}
}

func TestSaveAndLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sub")
	path := filepath.Join(dir, "state.json")
	want := State{
		Vulns: map[string]map[string]string{
			"GO-2023-2102": {
				"stdlib":           "v1.21.3",
				"golang.org/x/net": "",
			},
		},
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

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() error = %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Errorf("directory holds %v, want only state.json", names)
	}
}

func TestLoadStateOfV010(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	content := `{"vulns": {"GO-2023-2102": {"stdlib": "v1.21.3"}}, "summary": "2026-11-18T06:00:03Z"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	state, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	want := State{
		Vulns: map[string]map[string]string{
			"GO-2023-2102": {"stdlib": "v1.21.3"},
		},
		Summary: time.Date(2026, 11, 18, 6, 0, 3, 0, time.UTC),
	}
	if !reflect.DeepEqual(state, want) {
		t.Errorf("Load() = %+v, want %+v", state, want)
	}
	if state.Deprecated != nil {
		t.Errorf("Load() Deprecated = %v, want nil", state.Deprecated)
	}
	if state.Retracted != nil {
		t.Errorf("Load() Retracted = %v, want nil", state.Retracted)
	}
	if state.GoEnding != nil {
		t.Errorf("Load() GoEnding = %v, want nil", state.GoEnding)
	}
	if state.GoEnded != nil {
		t.Errorf("Load() GoEnded = %v, want nil", state.GoEnded)
	}
}

func TestSaveAndLoadGo(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	want := State{
		Vulns:    map[string]map[string]string{},
		GoEnding: []string{"go1.26"},
		GoEnded:  []string{"go1.25"},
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

	empty := filepath.Join(dir, "empty.json")
	if err := Save(empty, State{Vulns: map[string]map[string]string{}}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	data, err := os.ReadFile(empty)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if strings.Contains(string(data), "go_ending") {
		t.Errorf("Save() wrote %q, want no go_ending field", string(data))
	}
	if strings.Contains(string(data), "go_ended") {
		t.Errorf("Save() wrote %q, want no go_ended field", string(data))
	}
}

func TestSaveAndLoadAlpine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	want := State{
		Vulns:        map[string]map[string]string{},
		AlpineEnding: []string{"3.21"},
		AlpineEnded:  []string{"3.20"},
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

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if !strings.Contains(string(data), "alpine_ending") {
		t.Errorf("Save() wrote %q, want an alpine_ending field", string(data))
	}
	if !strings.Contains(string(data), "alpine_ended") {
		t.Errorf("Save() wrote %q, want an alpine_ended field", string(data))
	}
}

func TestSaveAndLoadModules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	want := State{
		Vulns:      map[string]map[string]string{},
		Deprecated: []string{"github.com/golang/protobuf"},
		Retracted:  []string{"example.com/both@v0.3.0"},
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
}

func TestSaveAndLoadEmptyState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	if err := Save(path, State{Vulns: map[string]map[string]string{}}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if strings.Contains(string(data), "deprecated") {
		t.Errorf("Save() wrote %q, want no deprecated field", string(data))
	}
	if strings.Contains(string(data), "retracted") {
		t.Errorf("Save() wrote %q, want no retracted field", string(data))
	}
}

func TestLoadCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if _, err := Load(path); err == nil {
		t.Error("Load() error = nil, want an error")
	}
}

func TestLoadUnreadableFile(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil {
		t.Error("Load() error = nil, want an error")
	}
}

func TestLoadRejectsBrokenFiles(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "null", content: "null"},
		{name: "empty object", content: "{}"},
		{name: "misspelled vulns", content: `{"vulnz": {}}`},
		{name: "null vulns", content: `{"vulns": null}`},
		{name: "misspelled summary", content: `{"vulns": {}, "summery": "2026-11-18T06:00:03Z"}`},
		{name: "data after the state", content: `{"vulns": {}} {}`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}

			if _, err := Load(path); err == nil {
				t.Error("Load() error = nil, want an error")
			}
		})
	}
}

func TestLoadEmptyState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"vulns": {}}`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	state, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if state.Vulns == nil {
		t.Fatal("Load() Vulns = nil, want an empty map")
	}
	if len(state.Vulns) != 0 {
		t.Errorf("Load() Vulns = %v, want an empty map", state.Vulns)
	}
	if !state.Summary.IsZero() {
		t.Errorf("Load() Summary = %v, want the zero time", state.Summary)
	}
}

func TestSaveNilVulns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")

	if err := Save(path, State{}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	state, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if state.Vulns == nil {
		t.Error("Load() Vulns = nil, want an empty map")
	}
}

func TestDefaultPath(t *testing.T) {
	t.Run("XDG_STATE_HOME", func(t *testing.T) {
		t.Setenv("XDG_STATE_HOME", "/state")

		got, err := DefaultPath()
		if err != nil {
			t.Fatalf("DefaultPath() error = %v", err)
		}
		if want := "/state/ops/state.json"; got != want {
			t.Errorf("DefaultPath() = %q, want %q", got, want)
		}
	})

	t.Run("home directory", func(t *testing.T) {
		t.Setenv("XDG_STATE_HOME", "relative")
		t.Setenv("HOME", "/home/user")

		got, err := DefaultPath()
		if err != nil {
			t.Fatalf("DefaultPath() error = %v", err)
		}
		if want := "/home/user/.local/state/ops/state.json"; got != want {
			t.Errorf("DefaultPath() = %q, want %q", got, want)
		}
	})
}
