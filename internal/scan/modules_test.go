package scan

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReadModules(t *testing.T) {
	path := filepath.Join("testdata", "modules.json")
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("os.Open(%q) error = %+v", path, err)
	}
	defer f.Close()

	want := []Module{
		{
			Path:       "example.com/both",
			Version:    "v0.3.0",
			Deprecated: "This module is no longer maintained.\nUse example.com/next.",
			Retracted:  []string{"retracted by module author"},
		},
		{
			Path:      "example.com/retracted",
			Version:   "v1.2.0",
			Retracted: []string{"Published with a broken API.", "Use v1.2.1."},
		},
		{
			Path:       "github.com/golang/protobuf",
			Version:    "v1.5.4",
			Deprecated: "Use the \"google.golang.org/protobuf\" module instead.",
		},
	}

	got, err := ReadModules(f)
	if err != nil {
		t.Fatalf("ReadModules() error = %+v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ReadModules() = %+v, want %+v", got, want)
	}
}

func TestReadModulesNone(t *testing.T) {
	input := `{"Path": "example.com/x", "Version": "v1.0.0", "Update": {"Path": "example.com/x", "Version": "v1.1.0"}}`

	got, err := ReadModules(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ReadModules() error = %+v", err)
	}
	if got == nil {
		t.Fatalf("ReadModules() = %+v, want non-nil empty slice", got)
	}
	if len(got) != 0 {
		t.Errorf("ReadModules() = %+v, want empty slice", got)
	}
}

func TestReadModulesError(t *testing.T) {
	input := `{"Path": "example.com/x", "Version": "v1.0.0", "Error": {"Err": "module lookup disabled"}}`

	_, err := ReadModules(strings.NewReader(input))
	if err == nil {
		t.Fatalf("ReadModules() error = %+v, want non-nil error", err)
	}
	want := "example.com/x: module lookup disabled"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("ReadModules() error = %+v, want it to contain %+v", err, want)
	}
}

func TestReadModulesInvalid(t *testing.T) {
	_, err := ReadModules(strings.NewReader("{"))
	if err == nil {
		t.Fatalf("ReadModules() error = %+v, want non-nil error", err)
	}
	want := "decode go list output"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("ReadModules() error = %+v, want it to contain %+v", err, want)
	}
}
