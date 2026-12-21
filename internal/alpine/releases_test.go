package alpine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestReadBranches(t *testing.T) {
	f, err := os.Open("testdata/releases.json")
	if err != nil {
		t.Fatalf("open testdata/releases.json: %v", err)
	}
	defer f.Close()

	got, err := ReadBranches(f)
	if err != nil {
		t.Fatalf("ReadBranches: %v", err)
	}

	want := []Branch{
		{Name: "3.25", EOL: time.Date(2028, time.November, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "3.24", EOL: time.Date(2028, time.June, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "3.22", EOL: time.Date(2027, time.May, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "3.21", EOL: time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "3.20", EOL: time.Date(2026, time.April, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "2.7", EOL: time.Date(2015, time.November, 1, 0, 0, 0, 0, time.UTC)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ReadBranches = %v, want %v", got, want)
	}
}

func TestReadBranchesMainRepo(t *testing.T) {
	body := `{
		"release_branches": [
			{
				"eol_date": "2030-11-01",
				"rel_branch": "v3.30",
				"repos": [
					{"name": "main", "eol_date": "2030-12-01"},
					{"name": "community"}
				]
			}
		]
	}`

	got, err := ReadBranches(strings.NewReader(body))
	if err != nil {
		t.Fatalf("ReadBranches: %v", err)
	}

	want := []Branch{
		{Name: "3.30", EOL: time.Date(2030, time.December, 1, 0, 0, 0, 0, time.UTC)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ReadBranches = %v, want %v", got, want)
	}
}

func TestReadBranchesInvalid(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			"malformed",
			"{",
			"decode the Alpine branches",
		},
		{
			"no v prefix",
			`{"release_branches": [{"rel_branch": "3.25", "eol_date": "2028-11-01"}]}`,
			"3.25: not an Alpine branch",
		},
		{
			"patch version",
			`{"release_branches": [{"rel_branch": "v3.25.1", "eol_date": "2028-11-01"}]}`,
			"v3.25.1: not an Alpine branch",
		},
		{
			"no end of support",
			`{"release_branches": [{"rel_branch": "v3.25", "repos": [{"name": "main"}]}]}`,
			"v3.25: no end of support",
		},
		{
			"invalid date",
			`{"release_branches": [{"rel_branch": "v3.25", "eol_date": "2028-13-01"}]}`,
			"v3.25:",
		},
		{
			"only edge",
			`{"release_branches": [{"rel_branch": "edge", "repos": [{"name": "main"}]}]}`,
			"no Alpine branch",
		},
		{
			"no release branch",
			`{"release_branches": []}`,
			"no Alpine branch",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ReadBranches(strings.NewReader(tt.body))
			if err == nil {
				t.Fatal("ReadBranches returned no error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "testdata/releases.json")
	}))
	defer srv.Close()

	got, err := Fetch(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	want := []Branch{
		{Name: "3.25", EOL: time.Date(2028, time.November, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "3.24", EOL: time.Date(2028, time.June, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "3.22", EOL: time.Date(2027, time.May, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "3.21", EOL: time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "3.20", EOL: time.Date(2026, time.April, 1, 0, 0, 0, 0, time.UTC)},
		{Name: "2.7", EOL: time.Date(2015, time.November, 1, 0, 0, 0, 0, time.UTC)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Fetch = %v, want %v", got, want)
	}
}

func TestFetchStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), srv.Client(), srv.URL)
	if err == nil {
		t.Fatal("Fetch returned no error")
	}
	if !strings.Contains(err.Error(), "404") {
		t.Errorf("error %q does not contain %q", err, "404")
	}
}
