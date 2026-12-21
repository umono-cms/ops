package gosupport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestReadSupported(t *testing.T) {
	f, err := os.Open("testdata/dl.json")
	if err != nil {
		t.Fatalf("open testdata/dl.json: %v", err)
	}
	defer f.Close()

	got, err := ReadSupported(f)
	if err != nil {
		t.Fatalf("ReadSupported: %v", err)
	}

	want := []string{"go1.27.5", "go1.26.12"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ReadSupported = %v, want %v", got, want)
	}
}

func TestReadSupportedNoStable(t *testing.T) {
	body := `[{"version": "go1.28rc1", "stable": false}]`

	_, err := ReadSupported(strings.NewReader(body))
	if err == nil {
		t.Fatal("ReadSupported returned no error")
	}
	if !strings.Contains(err.Error(), "no supported Go version") {
		t.Errorf("error %q does not contain %q", err, "no supported Go version")
	}
}

func TestReadSupportedInvalid(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"malformed", "[", "decode the Go releases"},
		{"not a version", `[{"version": "devel", "stable": true}]`, "devel: not a Go version"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ReadSupported(strings.NewReader(tt.body))
			if err == nil {
				t.Fatal("ReadSupported returned no error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "testdata/dl.json")
	}))
	defer srv.Close()

	got, err := Fetch(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	want := []string{"go1.27.5", "go1.26.12"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Fetch = %v, want %v", got, want)
	}
}

func TestFetchStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), srv.Client(), srv.URL)
	if err == nil {
		t.Fatal("Fetch returned no error")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error %q does not contain %q", err, "500")
	}
}

func TestMinor(t *testing.T) {
	tests := []struct {
		version string
		want    int
		ok      bool
	}{
		{"go1.27.5", 27, true},
		{"go1.27", 27, true},
		{"go1.28rc1", 28, true},
		{"go1.9", 9, true},
		{"go2.0", 0, false},
		{"devel", 0, false},
		{"go1.", 0, false},
		{"", 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			got, ok := Minor(tt.version)
			if got != tt.want || ok != tt.ok {
				t.Errorf("Minor(%q) = %d, %v, want %d, %v", tt.version, got, ok, tt.want, tt.ok)
			}
		})
	}
}
