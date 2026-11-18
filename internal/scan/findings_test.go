package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReadVulns(t *testing.T) {
	tests := []struct {
		name  string
		want  []Vuln
		empty bool
	}{
		{
			name: "affected.json",
			want: []Vuln{
				{ID: "GO-2021-0113", Module: "golang.org/x/text", FixedVersion: "v0.3.7"},
				{ID: "GO-2026-6859", Module: "stdlib", FixedVersion: "v1.26.11"},
			},
		},
		{
			name:  "clean.json",
			want:  []Vuln{},
			empty: true,
		},
		{
			name: "nofix.json",
			want: []Vuln{
				{ID: "GO-2022-0635", Module: "github.com/aws/aws-sdk-go"},
				{ID: "GO-2022-0646", Module: "github.com/aws/aws-sdk-go"},
			},
		},
		{
			name: "twomodules.json",
			want: []Vuln{
				{ID: "GO-2023-2102", Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
				{ID: "GO-2023-2102", Module: "stdlib", FixedVersion: "v1.21.3"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join("testdata", tt.name)
			f, err := os.Open(path)
			if err != nil {
				t.Fatalf("os.Open(%q) error = %+v", path, err)
			}
			defer f.Close()

			got, err := ReadVulns(f)
			if err != nil {
				t.Fatalf("ReadVulns() error = %+v", err)
			}

			if tt.empty {
				if len(got) != 0 {
					t.Errorf("ReadVulns() = %+v, want %+v", got, tt.want)
				}
				return
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("ReadVulns() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestReadVulnsInvalidJSON(t *testing.T) {
	_, err := ReadVulns(strings.NewReader("{\"finding\":"))
	want := "non-nil error"
	if err == nil {
		t.Errorf("ReadVulns() error = %+v, want %+v", err, want)
	}
}
