// Package gosupport reads the Go versions that Go supports and tells where a
// toolchain stands in their support.
package gosupport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// URL lists the latest patch of every supported Go minor, and the release
// candidates of the next minor.
const URL = "https://go.dev/dl/?mode=json"

// release is one entry of the JSON array published at URL.
type release struct {
	Version string `json:"version"`
	Stable  bool   `json:"stable"`
}

// ReadSupported decodes a JSON array of releases and returns the versions of
// the stable releases, in the order of the array.
func ReadSupported(r io.Reader) ([]string, error) {
	var releases []release
	if err := json.NewDecoder(r).Decode(&releases); err != nil {
		return nil, fmt.Errorf("decode the Go releases: %w", err)
	}

	var versions []string
	for _, rel := range releases {
		if !rel.Stable {
			continue
		}
		if _, ok := Minor(rel.Version); !ok {
			return nil, fmt.Errorf("%s: not a Go version", rel.Version)
		}
		versions = append(versions, rel.Version)
	}
	if len(versions) == 0 {
		return nil, errors.New("no supported Go version")
	}
	return versions, nil
}

// Fetch gets the releases published at url and returns the versions of the
// stable ones.
func Fetch(ctx context.Context, client *http.Client, url string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}

	return ReadSupported(resp.Body)
}

// Minor returns the minor version of a Go version. ok is false when version
// is not a Go version.
func Minor(version string) (int, bool) {
	rest, ok := strings.CutPrefix(version, "go1.")
	if !ok {
		return 0, false
	}

	digits := 0
	for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
		digits++
	}
	if digits == 0 {
		return 0, false
	}

	minor := 0
	for _, c := range rest[:digits] {
		minor = minor*10 + int(c-'0')
	}
	return minor, true
}
