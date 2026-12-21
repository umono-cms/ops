// Package alpine reads the end of support of the Alpine branches and tells
// where the base image of a Dockerfile stands in their support.
package alpine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// URL lists the release branches of Alpine and the end of support of their
// repositories.
const URL = "https://alpinelinux.org/releases.json"

// Branch is a release branch of Alpine.
type Branch struct {
	// Name is the branch as in the tag of the image, for example "3.25".
	Name string
	// EOL is the day the support of the main repository ends, at 00:00 UTC.
	EOL time.Time
}

// releases is the JSON document published at URL.
type releases struct {
	Branches []releaseBranch `json:"release_branches"`
}

// releaseBranch is one entry of the release_branches array.
type releaseBranch struct {
	RelBranch string        `json:"rel_branch"`
	EOLDate   string        `json:"eol_date"`
	Repos     []releaseRepo `json:"repos"`
}

// releaseRepo is one entry of the repos array of a release branch.
type releaseRepo struct {
	Name    string `json:"name"`
	EOLDate string `json:"eol_date"`
}

// eolLayout is the layout of the end of support dates.
const eolLayout = "2006-01-02"

// ReadBranches decodes the release branches published by Alpine and returns
// them in the order of the document. The edge branch is skipped.
func ReadBranches(r io.Reader) ([]Branch, error) {
	var doc releases
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode the Alpine branches: %w", err)
	}

	var branches []Branch
	for _, rel := range doc.Branches {
		if rel.RelBranch == "edge" {
			continue
		}
		name, ok := branchName(rel.RelBranch)
		if !ok {
			return nil, fmt.Errorf("%s: not an Alpine branch", rel.RelBranch)
		}
		eol, err := endOfSupport(rel)
		if err != nil {
			return nil, err
		}
		branches = append(branches, Branch{Name: name, EOL: eol})
	}
	if len(branches) == 0 {
		return nil, errors.New("no Alpine branch")
	}
	return branches, nil
}

// branchName returns the name of a release branch, without its "v" prefix.
// ok is false when relBranch is not a release branch.
func branchName(relBranch string) (string, bool) {
	rest, ok := strings.CutPrefix(relBranch, "v")
	if !ok {
		return "", false
	}

	major, minor, ok := strings.Cut(rest, ".")
	if !ok || major == "" || minor == "" {
		return "", false
	}
	if !digits(major) || !digits(minor) {
		return "", false
	}
	return rest, true
}

// digits reports whether s is made of decimal digits only, and is not empty.
func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// endOfSupport returns the end of support of a release branch: the end of
// support of its main repository when it has one, and the end of support of
// the branch otherwise.
func endOfSupport(rel releaseBranch) (time.Time, error) {
	date := rel.EOLDate
	for _, repo := range rel.Repos {
		if repo.Name == "main" && repo.EOLDate != "" {
			date = repo.EOLDate
			break
		}
	}
	if date == "" {
		return time.Time{}, fmt.Errorf("%s: no end of support", rel.RelBranch)
	}

	eol, err := time.ParseInLocation(eolLayout, date, time.UTC)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: %w", rel.RelBranch, err)
	}
	return eol, nil
}

// Fetch gets the release branches published at url and returns them.
func Fetch(ctx context.Context, client *http.Client, url string) ([]Branch, error) {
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

	return ReadBranches(resp.Body)
}
