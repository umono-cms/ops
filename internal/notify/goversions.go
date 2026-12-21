package notify

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/umono-cms/ops/internal/gosupport"
	"github.com/umono-cms/ops/internal/scan"
)

// GoFinding is a scanned ref whose toolchain is near or past the end of the
// support of Go.
type GoFinding struct {
	Repo      string
	Ref       string
	Toolchain string
	// Ended is true when the minor of Toolchain is no longer supported, and
	// false when its support ends with the next minor.
	Ended bool
	// Supported lists the supported Go versions, as go.dev gives them.
	Supported []string
}

// Key is what identifies the finding in the state. Each stage of a minor is
// reported once, whatever the patch.
func (f GoFinding) Key() string {
	minor, _ := gosupport.Minor(f.Toolchain)
	return fmt.Sprintf("go1.%d", minor)
}

// GoFindings returns the findings of the records that were scanned without an
// error and that have a toolchain, sorted by repo and ref. It returns the
// errors of the records whose toolchain is not a Go version, named by their
// repo and ref.
func GoFindings(records []scan.Record, supported []string) ([]GoFinding, []error) {
	var findings []GoFinding
	var errs []error
	for _, record := range records {
		if record.Err != nil {
			continue
		}
		if record.Toolchain == "" {
			continue
		}

		stage, err := gosupport.Check(record.Toolchain, supported)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %s: check the Go version: %w", record.Repo, record.Ref, err))
			continue
		}

		switch stage {
		case gosupport.Ending:
			findings = append(findings, GoFinding{
				Repo:      record.Repo,
				Ref:       record.Ref,
				Toolchain: record.Toolchain,
				Supported: supported,
			})
		case gosupport.Ended:
			findings = append(findings, GoFinding{
				Repo:      record.Repo,
				Ref:       record.Ref,
				Toolchain: record.Toolchain,
				Ended:     true,
				Supported: supported,
			})
		case gosupport.Current:
			continue
		}
	}

	slices.SortFunc(findings, func(a, b GoFinding) int {
		return cmp.Or(
			strings.Compare(a.Repo, b.Repo),
			strings.Compare(a.Ref, b.Ref),
		)
	})

	return findings, errs
}

// SelectGo returns the findings that were not reported yet. It does not
// change state.
func SelectGo(state State, findings []GoFinding) []GoFinding {
	ending := make(map[string]bool, len(state.GoEnding))
	for _, minor := range state.GoEnding {
		ending[minor] = true
	}
	ended := make(map[string]bool, len(state.GoEnded))
	for _, minor := range state.GoEnded {
		ended[minor] = true
	}

	var selected []GoFinding
	for _, finding := range findings {
		if finding.Ended {
			if ended[finding.Key()] {
				continue
			}
		} else if ending[finding.Key()] {
			continue
		}
		selected = append(selected, finding)
	}

	return selected
}

// MarkGo returns state with the findings recorded as reported, to save after
// the e-mail of the findings is sent. It does not change state.
func MarkGo(state State, findings []GoFinding) State {
	next := copyState(state)

	ending := make(map[string]bool, len(next.GoEnding))
	for _, minor := range next.GoEnding {
		ending[minor] = true
	}
	ended := make(map[string]bool, len(next.GoEnded))
	for _, minor := range next.GoEnded {
		ended[minor] = true
	}

	for _, finding := range findings {
		if finding.Ended {
			if !ended[finding.Key()] {
				ended[finding.Key()] = true
				next.GoEnded = append(next.GoEnded, finding.Key())
			}
			continue
		}
		if !ending[finding.Key()] {
			ending[finding.Key()] = true
			next.GoEnding = append(next.GoEnding, finding.Key())
		}
	}

	slices.Sort(next.GoEnding)
	slices.Sort(next.GoEnded)

	return next
}
