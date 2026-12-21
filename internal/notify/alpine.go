package notify

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/umono-cms/ops/internal/alpine"
	"github.com/umono-cms/ops/internal/scan"
)

// AlpineFinding is a scanned ref whose base image is near or past the end of
// the support of Alpine.
type AlpineFinding struct {
	Repo string
	Ref  string
	// Branch is the Alpine branch of the base image of the ref's Dockerfile,
	// for example "3.21".
	Branch string
	// Ended is true when the support of the main repository of Branch has
	// ended, and false when it ends within three months.
	Ended bool
	// EOL is the day the support of the main repository of Branch ends.
	EOL time.Time
	// Supported lists the branches whose main repository is still supported.
	Supported []string
}

// Key is what identifies the finding in the state. Each stage of a branch is
// reported once.
func (f AlpineFinding) Key() string {
	return f.Branch
}

// AlpineFindings returns the findings of the records that were scanned
// without an error and that have an Alpine branch, sorted by repo and ref. It
// returns the errors of the records whose Alpine branch could not be read,
// named by their repo and ref.
func AlpineFindings(records []scan.Record, branches []alpine.Branch, now time.Time) ([]AlpineFinding, []error) {
	var findings []AlpineFinding
	var errs []error
	for _, record := range records {
		if record.Err != nil {
			continue
		}
		if record.AlpineErr != nil {
			errs = append(errs, fmt.Errorf("%s %s: read the Alpine branch of the Dockerfile: %w", record.Repo, record.Ref, record.AlpineErr))
			continue
		}
		if record.Alpine == "" {
			continue
		}
		// The branches could not be read, so nothing is checked.
		if branches == nil {
			continue
		}

		branch, stage, err := alpine.Check(record.Alpine, branches, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %s: check the Alpine branch: %w", record.Repo, record.Ref, err))
			continue
		}

		switch stage {
		case alpine.Ending:
			findings = append(findings, AlpineFinding{
				Repo:      record.Repo,
				Ref:       record.Ref,
				Branch:    branch.Name,
				EOL:       branch.EOL,
				Supported: alpine.Supported(branches, now),
			})
		case alpine.Ended:
			findings = append(findings, AlpineFinding{
				Repo:      record.Repo,
				Ref:       record.Ref,
				Branch:    branch.Name,
				Ended:     true,
				EOL:       branch.EOL,
				Supported: alpine.Supported(branches, now),
			})
		case alpine.Current:
			continue
		}
	}

	slices.SortFunc(findings, func(a, b AlpineFinding) int {
		return cmp.Or(
			strings.Compare(a.Repo, b.Repo),
			strings.Compare(a.Ref, b.Ref),
		)
	})

	return findings, errs
}

// SelectAlpine returns the findings that were not reported yet. It does not
// change state.
func SelectAlpine(state State, findings []AlpineFinding) []AlpineFinding {
	ending := make(map[string]bool, len(state.AlpineEnding))
	for _, branch := range state.AlpineEnding {
		ending[branch] = true
	}
	ended := make(map[string]bool, len(state.AlpineEnded))
	for _, branch := range state.AlpineEnded {
		ended[branch] = true
	}

	var selected []AlpineFinding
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

// MarkAlpine returns state with the findings recorded as reported, to save
// after the e-mail of the findings is sent. It does not change state.
func MarkAlpine(state State, findings []AlpineFinding) State {
	next := copyState(state)

	ending := make(map[string]bool, len(next.AlpineEnding))
	for _, branch := range next.AlpineEnding {
		ending[branch] = true
	}
	ended := make(map[string]bool, len(next.AlpineEnded))
	for _, branch := range next.AlpineEnded {
		ended[branch] = true
	}

	for _, finding := range findings {
		if finding.Ended {
			if !ended[finding.Key()] {
				ended[finding.Key()] = true
				next.AlpineEnded = append(next.AlpineEnded, finding.Key())
			}
			continue
		}
		if !ending[finding.Key()] {
			ending[finding.Key()] = true
			next.AlpineEnding = append(next.AlpineEnding, finding.Key())
		}
	}

	slices.Sort(next.AlpineEnding)
	slices.Sort(next.AlpineEnded)

	return next
}
