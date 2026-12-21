package alpine

import (
	"fmt"
	"time"
)

// Stage is where a release branch stands in the support of Alpine.
type Stage int

const (
	// Current is a branch whose main repository is supported for more
	// than three months.
	Current Stage = iota
	// Ending is a branch whose main repository is supported for less than
	// three months.
	Ending
	// Ended is a branch whose main repository is no longer supported.
	Ended
)

// Check returns the branch named name and its stage in the support of
// Alpine. branches lists the release branches of Alpine. It is an error when
// branches has no branch named name.
func Check(name string, branches []Branch, now time.Time) (Branch, Stage, error) {
	for _, branch := range branches {
		if branch.Name != name {
			continue
		}
		eol := branch.EOL
		switch {
		case !now.Before(eol):
			return branch, Ended, nil
		case !now.Before(eol.AddDate(0, -3, 0)):
			return branch, Ending, nil
		}
		return branch, Current, nil
	}
	return Branch{}, Current, fmt.Errorf("%s: not an Alpine branch", name)
}

// Supported returns the names of the branches whose main repository is
// still supported at now, in the order of branches.
func Supported(branches []Branch, now time.Time) []string {
	var names []string
	for _, branch := range branches {
		if branch.EOL.After(now) {
			names = append(names, branch.Name)
		}
	}
	return names
}
