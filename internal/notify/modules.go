package notify

import (
	"cmp"
	"slices"
	"strings"

	"github.com/umono-cms/ops/internal/scan"
)

// ModuleFinding is a deprecated module or a retracted version that a
// scanned ref uses.
type ModuleFinding struct {
	Repo    string
	Ref     string
	Module  string
	Version string
	// Retracted is true for a retracted version and false for a deprecated
	// module.
	Retracted bool
	// Message is the owner's message: the deprecation message, or the
	// reasons of the retraction joined by "; ".
	Message string
}

// Key is what identifies the finding in the state. A deprecated module is
// reported once, whatever its version; a retracted version once per version.
func (f ModuleFinding) Key() string {
	if f.Retracted {
		return f.Module + "@" + f.Version
	}
	return f.Module
}

// ModuleFindings returns the deprecated modules and retracted versions of the
// records that were scanned without an error, sorted by repo, ref and module,
// the deprecated module before the retracted version of the same module.
func ModuleFindings(records []scan.Record) []ModuleFinding {
	var findings []ModuleFinding
	for _, record := range records {
		if record.Err != nil {
			continue
		}

		for _, module := range record.Modules {
			if module.Deprecated != "" {
				findings = append(findings, ModuleFinding{
					Repo:    record.Repo,
					Ref:     record.Ref,
					Module:  module.Path,
					Version: module.Version,
					Message: module.Deprecated,
				})
			}
			if len(module.Retracted) > 0 {
				findings = append(findings, ModuleFinding{
					Repo:      record.Repo,
					Ref:       record.Ref,
					Module:    module.Path,
					Version:   module.Version,
					Retracted: true,
					Message:   strings.Join(module.Retracted, "; "),
				})
			}
		}
	}

	slices.SortFunc(findings, func(a, b ModuleFinding) int {
		return cmp.Or(
			strings.Compare(a.Repo, b.Repo),
			strings.Compare(a.Ref, b.Ref),
			strings.Compare(a.Module, b.Module),
			compareRetracted(a, b),
		)
	})

	return findings
}

// compareRetracted puts the deprecated module before the retracted version.
func compareRetracted(a, b ModuleFinding) int {
	switch {
	case a.Retracted == b.Retracted:
		return 0
	case a.Retracted:
		return 1
	default:
		return -1
	}
}

// SelectModules returns the findings that were not reported yet. It does not
// change state.
func SelectModules(state State, records []scan.Record) []ModuleFinding {
	deprecated := make(map[string]bool, len(state.Deprecated))
	for _, module := range state.Deprecated {
		deprecated[module] = true
	}
	retracted := make(map[string]bool, len(state.Retracted))
	for _, version := range state.Retracted {
		retracted[version] = true
	}

	var selected []ModuleFinding
	for _, finding := range ModuleFindings(records) {
		if finding.Retracted {
			if retracted[finding.Key()] {
				continue
			}
		} else if deprecated[finding.Key()] {
			continue
		}
		selected = append(selected, finding)
	}

	return selected
}

// MarkModules returns state with the findings recorded as reported, to save
// after the e-mail of the findings is sent. It does not change state.
func MarkModules(state State, findings []ModuleFinding) State {
	next := copyState(state)

	deprecated := make(map[string]bool, len(next.Deprecated))
	for _, module := range next.Deprecated {
		deprecated[module] = true
	}
	retracted := make(map[string]bool, len(next.Retracted))
	for _, version := range next.Retracted {
		retracted[version] = true
	}

	for _, finding := range findings {
		if finding.Retracted {
			if !retracted[finding.Key()] {
				retracted[finding.Key()] = true
				next.Retracted = append(next.Retracted, finding.Key())
			}
			continue
		}
		if !deprecated[finding.Key()] {
			deprecated[finding.Key()] = true
			next.Deprecated = append(next.Deprecated, finding.Key())
		}
	}

	slices.Sort(next.Deprecated)
	slices.Sort(next.Retracted)

	return next
}
