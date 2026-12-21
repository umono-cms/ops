package notify

import (
	"cmp"
	"slices"
	"strings"

	"github.com/umono-cms/ops/internal/scan"
)

// Affected is a ref and module that a vulnerability affects.
type Affected struct {
	Repo         string
	Ref          string
	Module       string
	FixedVersion string
}

// Notification is one e-mail about one vulnerability.
type Notification struct {
	ID string
	// New is true when the vulnerability is seen for the first time.
	New bool
	// NewFixes lists the modules whose fixed version is seen for the first
	// time, sorted. It is empty for a new vulnerability.
	NewFixes []string
	// Affected lists every ref and module the vulnerability affects in this
	// scan, sorted by repo, ref and module.
	Affected []Affected
}

// Select decides which vulnerabilities of records produce a notification. It
// does not change state.
func Select(state State, records []scan.Record) []Notification {
	affected := map[string][]Affected{}
	fixed := map[string]map[string]string{}
	for _, record := range records {
		if record.Err != nil {
			continue
		}

		for _, vuln := range record.Vulns {
			affected[vuln.ID] = append(affected[vuln.ID], Affected{
				Repo:         record.Repo,
				Ref:          record.Ref,
				Module:       vuln.Module,
				FixedVersion: vuln.FixedVersion,
			})

			versions, ok := fixed[vuln.ID]
			if !ok {
				versions = map[string]string{}
				fixed[vuln.ID] = versions
			}
			if versions[vuln.Module] == "" {
				versions[vuln.Module] = vuln.FixedVersion
			}
		}
	}

	ids := make([]string, 0, len(affected))
	for id := range affected {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	var notifications []Notification
	for _, id := range ids {
		entries := affected[id]
		slices.SortFunc(entries, func(a, b Affected) int {
			return cmp.Or(
				strings.Compare(a.Repo, b.Repo),
				strings.Compare(a.Ref, b.Ref),
				strings.Compare(a.Module, b.Module),
			)
		})

		reported, known := state.Vulns[id]
		if !known {
			notifications = append(notifications, Notification{
				ID:       id,
				New:      true,
				Affected: entries,
			})
			continue
		}

		var newFixes []string
		for module, version := range fixed[id] {
			if reported[module] != "" {
				continue
			}
			if version != "" {
				newFixes = append(newFixes, module)
			}
		}
		if len(newFixes) == 0 {
			continue
		}
		slices.Sort(newFixes)

		notifications = append(notifications, Notification{
			ID:       id,
			NewFixes: newFixes,
			Affected: entries,
		})
	}

	return notifications
}

// Mark returns state with n recorded as reported, to save after the e-mail of
// n is sent. Only n's vulnerability changes, so a notification that could not
// be sent is selected again. It does not change state.
func Mark(state State, n Notification) State {
	next := copyState(state)

	modules, ok := next.Vulns[n.ID]
	if !ok {
		modules = map[string]string{}
		next.Vulns[n.ID] = modules
	}

	for _, a := range n.Affected {
		if modules[a.Module] == "" {
			modules[a.Module] = a.FixedVersion
		}
	}

	return next
}

// copyState copies the state, including the maps, so that Select and Mark
// never change the state they got.
func copyState(state State) State {
	next := State{
		Vulns:        make(map[string]map[string]string, len(state.Vulns)),
		Deprecated:   slices.Clone(state.Deprecated),
		Retracted:    slices.Clone(state.Retracted),
		GoEnding:     slices.Clone(state.GoEnding),
		GoEnded:      slices.Clone(state.GoEnded),
		AlpineEnding: slices.Clone(state.AlpineEnding),
		AlpineEnded:  slices.Clone(state.AlpineEnded),
		Summary:      state.Summary,
	}
	for id, modules := range state.Vulns {
		copied := make(map[string]string, len(modules))
		for module, version := range modules {
			copied[module] = version
		}
		next.Vulns[id] = copied
	}

	return next
}
