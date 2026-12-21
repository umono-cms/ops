package mail

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/umono-cms/ops/internal/notify"
	"github.com/umono-cms/ops/internal/scan"
)

// Report is what one run of ops tells in its e-mail.
type Report struct {
	// Notifications are the new vulnerabilities (New true) and the new
	// fixed versions (New false).
	Notifications []notify.Notification
	// Records are the scan; the records with an Err are the refs that
	// could not be fetched or scanned.
	Records []scan.Record
	// Errors are the other errors of the run; nil errors are skipped.
	Errors []error
	// Summary tells whether the weekly summary is due.
	Summary bool
	// Scanned is when the scan started.
	Scanned time.Time
}

// writeVuln writes one vulnerability block: the ID of the vulnerability, its
// page, when the ID is known, and every affected ref with its module and
// its fixed version. Every line ends in "\n".
func writeVuln(body *strings.Builder, id string, affected []notify.Affected) {
	body.WriteString(id + "\n")
	if vulnID.MatchString(id) {
		body.WriteString("https://pkg.go.dev/vuln/" + id + "\n")
	}

	for _, a := range affected {
		body.WriteString("- " + a.Repo + " " + a.Ref + ": " + a.Module)
		if a.FixedVersion == "" {
			body.WriteString(", no fixed version yet\n")
			continue
		}
		body.WriteString(", fixed in " + a.FixedVersion + "\n")
	}
}

// RunMessage is the e-mail of one run of ops: the new vulnerabilities, the
// new fixed versions, the refs that could not be fetched or scanned, the
// other errors of the run and, when the weekly summary is due, the summary
// itself. It returns false when there is nothing to show.
func RunMessage(r Report) (Message, bool) {
	newVulns := make([]notify.Notification, 0, len(r.Notifications))
	fixedVersions := make([]notify.Notification, 0, len(r.Notifications))
	for _, n := range r.Notifications {
		if n.New {
			newVulns = append(newVulns, n)
			continue
		}
		fixedVersions = append(fixedVersions, n)
	}

	failed := make([]scan.Record, 0, len(r.Records))
	for _, record := range r.Records {
		if record.Err != nil {
			failed = append(failed, record)
		}
	}

	others := make([]error, 0, len(r.Errors))
	for _, err := range r.Errors {
		if err != nil {
			others = append(others, err)
		}
	}

	if len(newVulns) == 0 && len(fixedVersions) == 0 && len(failed) == 0 && len(others) == 0 && !r.Summary {
		return Message{}, false
	}

	var body strings.Builder
	var subjects []string

	if len(newVulns) > 0 {
		if body.Len() > 0 {
			body.WriteString("\n")
		}
		body.WriteString("New vulnerabilities:\n")
		body.WriteString("\n")
		for i, n := range newVulns {
			if i > 0 {
				body.WriteString("\n")
			}
			writeVuln(&body, n.ID, n.Affected)
		}
		subjects = append(subjects, count(len(newVulns), "new vulnerability", "new vulnerabilities"))
	}

	if len(fixedVersions) > 0 {
		if body.Len() > 0 {
			body.WriteString("\n")
		}
		body.WriteString("Fixed versions available:\n")
		body.WriteString("\n")
		for i, n := range fixedVersions {
			if i > 0 {
				body.WriteString("\n")
			}
			writeVuln(&body, n.ID, n.Affected)
		}
		subjects = append(subjects, count(len(fixedVersions), "fixed version available", "fixed versions available"))
	}

	if len(failed) > 0 || len(others) > 0 {
		if body.Len() > 0 {
			body.WriteString("\n")
		}
		if len(failed) > 0 {
			body.WriteString("Refs that could not be fetched or scanned:\n")
			body.WriteString("\n")
			for _, record := range failed {
				body.WriteString(failedItem(record))
			}
		}
		if len(others) > 0 {
			if len(failed) > 0 {
				body.WriteString("\n")
			}
			body.WriteString("Other errors:\n")
			body.WriteString("\n")
			for _, err := range others {
				body.WriteString("- " + indent(err.Error()) + "\n")
			}
		}
		subjects = append(subjects, "scan failed")
	}

	if r.Summary {
		if body.Len() > 0 {
			body.WriteString("\n")
		}
		writeSummary(&body, r)
		subjects = append(subjects, "weekly summary")
	}

	return Message{Subject: "[ops] " + strings.Join(subjects, ", "), Body: body.String()}, true
}

// writeSummary writes the weekly summary: when the scan ran, the refs that
// were scanned and the vulnerabilities that still affect them. The
// vulnerabilities that the notifications of the run already tell are left
// out, because the e-mail tells them above.
func writeSummary(body *strings.Builder, r Report) {
	body.WriteString("Weekly summary:\n")
	body.WriteString("\n")

	body.WriteString("Scan of " + r.Scanned.UTC().Format("2006-01-02 15:04 MST") + ".\n")
	body.WriteString("\n")

	body.WriteString("Scanned refs:\n")
	scanned := 0
	for _, record := range r.Records {
		if record.Err != nil {
			continue
		}
		scanned++

		body.WriteString("- " + record.Repo + " " + record.Ref)
		if record.Commit != "" {
			body.WriteString(" at " + shortCommit(record.Commit))
		}
		if record.GoVersion != "" {
			body.WriteString(" with " + record.GoVersion)
		}
		body.WriteString("\n")
	}
	if scanned == 0 {
		body.WriteString("- none\n")
	}
	body.WriteString("\n")

	groups := map[string][]notify.Affected{}
	for _, record := range r.Records {
		if record.Err != nil {
			continue
		}
		for _, vuln := range record.Vulns {
			groups[vuln.ID] = append(groups[vuln.ID], notify.Affected{
				Repo:         record.Repo,
				Ref:          record.Ref,
				Module:       vuln.Module,
				FixedVersion: vuln.FixedVersion,
			})
		}
	}

	told := map[string]bool{}
	for _, n := range r.Notifications {
		told[n.ID] = true
	}

	ids := make([]string, 0, len(groups))
	left := 0
	for id := range groups {
		if told[id] {
			left++
			continue
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)

	if left > 0 {
		body.WriteString("Vulnerabilities that still affect a ref, besides those above:\n")
	} else {
		body.WriteString("Vulnerabilities that still affect a ref:\n")
	}
	if len(ids) == 0 {
		body.WriteString("- none\n")
		return
	}
	body.WriteString("\n")

	for i, id := range ids {
		if i > 0 {
			body.WriteString("\n")
		}

		affected := groups[id]
		slices.SortFunc(affected, func(a, b notify.Affected) int {
			return cmp.Or(
				strings.Compare(a.Repo, b.Repo),
				strings.Compare(a.Ref, b.Ref),
				strings.Compare(a.Module, b.Module),
			)
		})

		writeVuln(body, id, affected)
	}
}

// count returns the name of a number of things, in singular for one and in
// plural for more.
func count(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}

	return strconv.Itoa(n) + " " + plural
}
