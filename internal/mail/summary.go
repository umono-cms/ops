package mail

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/umono-cms/ops/internal/scan"
)

// occurrence is one ref that a vulnerability affects.
type occurrence struct {
	repo         string
	ref          string
	module       string
	fixedVersion string
}

// SummaryMessage is the weekly summary of the scan at scanned: the refs
// that were scanned with their commits, the vulnerabilities that still
// affect them, also those without a fixed version, and the refs that could
// not be fetched or scanned. It is written even when every ref failed, so
// a summary always arrives and shows what failed.
func SummaryMessage(records []scan.Record, scanned time.Time) Message {
	var body strings.Builder
	body.WriteString("Scan of " + scanned.UTC().Format("2006-01-02 15:04 MST") + ".\n")
	body.WriteString("\n")

	body.WriteString("Scanned refs:\n")
	scannedCount := 0
	for _, record := range records {
		if record.Err != nil {
			continue
		}
		scannedCount++

		body.WriteString("- " + record.Repo + " " + record.Ref)
		if record.Commit != "" {
			body.WriteString(" at " + shortCommit(record.Commit))
		}
		if record.GoVersion != "" {
			body.WriteString(" with " + record.GoVersion)
		}
		body.WriteString("\n")
	}
	if scannedCount == 0 {
		body.WriteString("- none\n")
	}
	body.WriteString("\n")

	body.WriteString("Vulnerabilities that still affect a ref:\n")
	groups := map[string][]occurrence{}
	for _, record := range records {
		if record.Err != nil {
			continue
		}
		for _, vuln := range record.Vulns {
			groups[vuln.ID] = append(groups[vuln.ID], occurrence{
				repo:         record.Repo,
				ref:          record.Ref,
				module:       vuln.Module,
				fixedVersion: vuln.FixedVersion,
			})
		}
	}
	if len(groups) == 0 {
		body.WriteString("- none\n")
	} else {
		ids := make([]string, 0, len(groups))
		for id := range groups {
			ids = append(ids, id)
		}
		slices.Sort(ids)

		for _, id := range ids {
			body.WriteString("- " + id + "\n")

			occurrences := groups[id]
			slices.SortFunc(occurrences, func(a, b occurrence) int {
				return cmp.Or(
					strings.Compare(a.repo, b.repo),
					strings.Compare(a.ref, b.ref),
					strings.Compare(a.module, b.module),
				)
			})
			for _, o := range occurrences {
				body.WriteString("  " + o.repo + " " + o.ref + ": " + o.module)
				if o.fixedVersion == "" {
					body.WriteString(", no fixed version yet\n")
					continue
				}
				body.WriteString(", fixed in " + o.fixedVersion + "\n")
			}
		}
	}
	body.WriteString("\n")

	body.WriteString("Refs that could not be fetched or scanned:\n")
	failedCount := 0
	for _, record := range records {
		if record.Err == nil {
			continue
		}
		failedCount++

		body.WriteString(failedItem(record))
	}
	if failedCount == 0 {
		body.WriteString("- none\n")
	}

	return Message{Subject: "[ops] weekly summary", Body: body.String()}
}
