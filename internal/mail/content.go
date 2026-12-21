package mail

import (
	"regexp"
	"strings"

	"github.com/umono-cms/ops/internal/scan"
)

// vulnID matches an ID of the Go vulnerability database. Only such an ID
// gets a link to pkg.go.dev.
var vulnID = regexp.MustCompile(`^GO-[0-9]{4}-[0-9]{4,}$`)

// failedItem is the line of a ref that could not be fetched or scanned, with
// the reason. It ends in "\n".
func failedItem(record scan.Record) string {
	if record.Ref == "" {
		return "- " + record.Repo + ": the repository could not be fetched: " + indent(record.Err.Error()) + "\n"
	}

	item := "- " + record.Repo + " " + record.Ref
	if record.Commit != "" {
		item += " at " + shortCommit(record.Commit)
	}

	return item + ": " + indent(record.Err.Error()) + "\n"
}

// shortCommit returns the first 12 characters of a commit hash.
func shortCommit(commit string) string {
	runes := []rune(commit)
	if len(runes) <= 12 {
		return commit
	}

	return string(runes[:12])
}

// indent returns text with every line after the first one indented by two
// spaces, so that an error of several lines stays inside its item.
func indent(text string) string {
	lines := strings.Split(text, "\n")
	for i := 1; i < len(lines); i++ {
		lines[i] = "  " + lines[i]
	}

	return strings.Join(lines, "\n")
}
