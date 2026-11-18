package mail

import (
	"regexp"
	"strings"

	"github.com/umono-cms/ops/internal/notify"
	"github.com/umono-cms/ops/internal/scan"
)

// vulnID matches an ID of the Go vulnerability database. Only such an ID
// goes into a subject: the subject holds only fixed text and the ID.
var vulnID = regexp.MustCompile(`^GO-[0-9]{4}-[0-9]{4,}$`)

// NotificationMessage is the e-mail of one notification. It writes the ID,
// and for each affected ref the repo, the ref, the module and the fixed
// version.
func NotificationMessage(n notify.Notification) Message {
	known := vulnID.MatchString(n.ID)

	subject := "[ops] new vulnerability"
	if !n.New {
		subject = "[ops] fixed version available"
	}
	if known {
		if n.New {
			subject = "[ops] " + n.ID + ": new vulnerability"
		} else {
			subject = "[ops] " + n.ID + ": fixed version available"
		}
	}

	var body strings.Builder
	if n.New {
		body.WriteString(n.ID + " affects these refs.\n")
	} else {
		body.WriteString(n.ID + " has a new fixed version for " + strings.Join(n.NewFixes, ", ") + ".\n")
	}
	body.WriteString("\n")
	if known {
		body.WriteString("https://pkg.go.dev/vuln/" + n.ID + "\n")
		body.WriteString("\n")
	}
	body.WriteString("Affected:\n")
	for _, affected := range n.Affected {
		body.WriteString("- " + affected.Repo + " " + affected.Ref + ": " + affected.Module)
		if affected.FixedVersion == "" {
			body.WriteString(", no fixed version yet\n")
			continue
		}
		body.WriteString(", fixed in " + affected.FixedVersion + "\n")
	}

	return Message{Subject: subject, Body: body.String()}
}

// FailureMessage is the e-mail of what could not be done in a run: the refs
// of records that could not be fetched or scanned, with the reason, and the
// other errors of the run, such as a state file that cannot be read. It
// returns false when there is nothing to report.
func FailureMessage(records []scan.Record, errs []error) (Message, bool) {
	failed := make([]scan.Record, 0, len(records))
	for _, record := range records {
		if record.Err != nil {
			failed = append(failed, record)
		}
	}

	others := make([]error, 0, len(errs))
	for _, err := range errs {
		if err != nil {
			others = append(others, err)
		}
	}

	if len(failed) == 0 && len(others) == 0 {
		return Message{}, false
	}

	var body strings.Builder
	if len(failed) > 0 {
		body.WriteString("These refs could not be fetched or scanned:\n")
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

	return Message{Subject: "[ops] scan failed", Body: body.String()}, true
}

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
