package mail

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/umono-cms/ops/internal/alpine"
	"github.com/umono-cms/ops/internal/notify"
	"github.com/umono-cms/ops/internal/scan"
)

// Report is what one run of ops tells in its e-mail.
type Report struct {
	// Notifications are the new vulnerabilities (New true) and the new
	// fixed versions (New false).
	Notifications []notify.Notification
	// Modules are the deprecated modules and retracted versions seen for the
	// first time.
	Modules []notify.ModuleFinding
	// Go are the stages of the Go support seen for the first time.
	Go []notify.GoFinding
	// Supported are the supported Go versions; nil when they could not be
	// read.
	Supported []string
	// Alpine are the stages of the Alpine support seen for the first time.
	Alpine []notify.AlpineFinding
	// Branches are the Alpine branches; nil when they could not be read.
	Branches []alpine.Branch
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

// writeModule writes one deprecated module or retracted version: the repo,
// the ref, the module, the version and the message of the owner. Every line
// ends in "\n".
func writeModule(body *strings.Builder, f notify.ModuleFinding) {
	body.WriteString("- " + f.Repo + " " + f.Ref + ": " + f.Module + " " + f.Version)
	if f.Retracted {
		body.WriteString(" is retracted: " + indent(f.Message) + "\n")
		return
	}
	body.WriteString(" is deprecated: " + indent(f.Message) + "\n")
}

// writeGo writes one finding of the Go support: the repo, the ref, the
// toolchain, and whether the support of its minor ends with the next minor or
// has ended already. Every line ends in "\n".
func writeGo(body *strings.Builder, f notify.GoFinding) {
	body.WriteString("- " + f.Repo + " " + f.Ref + ": " + f.Toolchain + ", ")
	if f.Ended {
		body.WriteString("no longer supported (supported: " + strings.Join(f.Supported, ", ") + ")\n")
		return
	}
	body.WriteString("support ends with the next Go minor (supported: " + strings.Join(f.Supported, ", ") + ")\n")
}

// writeAlpine writes one finding of the Alpine support: the repo, the ref,
// the Alpine branch, the day the support of the main repository of the
// branch ends or has ended, and the branches that are still supported. Every
// line ends in "\n".
func writeAlpine(body *strings.Builder, f notify.AlpineFinding) {
	body.WriteString("- " + f.Repo + " " + f.Ref + ": Alpine " + f.Branch + ", ")
	if f.Ended {
		body.WriteString("support of the main repository ended on " + f.EOL.Format("2006-01-02"))
	} else {
		body.WriteString("support of the main repository ends on " + f.EOL.Format("2006-01-02"))
	}
	body.WriteString(" (supported: " + strings.Join(f.Supported, ", ") + ")\n")
}

// RunMessage is the e-mail of one run of ops: the new vulnerabilities, the
// new fixed versions, the deprecated modules and retracted versions seen for
// the first time, the stages of the Go support seen for the first time, the
// stages of the Alpine support seen for the first time, the refs that could
// not be fetched or scanned, the other errors of the run and, when the
// weekly summary is due, the summary itself. It returns false when there is
// nothing to show.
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

	deprecated, retracted := countModules(r.Modules)
	ending, ended := countGo(r.Go)
	alpineEnding, alpineEnded := countAlpine(r.Alpine)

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

	if len(newVulns) == 0 && len(fixedVersions) == 0 && len(r.Modules) == 0 && len(r.Go) == 0 && len(r.Alpine) == 0 && len(failed) == 0 && len(others) == 0 && !r.Summary {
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

	if len(r.Modules) > 0 {
		if body.Len() > 0 {
			body.WriteString("\n")
		}
		body.WriteString("Deprecated modules and retracted versions:\n")
		body.WriteString("\n")
		for _, f := range r.Modules {
			writeModule(&body, f)
		}
		if deprecated > 0 {
			subjects = append(subjects, count(deprecated, "deprecated module", "deprecated modules"))
		}
		if retracted > 0 {
			subjects = append(subjects, count(retracted, "retracted version", "retracted versions"))
		}
	}

	if len(r.Go) > 0 {
		if body.Len() > 0 {
			body.WriteString("\n")
		}
		body.WriteString("Go versions near or past the end of support:\n")
		body.WriteString("\n")
		for _, f := range r.Go {
			writeGo(&body, f)
		}
		if ending > 0 {
			subjects = append(subjects, count(ending, "Go minor near the end of support", "Go minors near the end of support"))
		}
		if ended > 0 {
			subjects = append(subjects, count(ended, "unsupported Go minor", "unsupported Go minors"))
		}
	}

	if len(r.Alpine) > 0 {
		if body.Len() > 0 {
			body.WriteString("\n")
		}
		body.WriteString("Alpine branches near or past the end of support:\n")
		body.WriteString("\n")
		for _, f := range r.Alpine {
			writeAlpine(&body, f)
		}
		if alpineEnding > 0 {
			subjects = append(subjects, count(alpineEnding, "Alpine branch near the end of support", "Alpine branches near the end of support"))
		}
		if alpineEnded > 0 {
			subjects = append(subjects, count(alpineEnded, "unsupported Alpine branch", "unsupported Alpine branches"))
		}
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
// were scanned, the vulnerabilities that still affect them, the deprecated
// modules and retracted versions that the scan still finds, the Go
// versions near or past the end of support that the scan still finds and
// the Alpine branches near or past the end of support that the scan still
// finds. The vulnerabilities that the notifications of the run already tell
// are left out, because the e-mail tells them above; the same goes for the
// deprecated modules and retracted versions, the Go versions and the Alpine
// branches that the run already tells.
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
	} else {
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

	body.WriteString("\n")
	writeSummaryModules(body, r)
	body.WriteString("\n")
	writeSummaryGo(body, r)
	body.WriteString("\n")
	writeSummaryAlpine(body, r)
}

// writeSummaryModules writes the deprecated modules and retracted versions
// that the scan still finds, leaving out the ones that the run already
// tells. The heading is followed by the findings, or by "- none" when there
// is none.
func writeSummaryModules(body *strings.Builder, r Report) {
	told := map[string]bool{}
	toldRetracted := map[string]bool{}
	for _, f := range r.Modules {
		if f.Retracted {
			toldRetracted[f.Key()] = true
			continue
		}
		told[f.Key()] = true
	}

	modules := make([]notify.ModuleFinding, 0, len(r.Modules))
	left := 0
	for _, f := range notify.ModuleFindings(r.Records) {
		if f.Retracted {
			if toldRetracted[f.Key()] {
				left++
				continue
			}
		} else if told[f.Key()] {
			left++
			continue
		}
		modules = append(modules, f)
	}

	if left > 0 {
		body.WriteString("Deprecated modules and retracted versions, besides those above:\n")
	} else {
		body.WriteString("Deprecated modules and retracted versions:\n")
	}
	if len(modules) == 0 {
		body.WriteString("- none\n")
		return
	}

	for _, f := range modules {
		writeModule(body, f)
	}
}

// writeSummaryGo writes the Go versions near or past the end of support that
// the scan still finds, leaving out the ones that the run already tells. The
// errors of the findings are left out, because the run reports them. The
// heading is followed by the findings, by "- none" when there is none, or by
// the note that the supported Go versions could not be read.
func writeSummaryGo(body *strings.Builder, r Report) {
	told := map[string]bool{}
	for _, f := range r.Go {
		told[goKey(f)] = true
	}

	findings, _ := notify.GoFindings(r.Records, r.Supported)

	goFindings := make([]notify.GoFinding, 0, len(findings))
	left := 0
	for _, f := range findings {
		if told[goKey(f)] {
			left++
			continue
		}
		goFindings = append(goFindings, f)
	}

	if left > 0 {
		body.WriteString("Go versions near or past the end of support, besides those above:\n")
	} else {
		body.WriteString("Go versions near or past the end of support:\n")
	}

	if r.Supported == nil {
		body.WriteString("- not checked, the supported Go versions could not be read\n")
		return
	}
	if len(goFindings) == 0 {
		body.WriteString("- none\n")
		return
	}

	for _, f := range goFindings {
		writeGo(body, f)
	}
}

// goKey returns what identifies a Go finding by its minor and by the stage
// of its support.
func goKey(f notify.GoFinding) string {
	return fmt.Sprintf("%s/%t", f.Key(), f.Ended)
}

// writeSummaryAlpine writes the Alpine branches near or past the end of
// support that the scan still finds, leaving out the ones that the run
// already tells. The errors of the findings are left out, because the run
// reports them. The heading is followed by the findings, by "- none" when
// there is none, or by the note that the Alpine branches could not be read.
func writeSummaryAlpine(body *strings.Builder, r Report) {
	told := map[string]bool{}
	for _, f := range r.Alpine {
		told[alpineKey(f)] = true
	}

	findings, _ := notify.AlpineFindings(r.Records, r.Branches, r.Scanned)

	alpineFindings := make([]notify.AlpineFinding, 0, len(findings))
	left := 0
	for _, f := range findings {
		if told[alpineKey(f)] {
			left++
			continue
		}
		alpineFindings = append(alpineFindings, f)
	}

	if left > 0 {
		body.WriteString("Alpine branches near or past the end of support, besides those above:\n")
	} else {
		body.WriteString("Alpine branches near or past the end of support:\n")
	}

	if r.Branches == nil {
		body.WriteString("- not checked, the Alpine branches could not be read\n")
		return
	}
	if len(alpineFindings) == 0 {
		body.WriteString("- none\n")
		return
	}

	for _, f := range alpineFindings {
		writeAlpine(body, f)
	}
}

// alpineKey returns what identifies an Alpine finding by its branch and by
// the stage of its support.
func alpineKey(f notify.AlpineFinding) string {
	return fmt.Sprintf("%s/%t", f.Key(), f.Ended)
}

// countModules returns how many distinct deprecated modules and how many
// distinct retracted versions the findings hold.
func countModules(findings []notify.ModuleFinding) (int, int) {
	keys := map[string]bool{}
	versions := map[string]bool{}
	for _, f := range findings {
		if f.Retracted {
			versions[f.Key()] = true
			continue
		}
		keys[f.Key()] = true
	}

	return len(keys), len(versions)
}

// countGo returns how many distinct Go minors are near the end of the
// support and how many distinct Go minors are past it.
func countGo(findings []notify.GoFinding) (int, int) {
	ending := map[string]bool{}
	ended := map[string]bool{}
	for _, f := range findings {
		if f.Ended {
			ended[f.Key()] = true
			continue
		}
		ending[f.Key()] = true
	}

	return len(ending), len(ended)
}

// countAlpine returns how many distinct Alpine branches are near the end of
// the support and how many distinct Alpine branches are past it.
func countAlpine(findings []notify.AlpineFinding) (int, int) {
	ending := map[string]bool{}
	ended := map[string]bool{}
	for _, f := range findings {
		if f.Ended {
			ended[f.Key()] = true
			continue
		}
		ending[f.Key()] = true
	}

	return len(ending), len(ended)
}

// count returns the name of a number of things, in singular for one and in
// plural for more.
func count(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}

	return strconv.Itoa(n) + " " + plural
}
