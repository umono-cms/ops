// Package run binds the scan, the selection of the notifications, the
// e-mails and the state into one run of ops.
package run

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/umono-cms/ops/internal/alpine"
	"github.com/umono-cms/ops/internal/mail"
	"github.com/umono-cms/ops/internal/notify"
	"github.com/umono-cms/ops/internal/scan"
)

// Runner is one run. Scan and Send are functions so that tests replace the
// network.
type Runner struct {
	StatePath string
	// Scan fetches and scans every ref.
	Scan func(ctx context.Context) []scan.Record
	// Send sends one e-mail.
	Send func(ctx context.Context, m mail.Message) error
	// Supported reads the supported Go versions. When it is nil the Go
	// versions are not checked.
	Supported func(ctx context.Context) ([]string, error)
	// Branches reads the Alpine branches. When it is nil the Alpine
	// branches are not checked.
	Branches func(ctx context.Context) ([]alpine.Branch, error)
	Now      func() time.Time
}

// Run is the run of the timer. It sends at most one e-mail: the new
// vulnerabilities, the new fixed versions, the new deprecated modules and
// retracted versions, the new Go versions near or past the end of the
// support, the new Alpine branches near or past the end of the support,
// what failed and, when it is due, the weekly summary. It returns every
// error of the run joined, so the command ends with a code that is not 0 and
// the error is written to the journal.
func (r Runner) Run(ctx context.Context) error {
	start := r.Now()

	state, err := notify.Load(r.StatePath)
	if err != nil {
		// The state is never reset: a state that cannot be read stops the
		// run before the scan, so no vulnerability is reported again. The
		// e-mail tells that the run failed.
		message, ok := mail.RunMessage(mail.Report{Errors: []error{err}})
		if !ok {
			return err
		}

		var sendErr error
		if err := r.Send(ctx, message); err != nil {
			sendErr = fmt.Errorf("send the e-mail: %w", err)
		}

		return errors.Join(err, sendErr)
	}

	records := r.Scan(ctx)

	supported, supportedErrs := r.supported(ctx)

	notifications := notify.Select(state, records)
	modules := notify.SelectModules(state, records)
	goFindings, checkErrs := notify.GoFindings(records, supported)
	goVersions := notify.SelectGo(state, goFindings)

	branches, branchesErrs := r.branches(ctx)
	alpineFindings, alpineErrs := notify.AlpineFindings(records, branches, start)
	alpineSelected := notify.SelectAlpine(state, alpineFindings)

	due := notify.SummaryDue(state, start)
	others := append(moduleErrors(records), supportedErrs...)
	others = append(others, checkErrs...)
	others = append(others, branchesErrs...)
	others = append(others, alpineErrs...)
	errs := append(recordErrors(records), others...)

	message, ok := mail.RunMessage(mail.Report{
		Notifications: notifications,
		Modules:       modules,
		Go:            goVersions,
		Supported:     supported,
		Alpine:        alpineSelected,
		Branches:      branches,
		Records:       records,
		Errors:        others,
		Summary:       due,
		Scanned:       start,
	})
	if !ok {
		return errors.Join(errs...)
	}

	if err := r.Send(ctx, message); err != nil {
		// The state is not changed: the next run sends the same
		// notifications and the summary again.
		return errors.Join(append(errs, fmt.Errorf("send the e-mail: %w", err))...)
	}

	for _, n := range notifications {
		state = notify.Mark(state, n)
	}
	state = notify.MarkModules(state, modules)
	state = notify.MarkGo(state, goVersions)
	state = notify.MarkAlpine(state, alpineSelected)
	if due {
		state = notify.MarkSummary(state, start)
	}
	if err := notify.Save(r.StatePath, state); err != nil {
		errs = append(errs, fmt.Errorf("save the state: %w", err))
	}

	return errors.Join(errs...)
}

// Summary sends the summary asked for by hand. It scans and sends only the
// summary. It does not read or change the state: the time of the last
// summary stays, so the weekly summary keeps its day.
func (r Runner) Summary(ctx context.Context) error {
	start := r.Now()

	records := r.Scan(ctx)

	supported, supportedErrs := r.supported(ctx)

	_, checkErrs := notify.GoFindings(records, supported)

	branches, branchesErrs := r.branches(ctx)
	_, alpineErrs := notify.AlpineFindings(records, branches, start)

	errs := append(moduleErrors(records), supportedErrs...)
	errs = append(errs, checkErrs...)
	errs = append(errs, branchesErrs...)
	errs = append(errs, alpineErrs...)

	message, ok := mail.RunMessage(mail.Report{
		Records:   records,
		Supported: supported,
		Branches:  branches,
		Errors:    errs,
		Summary:   true,
		Scanned:   start,
	})
	var sendErr error
	if ok {
		if err := r.Send(ctx, message); err != nil {
			sendErr = fmt.Errorf("send the summary: %w", err)
		}
	}

	return errors.Join(append(recordErrors(records), append(errs, sendErr)...)...)
}

// supported reads the supported Go versions. It returns the versions and no
// error when the versions are read, and no versions and the error when they
// could not be read. When the runner does not check the Go versions, it
// returns no versions and no error.
func (r Runner) supported(ctx context.Context) ([]string, []error) {
	if r.Supported == nil {
		return nil, nil
	}

	versions, err := r.Supported(ctx)
	if err != nil {
		return nil, []error{fmt.Errorf("read the supported Go versions: %w", err)}
	}

	return versions, nil
}

// branches reads the Alpine branches. It returns the branches and no error
// when the branches are read, and no branches and the error when they could
// not be read. When the runner does not check the Alpine branches, it
// returns no branches and no error.
func (r Runner) branches(ctx context.Context) ([]alpine.Branch, []error) {
	if r.Branches == nil {
		return nil, nil
	}

	branches, err := r.Branches(ctx)
	if err != nil {
		return nil, []error{fmt.Errorf("read the Alpine branches: %w", err)}
	}

	return branches, nil
}

// recordErrors returns one error per record that could not be fetched or
// scanned, named by its repo and ref.
func recordErrors(records []scan.Record) []error {
	var errs []error
	for _, record := range records {
		if record.Err == nil {
			continue
		}

		name := record.Repo
		if record.Ref != "" {
			name = record.Repo + " " + record.Ref
		}
		errs = append(errs, fmt.Errorf("%s: %w", name, record.Err))
	}

	return errs
}

// moduleErrors returns one error per record whose modules could not be
// read, named by its repo and ref.
func moduleErrors(records []scan.Record) []error {
	var errs []error
	for _, record := range records {
		if record.Err != nil || record.ModulesErr == nil {
			continue
		}

		errs = append(errs, fmt.Errorf("%s %s: read the modules: %w", record.Repo, record.Ref, record.ModulesErr))
	}

	return errs
}
