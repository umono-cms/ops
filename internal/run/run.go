// Package run binds the scan, the selection of the notifications, the
// e-mails and the state into one run of ops.
package run

import (
	"context"
	"errors"
	"fmt"
	"time"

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
	Now  func() time.Time
}

// Run is the run of the timer. It returns every error of the run joined,
// so the command ends with a code that is not 0 and the error is written
// to the journal.
func (r Runner) Run(ctx context.Context) error {
	start := r.Now()

	state, err := notify.Load(r.StatePath)
	if err != nil {
		// The state is never reset: a state that cannot be read stops the
		// run before the scan, so no vulnerability is reported again.
		return errors.Join(err, r.sendFailure(ctx, nil, []error{err}))
	}

	records := r.Scan(ctx)

	var others []error
	for _, n := range notify.Select(state, records) {
		err := r.Send(ctx, mail.NotificationMessage(n))
		if err != nil {
			// The notification is not marked, so the next run sends it again.
			others = append(others, fmt.Errorf("send the notification of %s: %w", n.ID, err))
			continue
		}

		state = notify.Mark(state, n)
		if err := notify.Save(r.StatePath, state); err != nil {
			others = append(others, fmt.Errorf("save the state: %w", err))
		}
	}

	if notify.SummaryDue(state, start) {
		err := r.Send(ctx, mail.SummaryMessage(records, start))
		if err != nil {
			others = append(others, fmt.Errorf("send the weekly summary: %w", err))
		} else {
			state = notify.MarkSummary(state, start)
			if err := notify.Save(r.StatePath, state); err != nil {
				others = append(others, fmt.Errorf("save the state: %w", err))
			}
		}
	}

	failure := r.sendFailure(ctx, records, others)

	return errors.Join(append(recordErrors(records), append(others, failure)...)...)
}

// Summary sends the summary asked for by hand. It scans and sends only the
// summary. It does not read or change the state: the time of the last
// summary stays, so the weekly summary keeps its day.
func (r Runner) Summary(ctx context.Context) error {
	start := r.Now()

	records := r.Scan(ctx)

	err := r.Send(ctx, mail.SummaryMessage(records, start))
	var sendErr error
	if err != nil {
		sendErr = fmt.Errorf("send the summary: %w", err)
	}

	return errors.Join(append(recordErrors(records), sendErr)...)
}

// sendFailure sends the e-mail of what could not be done and returns the
// error of the sending. It sends nothing when there is nothing to report.
func (r Runner) sendFailure(ctx context.Context, records []scan.Record, errs []error) error {
	message, ok := mail.FailureMessage(records, errs)
	if !ok {
		return nil
	}

	if err := r.Send(ctx, message); err != nil {
		return fmt.Errorf("send the failure e-mail: %w", err)
	}

	return nil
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
