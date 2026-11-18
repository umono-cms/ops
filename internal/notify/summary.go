package notify

import "time"

// SummaryDue reports whether the run at now sends the weekly summary: when
// no summary was sent yet, or when the UTC date of now is at least 7 days
// after the UTC date of the last summary. Dates are compared, not seconds:
// runs start a few seconds apart, and counting seconds would move the
// summary six hours, one run, later every week.
func SummaryDue(state State, now time.Time) bool {
	if state.Summary.IsZero() {
		return true
	}

	return !utcDate(now).Before(utcDate(state.Summary).AddDate(0, 0, 7))
}

// MarkSummary returns state with the summary sent at now, to save after the
// e-mail of the summary is sent. It does not change state.
func MarkSummary(state State, now time.Time) State {
	next := copyState(state)
	next.Summary = now.UTC()

	return next
}

// utcDate is the date of t in UTC, at 00:00 UTC.
func utcDate(t time.Time) time.Time {
	t = t.UTC()

	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}
