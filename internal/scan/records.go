package scan

import (
	"context"

	"github.com/umono-cms/ops/internal/fetch"
)

// Record is the scan of one ref. A repository that could not be fetched has
// a single Record with an empty Ref and the fetch error.
type Record struct {
	Repo      string
	Ref       string
	Commit    string
	GoVersion string
	Vulns     []Vuln
	Err       error
}

// Scan scans every ref of the fetched repositories, in order. A ref without
// vulnerabilities still has a Record, so the weekly summary can list it. A ref
// that fails has its error in its Record and does not stop the others.
func (s *Scanner) Scan(ctx context.Context, results []fetch.Result) []Record {
	records := make([]Record, 0, len(results))
	for _, result := range results {
		if result.Err != nil {
			records = append(records, Record{Repo: result.Repo.Name, Err: result.Err})
			continue
		}

		for _, ref := range result.Refs {
			goVersion, vulns, err := s.ScanDir(ctx, ref.Dir)
			records = append(records, Record{
				Repo:      result.Repo.Name,
				Ref:       ref.Name,
				Commit:    ref.Commit,
				GoVersion: goVersion,
				Vulns:     vulns,
				Err:       err,
			})
		}
	}

	return records
}
