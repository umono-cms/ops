package scan

import (
	"context"
	"os"
	"path/filepath"

	"github.com/umono-cms/ops/internal/fetch"
)

// Record is the scan of one ref. A repository that could not be fetched has
// a single Record with an empty Ref and the fetch error.
type Record struct {
	Repo       string
	Ref        string
	Commit     string
	GoVersion  string
	Toolchain  string // the toolchain line of the ref's go.mod; "" when it has none
	Vulns      []Vuln
	Modules    []Module // the deprecated modules and retracted versions of the ref
	ModulesErr error    // the error of reading Modules; the vulnerabilities of the ref are still valid
	Err        error
}

// Scan scans every ref of the fetched repositories, in order. A ref without
// vulnerabilities still has a Record, so the weekly summary can list it. A ref
// that fails has its error in its Record and does not stop the others. The
// deprecated modules and retracted versions of a ref are in its Record; when
// they cannot be read, the error is in ModulesErr and the vulnerabilities of
// the ref are still valid. Toolchain is the toolchain line of the ref's go.mod,
// while GoVersion is the Go the ref was scanned with.
func (s *Scanner) Scan(ctx context.Context, results []fetch.Result) []Record {
	records := make([]Record, 0, len(results))
	for _, result := range results {
		if result.Err != nil {
			records = append(records, Record{Repo: result.Repo.Name, Err: result.Err})
			continue
		}

		for _, ref := range result.Refs {
			goVersion, vulns, err := s.ScanDir(ctx, ref.Dir)
			record := Record{
				Repo:      result.Repo.Name,
				Ref:       ref.Name,
				Commit:    ref.Commit,
				GoVersion: goVersion,
				Vulns:     vulns,
				Err:       err,
			}
			// A read error is ignored here, because ScanDir already returns
			// it as the error of the record.
			if data, err := os.ReadFile(filepath.Join(ref.Dir, "go.mod")); err == nil {
				record.Toolchain = Toolchain(data)
			}
			if err == nil {
				record.Modules, record.ModulesErr = s.ModulesDir(ctx, ref.Dir, goVersion)
			}
			records = append(records, record)
		}
	}

	return records
}
