// Package scan finds the known vulnerabilities that affect Umono's repositories.
package scan

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Vuln is a vulnerability that affects the scanned code.
type Vuln struct {
	ID           string
	Module       string
	FixedVersion string
}

type vulnKey struct {
	id     string
	module string
}

type finding struct {
	OSV          string  `json:"osv"`
	FixedVersion string  `json:"fixed_version"`
	Trace        []frame `json:"trace"`
}

type frame struct {
	Module   string `json:"module"`
	Function string `json:"function"`
}

type findingObject struct {
	Finding *finding `json:"finding"`
}

// ReadVulns reads govulncheck JSON output and returns one vulnerability per
// vulnerability and module, sorted by OSV ID and then module.
func ReadVulns(r io.Reader) ([]Vuln, error) {
	decoder := json.NewDecoder(r)
	vulns := make(map[vulnKey]Vuln)

	for {
		var object findingObject
		if err := decoder.Decode(&object); err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("decode govulncheck output: %w", err)
		}
		if object.Finding == nil {
			continue
		}

		f := object.Finding
		// Module and package findings have no function in their first trace frame.
		// They are skipped because govulncheck's default text mode does not report
		// them, so the result matches the CI gate.
		if len(f.Trace) == 0 || f.Trace[0].Function == "" {
			continue
		}
		key := vulnKey{id: f.OSV, module: f.Trace[0].Module}
		if _, exists := vulns[key]; exists {
			continue
		}

		vulns[key] = Vuln{
			ID:           f.OSV,
			Module:       f.Trace[0].Module,
			FixedVersion: f.FixedVersion,
		}
	}

	result := make([]Vuln, 0, len(vulns))
	for _, vuln := range vulns {
		result = append(result, vuln)
	}
	slices.SortFunc(result, func(a, b Vuln) int {
		return cmp.Or(strings.Compare(a.ID, b.ID), strings.Compare(a.Module, b.Module))
	})
	return result, nil
}
