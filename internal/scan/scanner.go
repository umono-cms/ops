package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/umono-cms/ops/internal/command"
)

// Scanner runs govulncheck in checked out refs.
type Scanner struct {
	Govulncheck string        // govulncheck binary; "govulncheck" when empty
	Go          string        // go binary; "go" when empty
	Toolchain   string        // Go for a ref whose go.mod has no toolchain line, for example "go1.26.11"
	Timeout     time.Duration // limit for each govulncheck run; no limit when zero
	ListTimeout time.Duration // limit for each go list run; no limit when zero
}

// ScanDir scans the module in dir with the Go of its go.mod's toolchain line,
// or s.Toolchain when there is none. It returns that Go version even when the
// scan fails.
func (s *Scanner) ScanDir(ctx context.Context, dir string) (goVersion string, vulns []Vuln, err error) {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return "", nil, fmt.Errorf("read go.mod: %w", err)
	}

	goVersion = Toolchain(data)
	if goVersion == "" {
		goVersion = s.Toolchain
	}
	if goVersion == "" {
		return "", nil, errors.New("no toolchain")
	}

	binary := s.Govulncheck
	if binary == "" {
		binary = "govulncheck"
	}

	out, err := command.Run(ctx, s.Timeout, dir, []string{"GOTOOLCHAIN=" + goVersion}, binary, "-format", "json", "./...")
	if err != nil {
		// With -format json govulncheck exits 0 even when it finds
		// vulnerabilities, so every error here is a failed scan.
		return goVersion, nil, fmt.Errorf("govulncheck: %w", err)
	}

	vulns, err = ReadVulns(bytes.NewReader(out))
	if err != nil {
		return goVersion, nil, err
	}

	return goVersion, vulns, nil
}

// ModulesDir reads the build list of the module in dir with the Go goVersion
// and returns its deprecated modules and retracted versions.
func (s *Scanner) ModulesDir(ctx context.Context, dir, goVersion string) ([]Module, error) {
	binary := s.Go
	if binary == "" {
		binary = "go"
	}

	out, err := command.Run(ctx, s.ListTimeout, dir, []string{"GOTOOLCHAIN=" + goVersion}, binary, "list", "-m", "-u", "-json", "-mod=readonly", "all")
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}

	return ReadModules(bytes.NewReader(out))
}

// Toolchain returns the version of the toolchain line of a go.mod, or "" when
// there is none.
func Toolchain(gomod []byte) string {
	for _, line := range strings.Split(string(gomod), "\n") {
		content, _, _ := strings.Cut(line, "//")
		fields := strings.Fields(content)
		if len(fields) == 2 && fields[0] == "toolchain" {
			return fields[1]
		}
	}
	return ""
}
