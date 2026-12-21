package gosupport

import "fmt"

// Stage is where a Go version stands in the support of Go. Go supports
// each minor until two newer minors are released.
type Stage int

const (
	// Current is the newest supported minor, or a newer one.
	Current Stage = iota
	// Ending is a supported minor with a newer minor released: its
	// support ends with the next minor.
	Ending
	// Ended is a minor that is no longer supported.
	Ended
)

// Check returns the stage of the toolchain in the support of Go. supported
// lists the versions of the supported minors. The versions of supported that
// are not Go versions are ignored.
func Check(toolchain string, supported []string) (Stage, error) {
	minor, ok := Minor(toolchain)
	if !ok {
		return Current, fmt.Errorf("%s: not a Go version", toolchain)
	}

	newest := 0
	found := false
	supportedMinor := false
	for _, version := range supported {
		other, ok := Minor(version)
		if !ok {
			continue
		}
		found = true
		if other > newest {
			newest = other
		}
		if other == minor {
			supportedMinor = true
		}
	}
	if !found {
		return Current, nil
	}
	if minor >= newest {
		return Current, nil
	}
	if supportedMinor {
		// The minor is supported. A newer minor is released, so its
		// support ends with the next minor.
		return Ending, nil
	}
	return Ended, nil
}
