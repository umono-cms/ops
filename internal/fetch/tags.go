// Package fetch keeps local copies of the scanned repositories and checks out the refs to scan.
package fetch

import (
	"strconv"
	"strings"
)

// latestTag returns the highest release tag in tags, or "" when there is none.
func latestTag(tags []string) string {
	latest := ""
	latestMajor, latestMinor, latestPatch := 0, 0, 0
	found := false

	for _, tag := range tags {
		major, minor, patch, ok := parseReleaseTag(tag)
		if !ok {
			continue
		}

		if !found || major > latestMajor ||
			(major == latestMajor && minor > latestMinor) ||
			(major == latestMajor && minor == latestMinor && patch > latestPatch) {
			latest = tag
			latestMajor, latestMinor, latestPatch = major, minor, patch
			found = true
		}
	}

	return latest
}

func parseReleaseTag(tag string) (major, minor, patch int, ok bool) {
	if len(tag) < 2 || tag[0] != 'v' {
		return 0, 0, 0, false
	}

	parts := strings.Split(tag[1:], ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}

	numbers := make([]int, 3)
	for i, part := range parts {
		if !isDecimalNumber(part) {
			return 0, 0, 0, false
		}

		number, err := strconv.Atoi(part)
		if err != nil {
			return 0, 0, 0, false
		}
		numbers[i] = number
	}

	return numbers[0], numbers[1], numbers[2], true
}

func isDecimalNumber(value string) bool {
	if value == "" || (len(value) > 1 && value[0] == '0') {
		return false
	}

	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}
