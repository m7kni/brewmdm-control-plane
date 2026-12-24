// Package osversion compares the operating system versions two sources report.
package osversion

import "strings"

// Canonical drops trailing zero parts from a dotted numeric version, so that
// 27.3 from Apple's MDM and 27.3.0 from the agent compare equal. Any other text
// is returned as it is.
func Canonical(version string) string {
	if !Numeric(version) {
		return version
	}
	for strings.HasSuffix(version, ".0") {
		version = strings.TrimSuffix(version, ".0")
	}
	return version
}

// Numeric reports whether version is only digits separated by single dots.
func Numeric(version string) bool {
	for part := range strings.SplitSeq(version, ".") {
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return false
		}
	}
	return true
}
