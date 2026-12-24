package patchcompliance

import (
	"regexp"
	"strconv"
	"strings"
)

// homebrewRevision is the packaging revision Homebrew appends to an upstream
// version; it never changes which upstream release is installed.
var homebrewRevision = regexp.MustCompile(`_[0-9]+$`)

// BaseVersion returns the upstream version of an installed Homebrew version.
func BaseVersion(version string) string { return homebrewRevision.ReplaceAllString(version, "") }

// CompareNumericVersions orders two dotted numeric versions; ok is false when
// either is not one, because no other ordering is known.
func CompareNumericVersions(left, right string) (int, bool) {
	leftParts, ok := numericVersion(left)
	if !ok {
		return 0, false
	}
	rightParts, ok := numericVersion(right)
	if !ok {
		return 0, false
	}
	length := len(leftParts)
	if len(rightParts) > length {
		length = len(rightParts)
	}
	for index := 0; index < length; index++ {
		var leftPart, rightPart uint64
		if index < len(leftParts) {
			leftPart = leftParts[index]
		}
		if index < len(rightParts) {
			rightPart = rightParts[index]
		}
		if leftPart < rightPart {
			return -1, true
		}
		if leftPart > rightPart {
			return 1, true
		}
	}
	return 0, true
}

func numericVersion(value string) ([]uint64, bool) {
	value = strings.TrimPrefix(strings.TrimPrefix(value, "v"), "V")
	if value == "" {
		return nil, false
	}
	parts := strings.Split(value, ".")
	result := make([]uint64, len(parts))
	for index, part := range parts {
		if part == "" {
			return nil, false
		}
		parsed, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return nil, false
		}
		result[index] = parsed
	}
	for len(result) > 1 && result[len(result)-1] == 0 {
		result = result[:len(result)-1]
	}
	return result, true
}
