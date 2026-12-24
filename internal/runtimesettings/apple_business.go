package runtimesettings

import (
	"regexp"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness/businesslimits"
)

// appleBusinessVersionLength is a product bound on a host file's basename,
// not an Apple protocol field. It leaves room for the .json extension.
const appleBusinessVersionLength = 64

var appleBusinessSegment = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

var appleBusinessServerLength = businesslimits.Current().ResourceIDBytes

func validAppleBusinessBinding(value string) bool {
	_, _, valid := ParseAppleBusinessBinding(value)
	return valid
}

// ParseAppleBusinessBinding splits a saved binding. In particular, the version
// is a basename, never an absolute or relative path supplied by the browser.
func ParseAppleBusinessBinding(value string) (server, version string, valid bool) {
	server, version, found := strings.Cut(value, "@")
	return server, version, found && validAppleBusinessSegment(server, appleBusinessServerLength) && validAppleBusinessSegment(version, appleBusinessVersionLength)
}

func validAppleBusinessSegment(value string, maximum int) bool {
	return len(value) <= maximum && value != "." && value != ".." && appleBusinessSegment.MatchString(value)
}
