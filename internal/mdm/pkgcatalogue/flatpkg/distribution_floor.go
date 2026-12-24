package flatpkg

import (
	"encoding/xml"
	"regexp"
)

var macOSRelease = regexp.MustCompile(`^[1-9][0-9]{0,2}([.](0|[1-9][0-9]{0,2})){0,2}$`)

// Apple's Distribution XML Reference defines os-version/@min as inclusive.
// Observe only a single open-ended range in the signed volume check. Never
// evaluate script predicates or turn missing or ambiguous facts into refusals.
type distributionFloor struct {
	volume, versions, unknown bool
	minimum                   string
}

func (f *distributionFloor) observe(parents []string, element xml.StartElement) {
	if f.unknown {
		return
	}
	attrs := element.Attr
	switch element.Name.Local {
	case "installation-check":
		f.unknown = true
	case "volume-check":
		f.unknown = f.volume || len(parents) != 1 || element.Name.Space != "" || len(attrs) > 1 ||
			(len(attrs) == 1 && (attrs[0].Name != (xml.Name{Local: "script"}) || attrs[0].Value != "true"))
		f.volume = true
	case "allowed-os-versions":
		f.unknown = f.versions || len(parents) != 2 || parents[1] != "volume-check" || element.Name.Space != "" || len(attrs) != 0
		f.versions = true
	case "os-version":
		if f.minimum != "" || len(parents) != 3 || parents[1] != "volume-check" || parents[2] != "allowed-os-versions" || element.Name.Space != "" ||
			len(attrs) != 1 || attrs[0].Name != (xml.Name{Local: "min"}) || !macOSRelease.MatchString(attrs[0].Value) {
			f.unknown = true
			return
		}
		f.minimum = attrs[0].Value
	default:
		if len(parents) >= 2 && parents[1] == "volume-check" {
			f.unknown = true
		}
	}
}
