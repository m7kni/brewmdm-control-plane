// Package devicename renders the closed variable vocabulary used by ADE naming.
// Substitutions are text, not templates or commands.
package devicename

import (
	"strings"
	"unicode"
	"unicode/utf8"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// Facts contains the values that can be substituted into a device name.
type Facts struct {
	Serial, Model, AssetTag, AssignedUser string
}

// Valid checks a final device name, regardless of its source.
func Valid(name string, limit uint64) bool {
	return name != "" && uint64(len(name)) <= limit && utf8.ValidString(name) && strings.TrimSpace(name) == name &&
		!strings.ContainsFunc(name, func(c rune) bool {
			return unicode.IsControl(c) || c == utf8.RuneError || c == '\uFFFE' || c == '\uFFFF'
		})
}

// ValidTemplate checks the template syntax without needing actual device facts.
func ValidTemplate(template string) bool {
	_, ok := Render(template, Facts{Serial: "s", Model: "m", AssetTag: "a", AssignedUser: "u"})
	return ok
}

// Render expands known variables once, and refuses missing or invalid names.
func Render(template string, facts Facts) (string, bool) {
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil || !Valid(template, limits.DeviceNameUTF8Bytes) {
		return "", false
	}
	var name strings.Builder
	for rest := template; rest != ""; {
		i := strings.IndexAny(rest, "{}")
		if i < 0 {
			name.WriteString(rest)
			break
		}
		name.WriteString(rest[:i])
		if !strings.HasPrefix(rest[i:], "{{") {
			return "", false
		}
		key, tail, found := strings.Cut(rest[i+2:], "}}")
		if !found {
			return "", false
		}
		var value string
		switch key {
		case "SERIAL":
			value = facts.Serial
		case "MODEL":
			value = facts.Model
		case "ASSET_TAG":
			value = facts.AssetTag
		case "ASSIGNED_USER":
			value = facts.AssignedUser
		default:
			return "", false
		}
		if !Valid(value, limits.DeviceNameUTF8Bytes) {
			return "", false
		}
		name.WriteString(value)
		rest = tail
	}
	result := name.String()
	if !Valid(result, limits.DeviceNameUTF8Bytes) {
		return "", false
	}
	return result, true
}
