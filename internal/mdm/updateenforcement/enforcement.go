// Package updateenforcement is the one reading of a software update
// enforcement declaration and the one rule for when a change to it would
// extend a device's deadline. Cohort admission and the declarative engine
// share its comparison rules and transaction-bound continuity ledger without
// importing each other.
package updateenforcement

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
)

const DeclarationType = "com.apple.configuration.softwareupdate.enforcement.specific"

// LatestSourcePrefix reserves declarations prepared by enforce-latest.
const LatestSourcePrefix = "com.brewmdm.update-latest."

// LatestIOSSourcePrefix names the mobile declarations within that namespace.
const LatestIOSSourcePrefix = LatestSourcePrefix + "ios."

// Enforcement is the parsed device-local enforcement. TargetLocalDateTime is a
// wall-clock literal with no offset, so two values order by string comparison.
type Enforcement struct {
	TargetOSVersion     string
	TargetBuildVersion  *string
	TargetLocalDateTime string
}

var (
	localDateTimePattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$`)
	versionPattern       = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$`)
	// Apple's build shape: the pinned schema's examples are 20A242 and the
	// supplemental 20A242a, and every build in the recorded catalogue
	// (testdata/gdmf-pmv-20260930.json, including 23D771330a) matches.
	buildPattern = regexp.MustCompile(`^[0-9]+[A-Z][0-9]+[a-z]?$`)
)

// ValidBuild reports an Apple build version such as 20A242 or 20A242a.
func ValidBuild(value string) bool {
	return buildPattern.MatchString(value)
}

// ParseLocalDateTime accepts Apple's `yyyy-mm-ddThh:mm:ss`: no offset, no
// fractional seconds, and a real calendar date.
func ParseLocalDateTime(value string) (string, error) {
	if !localDateTimePattern.MatchString(value) {
		return "", errors.New("invalid device-local deadline")
	}
	parsed, err := time.Parse("2006-01-02T15:04:05", value)
	if err != nil || parsed.Year() == 0 {
		return "", errors.New("invalid device-local deadline")
	}
	return value, nil
}

// ValidVersion reports a canonical dotted OS version number such as `27.1`.
func ValidVersion(value string) bool {
	return versionPattern.MatchString(value)
}

// CompareVersions compares canonical integer components without machine-integer overflow.
func CompareVersions(a, b string) (int, error) {
	if !ValidVersion(a) || !ValidVersion(b) {
		return 0, errors.New("invalid OS version")
	}
	left, right := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(left) || i < len(right); i++ {
		x, y := "0", "0"
		if i < len(left) {
			x = left[i]
		}
		if i < len(right) {
			y = right[i]
		}
		if len(x) < len(y) {
			return -1, nil
		}
		if len(x) > len(y) {
			return 1, nil
		}
		if x < y {
			return -1, nil
		}
		if x > y {
			return 1, nil
		}
	}
	return 0, nil
}

// Parse reads a stored or proposed enforcement payload; it never contacts a device.
func Parse(payload []byte) (Enforcement, error) {
	var raw struct {
		TargetOSVersion     *string `json:"TargetOSVersion"`
		TargetBuildVersion  *string `json:"TargetBuildVersion"`
		TargetLocalDateTime *string `json:"TargetLocalDateTime"`
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if err := decoder.Decode(&raw); err != nil {
		return Enforcement{}, errors.New("invalid software update policy payload")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Enforcement{}, errors.New("invalid software update policy payload")
	}
	if raw.TargetOSVersion == nil || raw.TargetLocalDateTime == nil || !ValidVersion(*raw.TargetOSVersion) {
		return Enforcement{}, errors.New("invalid enforcement policy")
	}
	if raw.TargetBuildVersion != nil && !ValidBuild(*raw.TargetBuildVersion) {
		return Enforcement{}, errors.New("invalid enforcement target build")
	}
	deadline, err := ParseLocalDateTime(*raw.TargetLocalDateTime)
	if err != nil {
		return Enforcement{}, err
	}
	return Enforcement{TargetOSVersion: *raw.TargetOSVersion, TargetBuildVersion: raw.TargetBuildVersion, TargetLocalDateTime: deadline}, nil
}

// Extends reports a later device-local deadline when one enforcement REPLACES
// another: an in-place revision of the same declaration, a cohort workload
// revision, or a swap where the prior grant is withdrawn. A replacement is
// compared by OS version only, so adding, changing or dropping a
// build never launders a later deadline. A different OS version is a retarget,
// never an extension. Enforcements that stay live side by side are not
// compared here; SameTarget and Competes govern those.
func Extends(prior, next Enforcement) bool {
	same, err := CompareVersions(prior.TargetOSVersion, next.TargetOSVersion)
	if err != nil || same != 0 {
		return false
	}
	return next.TargetLocalDateTime > prior.TargetLocalDateTime
}

// SameTarget reports whether two enforcements that stay live side by side on
// one device name the same update; it is never used for a replacement. Apple
// allows several enforcement.specific declarations on one device (the
// supplemental-update path), so only two for the same target compete. The
// target is the OS version, compared numerically (27.1 and 27.1.0 are equal),
// plus the build: when either side sets TargetBuildVersion, both must set the
// same one. A version without a build therefore differs from the same version
// with a build, which is how a supplemental build is enforced beside its base.
// An OS version that cannot be compared is treated as the same target.
func SameTarget(a, b Enforcement) bool {
	same, err := CompareVersions(a.TargetOSVersion, b.TargetOSVersion)
	if err != nil {
		return true
	}
	if same != 0 {
		return false
	}
	if a.TargetBuildVersion == nil || b.TargetBuildVersion == nil {
		return a.TargetBuildVersion == nil && b.TargetBuildVersion == nil
	}
	return *a.TargetBuildVersion == *b.TargetBuildVersion
}

// Competes reports whether two stored or proposed enforcement payloads may not
// both apply to one device. An unreadable side fails closed and competes with
// every enforcement; unreadable says that was the reason.
func Competes(a, b []byte) (competes, unreadable bool) {
	return (*Parser)(nil).Competes(a, b)
}

// Competes is Competes through this operation's parse memo.
func (p *Parser) Competes(a, b []byte) (competes, unreadable bool) {
	left, right := p.parsed(a), p.parsed(b)
	if left == nil || right == nil {
		return true, true
	}
	return SameTarget(*left, *right), false
}

// TargetKey is a stable identity for SameTarget, for exclusive-resource maps.
// ok is false when the payload cannot be read; such a payload competes with
// every enforcement and cannot be keyed.
func TargetKey(payload []byte) (key string, ok bool) {
	return (*Parser)(nil).TargetKey(payload)
}

// TargetKey is TargetKey through this operation's parse memo.
func (p *Parser) TargetKey(payload []byte) (key string, ok bool) {
	value := p.parsed(payload)
	if value == nil {
		return "", false
	}
	parts := strings.Split(value.TargetOSVersion, ".")
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	key = strings.Join(parts, ".") + "/"
	if value.TargetBuildVersion != nil {
		key += "build:" + *value.TargetBuildVersion
	} else {
		key += "no-build"
	}
	return key, true
}

type Verdict int

const (
	// Allowed: an earlier or equal deadline, or a different target OS.
	Allowed Verdict = iota
	// Extended: the same target OS with a later device-local deadline.
	Extended
	// Unverifiable: either side cannot be read, so the change cannot be shown
	// not to extend the effective deadline. Callers fail closed.
	Unverifiable
)

// Check compares an effective enforcement with its replacement (see Extends). A nil side is
// one whose target OS or device-local deadline cannot be read. Callers exempt
// an unchanged republication before asking.
func Check(prior, next *Enforcement) Verdict {
	switch {
	case prior == nil || next == nil:
		return Unverifiable
	case Extends(*prior, *next):
		return Extended
	default:
		return Allowed
	}
}

// CheckPayloads is Check over raw payloads; an unparseable side is unreadable.
func CheckPayloads(prior, next []byte) Verdict {
	var p *Parser
	return Check(p.parsed(prior), p.parsed(next))
}
