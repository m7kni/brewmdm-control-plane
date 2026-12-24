// Package policyname writes the tap and package names in a policy the way
// Homebrew reports them. Homebrew reads user/homebrew-repo/name as
// user/repo/name, and a Mac compares names byte for byte, so a rule under the
// longer name matches nothing.
package policyname

import (
	"cmp"
	"slices"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/taptrust"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Package returns the name Homebrew reports for a tap-qualified package. Any
// other name, and one whose tap Homebrew could not be given, is unchanged.
func Package(identity string) string {
	cut := strings.LastIndexByte(identity, '/')
	if cut < 0 {
		return identity
	}
	return tap(identity[:cut]) + identity[cut:]
}

func tap(name string) string {
	short, _ := taptrust.CanonicalIdentity(name)
	return short
}

// Shorten renames every allowed tap and package in payload and reports whether
// any name changed. Entries of one list that become the same name are one entry.
// The caller's lists are not modified, and a payload with nothing to rename is
// returned as it is, so its signed bytes stay the same.
func Shorten(payload protocol.EffectivePolicyPayloadV2) (protocol.EffectivePolicyPayloadV2, bool) {
	changed := false
	names := func(values []string, name func(string) string) []string {
		short := make([]string, len(values))
		for i, value := range values {
			short[i] = name(value)
		}
		if slices.Equal(short, values) {
			return values
		}
		changed = true
		slices.Sort(short)
		return slices.Compact(short)
	}
	for _, section := range []*protocol.EffectivePolicySectionV2{&payload.Formulae, &payload.Casks} {
		section.Allowed = names(section.Allowed, Package)
		section.Required = names(section.Required, Package)
		section.Prohibited = names(section.Prohibited, Package)
	}
	if payload.AllowedTaps != nil {
		taps := names(*payload.AllowedTaps, tap)
		payload.AllowedTaps = &taps
	}
	if payload.ForbiddenPackages != nil {
		short := slices.Clone(*payload.ForbiddenPackages)
		for i := range short {
			short[i].Identity = Package(short[i].Identity)
		}
		if !slices.Equal(short, *payload.ForbiddenPackages) {
			changed = true
			slices.SortFunc(short, comparePackages)
			short = slices.Compact(short)
			payload.ForbiddenPackages = &short
		}
	}
	if payload.UpgradeSafety != nil {
		safety, renamed := *payload.UpgradeSafety, false
		safety.Packages = slices.Clone(safety.Packages)
		for i := range safety.Packages {
			ref := &safety.Packages[i].Package
			short := Package(ref.Identity)
			renamed = renamed || short != ref.Identity
			ref.Identity = short
		}
		if renamed {
			changed = true
			type rule = protocol.EffectivePolicyBundleV2UpgradeSafetyPackage
			slices.SortStableFunc(safety.Packages, func(a, b rule) int {
				return cmp.Or(comparePackages(a.Package, b.Package), EarlierFirst(a.DeadlineAt, b.DeadlineAt))
			})
			safety.Packages = slices.CompactFunc(safety.Packages, func(a, b rule) bool { return a.Package == b.Package })
			payload.UpgradeSafety = &safety
		}
	}
	return payload, changed
}

// Stored is Shorten for a policy that is already in force, which must stay
// readable. Two of its rules can contradict each other only once they share a
// name. The prohibition then stands, as it does for a Mac.
func Stored(payload protocol.EffectivePolicyPayloadV2) (protocol.EffectivePolicyPayloadV2, bool) {
	payload, changed := Shorten(payload)
	if !changed {
		return payload, false
	}
	for _, section := range []*protocol.EffectivePolicySectionV2{&payload.Formulae, &payload.Casks} {
		prohibited := section.Prohibited
		section.Required = slices.DeleteFunc(slices.Clone(section.Required), func(name string) bool { return slices.Contains(prohibited, name) })
	}
	return payload, true
}

// EarlierFirst orders deadlines, with no deadline last.
func EarlierFirst(a, b *uint64) int {
	switch {
	case a != nil && b != nil:
		return cmp.Compare(*a, *b)
	case a != nil:
		return -1
	case b != nil:
		return 1
	default:
		return 0
	}
}

func comparePackages(a, b protocol.EffectivePolicyBundleV2PackageReference) int {
	return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Identity, b.Identity))
}
