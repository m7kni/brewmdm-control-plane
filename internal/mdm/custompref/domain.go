package custompref

import (
	"fmt"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// AppleDomainError reports a com.apple domain. Generated is true when Apple's
// generated schema has a profile payload type with exactly this name, in which
// case the caller should author that type instead of a custom domain.
type AppleDomainError struct {
	Domain    string
	Generated bool
}

func (err *AppleDomainError) Error() string {
	if err.Generated {
		return "com.apple domain has a generated payload type: author that type instead of a custom domain"
	}
	return "com.apple domain is not a custom preference domain"
}

func (err *AppleDomainError) Unwrap() error { return ErrAppleDomain }

// IsAppleDomain reports whether domain is com.apple or below it.
// The comparison is case-insensitive so a case variant cannot slip past it.
func IsAppleDomain(domain string) bool {
	return strings.HasPrefix(strings.ToLower(domain)+".", "com.apple.")
}

// reservedPrefixes are this product's own namespaces: a payload there would
// manage BrewMDM's own preferences.
var reservedPrefixes = []string{"app.brewmdm.", "uk.brewmdm.", "com.brewmdm."}

// PatcherPreferenceDomain is the managed preference domain emitted by the
// dedicated patcher publisher. It is reserved from general profile authoring.
const PatcherPreferenceDomain = "com.gilburns.patcher"

// IsPatcherDomain identifies managed settings owned by the dedicated patcher
// publisher, and the existing App Auto-Patch domain and its label layers.
func IsPatcherDomain(domain string) bool { return patcherDomain(domain) != "" }

// AppAutoPatchDomain is App Auto-Patch's preference domain as upstream writes it.
const AppAutoPatchDomain = "xyz.techitout.appAutoPatch"

// patcherDomain returns the reserved domain that covers the given one, or "".
func patcherDomain(domain string) string {
	lower, appAutoPatch := strings.ToLower(domain), strings.ToLower(AppAutoPatchDomain)
	switch {
	case lower == PatcherPreferenceDomain:
		return PatcherPreferenceDomain
	case lower == appAutoPatch, strings.HasPrefix(lower, appAutoPatch+".labels."):
		return AppAutoPatchDomain
	}
	return ""
}

// PatcherDomainError refuses general authoring of a patcher domain, whose
// settings have their own page. Domain is one of the two reserved names, never
// the caller's text. Field is the profile key or request field that holds it.
type PatcherDomainError struct {
	Domain string
	Field  string
}

func (err *PatcherDomainError) Error() string {
	return ErrReservedDomain.Error() + ": " + err.Domain + " is set by the App Auto-Patch settings"
}

func (err *PatcherDomainError) Unwrap() error { return ErrReservedDomain }

// RefusePatcherDomain returns a PatcherDomainError when the domain that field
// holds belongs to the patcher.
func RefusePatcherDomain(domain, field string) error {
	if reserved := patcherDomain(domain); reserved != "" {
		return &PatcherDomainError{Domain: reserved, Field: field}
	}
	return nil
}

func envelopeKey(key string) bool { return schema.IsProfileEnvelopeKey(key) }

// IsGeneratedProfileType reports whether Apple's generated schema defines a
// profile payload type with this exact name.
func IsGeneratedProfileType(name string) bool {
	for _, item := range schema.Items {
		if item.Family == schema.FamilyProfile && item.Name == name {
			return true
		}
	}
	return false
}

// ValidateDomain checks a domain for authoring a custom preference profile.
// The patcher domain is reserved for its dedicated publisher.
func (v *Validator) ValidateDomain(domain string) error {
	if err := RefusePatcherDomain(domain, "domain"); err != nil {
		return err
	}
	return v.validatePayloadDomain(domain)
}

// validatePayloadDomain checks syntax, byte budgets and the existing Apple and
// BrewMDM namespace restrictions without applying the patcher authoring rule.
func (v *Validator) validatePayloadDomain(domain string) error {
	if IsAppleDomain(domain) {
		return &AppleDomainError{Domain: domain, Generated: IsGeneratedProfileType(domain)}
	}
	if len(domain) == 0 || len(domain) > v.limits.DomainBytes {
		return ErrDomainSyntax
	}
	labels := strings.Split(domain, ".")
	if len(labels) < v.limits.DomainLabelsMinimum {
		return ErrDomainSyntax
	}
	for _, label := range labels {
		if !validLabel(label, v.limits.DomainLabelBytes) {
			return fmt.Errorf("%w: label %q", ErrDomainSyntax, label)
		}
	}
	lower := strings.ToLower(domain) + "."
	for _, prefix := range reservedPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return ErrReservedDomain
		}
	}
	return nil
}

// validLabel admits ASCII letters, digits and hyphens, starting and ending
// with a letter or digit: the character set Apple documents for bundle and
// preference-domain identifiers, less the leading and trailing hyphen.
func validLabel(label string, maximum int) bool {
	if label == "" || len(label) > maximum {
		return false
	}
	for index := 0; index < len(label); index++ {
		c := label[index]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (c != '-' || index == 0 || index == len(label)-1) {
			return false
		}
	}
	return true
}
