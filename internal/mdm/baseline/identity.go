package baseline

import (
	"regexp"
	"slices"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// CodeIdentity is the tenant-bound identity a privacy grant names.
type CodeIdentity struct {
	Identifier      string `json:"identifier"`
	IdentifierType  string `json:"identifierType"`
	CodeRequirement string `json:"codeRequirement"`
}

// PPPCGrant is one tenant-bound privacy-permission grant for a baseline row.
type PPPCGrant struct {
	Row           string        `json:"row"`
	Service       string        `json:"service"`
	Authorization string        `json:"authorization"`
	Identity      CodeIdentity  `json:"identity"`
	Receiver      *CodeIdentity `json:"receiver,omitempty"`
}

// ObservedCode is a designated requirement read independently from the signed
// binary installed on a lab or target Mac (codesign -d -r -), recorded against
// the binding revision it was captured for.
type ObservedCode struct {
	Identifier            string
	IdentifierType        string
	DesignatedRequirement string
	TeamID                string
	BindingRevision       int64
}

const (
	maxIdentifierLength      = 1024
	maxCodeRequirementLength = 8192
)

var (
	requirementIdentifier = regexp.MustCompile(`\bidentifier\s+"([^"]*)"`)
	requirementAnchor     = regexp.MustCompile(`\b(anchor\s+apple(\s+generic)?|anchor\s*=\s*H"[0-9A-Fa-f]+"|certificate\s+root\s*=\s*H"[0-9A-Fa-f]+")`)
	requirementTeam       = regexp.MustCompile(`certificate\s+leaf\s*\[\s*subject\.OU\s*\]\s*=\s*"?([A-Za-z0-9]+)"?`)
	whitespaceRun         = regexp.MustCompile(`\s+`)
)

func normalizeRequirement(requirement string) string {
	return whitespaceRun.ReplaceAllString(strings.TrimSpace(requirement), " ")
}

// pppcAuthorizations returns the generated per-service Authorization range
// (Services.<service>.IdentityDict.Authorization). known is false for a service
// the pinned descriptor does not define.
func pppcAuthorizations(service string) (authorizations []string, known bool) {
	path := "Services." + service + ".IdentityDict.Authorization"
	for _, field := range schema.GeneratedPPPCEditorDescriptor.Fields {
		if field.Path == path {
			return slices.Clone(field.Range), len(field.Range) > 0
		}
	}
	return nil, false
}

// pppcAuthorizationKnown reports whether value is any service's generated
// Authorization value, so an out-of-range grant can be classified.
func pppcAuthorizationKnown(value string) bool {
	for _, field := range schema.GeneratedPPPCEditorDescriptor.Fields {
		if field.WireKey == "Authorization" && slices.Contains(field.Range, value) {
			return true
		}
	}
	return false
}

// validateIdentity checks one identity's code requirement shape and compares
// it with the independently observed designated requirement. It never echoes
// an identifier or requirement into a reason.
func validateIdentity(identity CodeIdentity, observed []ObservedCode, bindingRevision int64) string {
	if identity.Identifier == "" || len(identity.Identifier) > maxIdentifierLength {
		return "identity-identifier-invalid"
	}
	if identity.IdentifierType != "bundleID" && identity.IdentifierType != "path" {
		return "identity-type-invalid"
	}
	if identity.IdentifierType == "path" && !strings.HasPrefix(identity.Identifier, "/") {
		return "identity-type-invalid"
	}
	requirement := normalizeRequirement(identity.CodeRequirement)
	if requirement == "" {
		return "code-requirement-missing"
	}
	if len(identity.CodeRequirement) > maxCodeRequirementLength || strings.Count(requirement, `"`)%2 != 0 || strings.ContainsFunc(requirement, func(r rune) bool { return r < 0x20 }) {
		return "code-requirement-malformed"
	}
	match := requirementIdentifier.FindStringSubmatch(requirement)
	if match == nil || !requirementAnchor.MatchString(requirement) {
		return "code-requirement-malformed"
	}
	if identity.IdentifierType == "bundleID" && match[1] != identity.Identifier {
		return "code-requirement-identifier-mismatch"
	}
	var candidates []ObservedCode
	for _, observation := range observed {
		if observation.Identifier == identity.Identifier && observation.IdentifierType == identity.IdentifierType {
			candidates = append(candidates, observation)
		}
	}
	if len(candidates) == 0 {
		return "code-identity-unobserved"
	}
	first := normalizeRequirement(candidates[0].DesignatedRequirement)
	for _, candidate := range candidates[1:] {
		if normalizeRequirement(candidate.DesignatedRequirement) != first || candidate.TeamID != candidates[0].TeamID {
			return "code-identity-ambiguous"
		}
	}
	for _, candidate := range candidates {
		if candidate.BindingRevision != bindingRevision {
			return "code-identity-stale"
		}
	}
	if first != requirement {
		return "code-requirement-mismatch"
	}
	if team := requirementTeam.FindStringSubmatch(requirement); team != nil && team[1] != candidates[0].TeamID {
		return "code-requirement-team-mismatch"
	}
	return ""
}

// validatePPPCGrant returns the reason and outcome refusing one grant, or
// empty strings when the grant may be published for target.
func validatePPPCGrant(grant PPPCGrant, target schema.Target, observed []ObservedCode, bindingRevision int64) (reason string, detail string, outcome Outcome) {
	allowed, known := pppcAuthorizations(grant.Service)
	if !known {
		return "pppc-service-unknown", "", OutcomeRefused
	}
	detail = grant.Service
	if err := schema.ValidateKey(schema.FamilyProfile, pppcPayloadType, "Services."+grant.Service, target); err != nil {
		return "pppc-service-unsupported-on-target", detail, OutcomeUnsupportedGrant
	}
	if !pppcAuthorizationKnown(grant.Authorization) {
		return "pppc-authorization-invalid", detail, OutcomeRefused
	}
	if !slices.Contains(allowed, grant.Authorization) {
		switch {
		case grant.Authorization == "Allow" && slices.Contains(allowed, "AllowStandardUserToSetSystemService"):
			// The service cannot be pre-approved; only a standard user may grant it.
			return "pppc-grant-requires-user-consent", detail, OutcomeUserActionRequired
		case grant.Authorization == "Allow":
			return "pppc-grant-not-available-to-mdm", detail, OutcomeUnsupportedGrant
		default:
			return "pppc-authorization-not-in-service-range", detail, OutcomeRefused
		}
	}
	if reason := validateIdentity(grant.Identity, observed, bindingRevision); reason != "" {
		return reason, detail, OutcomeRefused
	}
	if grant.Service == "AppleEvents" {
		if grant.Receiver == nil {
			return "pppc-receiver-identity-required", detail, OutcomeRefused
		}
		if reason := validateIdentity(*grant.Receiver, observed, bindingRevision); reason != "" {
			return "receiver-" + reason, detail, OutcomeRefused
		}
	} else if grant.Receiver != nil {
		return "pppc-receiver-identity-forbidden", detail, OutcomeRefused
	}
	return "", "", ""
}
