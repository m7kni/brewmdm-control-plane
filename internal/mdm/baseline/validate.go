package baseline

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// Problem is one manifest validation failure, located by row key.
type Problem struct {
	Row    string
	Reason string
}

func (p Problem) String() string { return p.Row + ": " + p.Reason }

// Generated editors that have a shipped descriptor. Any other delivering row
// must name a builder descriptor ("builder:<family>/<schema>") that exists in
// the generated catalogue; a raw-only row cannot be supported.
var generatedEditors = map[string]string{
	"pppc":              "com.apple.TCC.configuration-profile-policy",
	"system-extensions": "com.apple.system-extension-policy",
	"background-tasks":  "com.apple.servicemanagement",
	"notifications":     "com.apple.notificationsettings",
	"filevault":         "com.apple.MCX.FileVault2",
	"firewall":          "com.apple.security.firewall",
	"gatekeeper":        "com.apple.systempolicy.control",
	"extensible-sso":    "com.apple.extensiblesso",
}

var (
	keyPattern    = regexp.MustCompile(`^(laptop|server)/[a-z][a-z0-9-]{1,47}$`)
	familyPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,47}$`)
	codePattern   = regexp.MustCompile(`^[a-z][a-z0-9:.-]{1,95}$`)
)

var knownPrerequisites = []string{PrereqInstalledApp, PrereqTeamIdentity, PrereqCodeIdentity, PrereqUserSession}

func routeFamily(route Route) (schema.Family, bool) {
	switch route {
	case RouteProfile:
		return schema.FamilyProfile, true
	case RouteDeclaration:
		return schema.FamilyDeclaration, true
	default:
		return "", false
	}
}

// rowTarget is the narrowest legal target the row declares: its own channel,
// scope, enrolment and supervision at its OS floor.
func rowTarget(row Row) schema.Target {
	return schema.Target{OS: "macOS", OSVersion: row.OSFloor, Channel: row.Channel, Enrollment: row.Enrollment, Scope: row.Scope, SupervisionKnown: row.Supervised, Supervised: row.Supervised}
}

// customPreferenceFamilies are the only families that may use the
// custom-preference row kind in this revision line.
var customPreferenceFamilies = []string{"endpoint-security-preferences", "endpoint-security-onboarding"}

// customPreferenceWrapper is the generated payload whose target rules a
// third-party payload follows: it is applied through managed preferences, so
// it takes that row's OS, channel and enrolment verdicts (macOS only).
const customPreferenceWrapper = "com.apple.ManagedClient.preferences"

func validateAgainstSchema(row Row, target schema.Target) error {
	if row.Editor == EditorCustomPreference {
		if target.OS != "macOS" {
			return fmt.Errorf("a third-party payload targets macOS only")
		}
		if err := schema.ValidateKey(schema.FamilyProfile, customPreferenceWrapper, "", target); err != nil {
			return err
		}
		return schema.UserEnrollmentRefusal(schema.FamilyProfile, customPreferenceWrapper, nil, target)
	}
	family, ok := routeFamily(row.Route)
	if !ok {
		return fmt.Errorf("route %q cannot deliver", row.Route)
	}
	var selector []string
	if row.SchemaSelector != "" {
		selector = []string{row.SchemaSelector}
	}
	if err := schema.ValidateKey(family, row.PayloadType, "", target, selector...); err != nil {
		return err
	}
	for _, key := range row.Keys {
		if err := schema.ValidateKey(family, row.PayloadType, key.Path, target, selector...); err != nil {
			return err
		}
	}
	return nil
}

// ValidateManifest checks every row's shape, disposition fields, placeholders
// and, for delivering rows, the payload, every key path, channel, scope,
// enrolment and OS floor against the generated Apple schema.
func ValidateManifest(m Manifest) []Problem {
	var problems []Problem
	add := func(row, format string, args ...any) {
		problems = append(problems, Problem{Row: row, Reason: fmt.Sprintf(format, args...)})
	}
	if m.Format != ManifestFormat {
		add("manifest", "format %q is not %q", m.Format, ManifestFormat)
	}
	if !revisionPattern.MatchString(m.Revision) {
		add("manifest", "revision is malformed")
	}
	seen := map[string]bool{}
	for _, row := range m.Rows {
		if !keyPattern.MatchString(row.Key) || !familyPattern.MatchString(row.Family) || !row.Template.valid() || row.Key != string(row.Template)+"/"+row.Family {
			add(row.Key, "key must be <template>/<family>")
			continue
		}
		if seen[row.Key] {
			add(row.Key, "duplicate row")
		}
		seen[row.Key] = true
		if !codePattern.MatchString(row.Evidence) {
			add(row.Key, "evidence method is required")
		}
		for _, prerequisite := range row.Prerequisites {
			if !slices.Contains(knownPrerequisites, prerequisite) {
				add(row.Key, "unknown prerequisite %q", prerequisite)
			}
		}
		for _, key := range row.Keys {
			set := 0
			if key.Placeholder != "" {
				set++
				if !isPlaceholder(key.Placeholder) {
					add(row.Key, "key %q uses an unknown placeholder", key.Path)
				}
			}
			if key.Typed != "" {
				set++
				if key.Typed != TypedPPPCGrants || row.PayloadType != pppcPayloadType || key.Path != "Services" {
					add(row.Key, "typed key %q is only the privacy Services grant set", key.Path)
				}
			}
			if key.Bool != nil {
				set++
			}
			if key.Int != nil {
				set++
			}
			if set != 1 || key.Path == "" {
				add(row.Key, "key %q must carry exactly one placeholder or literal", key.Path)
			}
		}
		for _, placeholder := range row.Requires {
			if !isPlaceholder(placeholder) {
				add(row.Key, "required placeholder is unknown")
			}
		}
		if strings.HasPrefix(row.PayloadType, "<") && !isPlaceholder(row.PayloadType) {
			add(row.Key, "payload type placeholder is unknown")
		}
		switch row.Disposition {
		case DispositionSupported:
			if row.Exception != nil || row.Unsupported != nil {
				add(row.Key, "supported row carries exception or unsupported fields")
			}
			problems = append(problems, validateDelivering(row)...)
		case DispositionScopedException:
			exception := row.Exception
			if exception == nil || row.Unsupported != nil {
				add(row.Key, "scoped exception requires exception fields only")
				continue
			}
			if !codePattern.MatchString(exception.Owner) || !codePattern.MatchString(exception.Reason) || !codePattern.MatchString(exception.Review) {
				add(row.Key, "scoped exception requires owner, reason and review trigger")
			}
			if exception.Cohort != row.Template {
				add(row.Key, "scoped exception cohort must be the row template")
			}
			switch exception.Desired {
			case DesiredAbsent:
				if row.Route != RouteNone || row.PayloadType != "" || len(row.Keys) > 0 || row.Editor != "" || len(row.Prerequisites) > 0 || len(row.Requires) > 0 {
					add(row.Key, "desired absence must emit no payload")
				}
			case DesiredReduced:
				problems = append(problems, validateDelivering(row)...)
			default:
				add(row.Key, "scoped exception desired state is unknown")
			}
		case DispositionUnsupported:
			unsupported := row.Unsupported
			if unsupported == nil || row.Exception != nil {
				add(row.Key, "unsupported row requires unsupported fields only")
				continue
			}
			if !codePattern.MatchString(unsupported.Missing) || !codePattern.MatchString(unsupported.Reason) {
				add(row.Key, "unsupported row must name the missing capability and reason")
			}
			if row.Route != RouteNone || len(row.Keys) > 0 || row.Editor != "" || len(row.Prerequisites) > 0 || len(row.Requires) > 0 {
				add(row.Key, "unsupported row must never deliver")
			}
		default:
			add(row.Key, "disposition %q is unknown", row.Disposition)
		}
	}
	return problems
}

func validateCustomPreferenceRow(row Row) []Problem {
	var problems []Problem
	add := func(format string, args ...any) {
		problems = append(problems, Problem{Row: row.Key, Reason: fmt.Sprintf(format, args...)})
	}
	if !slices.Contains(customPreferenceFamilies, row.Family) {
		add("the custom-preference row kind is limited to the endpoint-security families")
	}
	if row.Route != RouteProfile || row.PayloadType != "<third-party-domain>" {
		add("a custom-preference row delivers a profile whose payload type is <third-party-domain>")
	}
	if len(row.Keys) != 1 || row.Keys[0].Path != CustomPreferenceKey || row.Keys[0].Placeholder != "<tenant-value>" || row.Keys[0].Typed != "" || row.Keys[0].Bool != nil || row.Keys[0].Int != nil {
		add("a custom-preference row carries exactly one %s key bound to <tenant-value>", CustomPreferenceKey)
	}
	if len(row.Prerequisites) > 0 || len(row.Requires) > 0 || row.Channel != "device" || row.Scope != "system" || row.Enrollment != "device" || row.Supervised {
		add("a custom-preference row is a device-channel system-scope payload with no prerequisites")
	}
	if err := validateAgainstSchema(row, rowTarget(row)); err != nil {
		add("payload is not legal for the row target: %v", err)
	}
	return problems
}

func validateDelivering(row Row) []Problem {
	if row.Editor == EditorCustomPreference {
		return validateCustomPreferenceRow(row)
	}
	var problems []Problem
	add := func(format string, args ...any) {
		problems = append(problems, Problem{Row: row.Key, Reason: fmt.Sprintf(format, args...)})
	}
	if row.PayloadType == "" || isPlaceholder(row.PayloadType) {
		add("a delivering row requires a generated payload type")
		return problems
	}
	if len(row.Keys) == 0 {
		add("a delivering row must name the keys it manages")
	}
	if err := validateAgainstSchema(row, rowTarget(row)); err != nil {
		add("payload is not legal for the row target: %v", err)
	}
	if want, ok := generatedEditors[row.Editor]; ok {
		if want != row.PayloadType {
			add("editor %q does not author %s", row.Editor, row.PayloadType)
		}
	} else if strings.HasPrefix(row.Editor, "builder:") {
		family, stem, found := strings.Cut(strings.TrimPrefix(row.Editor, "builder:"), "/")
		descriptor, exists, err := schema.LookupBuilderDescriptor(family, stem)
		if !found || err != nil || !exists || descriptor.Type.PayloadType != row.PayloadType {
			add("builder descriptor %q is not a generated type for %s", row.Editor, row.PayloadType)
		}
	} else {
		add("a delivering row needs a generated editor or builder descriptor")
	}
	if row.hasPrerequisite(PrereqInstalledApp) != slices.Contains(row.Requires, "<containing-app-bundle-id>") {
		add("installed-app prerequisite requires exactly a <containing-app-bundle-id> binding")
	}
	if row.hasPrerequisite(PrereqTeamIdentity) && !slices.Contains(row.PlaceholderNames(), "<team-id>") {
		add("team-identity prerequisite requires a <team-id> binding")
	}
	if row.hasPrerequisite(PrereqCodeIdentity) && row.PayloadType != pppcPayloadType {
		add("code-identity prerequisite applies only to privacy permissions")
	}
	if row.PayloadType == pppcPayloadType {
		if !row.hasPrerequisite(PrereqCodeIdentity) {
			add("privacy permissions require the code-identity prerequisite")
		}
		if len(row.Keys) != 1 || row.Keys[0].Typed != TypedPPPCGrants {
			add("privacy Services must come only from typed PPPC grants")
		}
	}
	return problems
}
