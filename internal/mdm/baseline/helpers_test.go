package baseline

import (
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// Synthetic test identities. They are not tenant values: the committed
// manifest and assessed fixture carry placeholders only, and these strings
// exist solely to drive the validator.
const (
	testBundle      = "com.example.baseline-app"
	testExtension   = "com.example.baseline-app.extension"
	testTeam        = "EXAMPLE123"
	testRequirement = `identifier "com.example.baseline-app" and anchor apple generic and certificate leaf[subject.OU] = EXAMPLE123`
	testReceiver    = "com.example.receiver"
	testReceiverReq = `identifier "com.example.receiver" and anchor apple`
)

func current(t *testing.T) Manifest {
	t.Helper()
	m, err := Current()
	if err != nil {
		t.Fatalf("Current() error = %v", err)
	}
	return m
}

func deviceTarget() schema.Target {
	return schema.Target{OS: "macOS", OSVersion: "15.4", Channel: "device", Enrollment: "supervised", Scope: "system", Platform: "macos", ModelFamily: "Mac", SupervisionKnown: true, Supervised: true}
}

// bindingFor binds every placeholder of every delivering row in template with
// value(row, placeholder) and gives each privacy row one valid grant.
func bindingFor(m Manifest, template Template, revision int64, value func(row, placeholder string) string) Binding {
	binding := Binding{Revision: revision}
	for _, row := range m.RowsFor(template) {
		if !row.Delivers() {
			continue
		}
		for _, placeholder := range row.PlaceholderNames() {
			binding.Values = append(binding.Values, BoundValue{Row: row.Key, Placeholder: placeholder, Value: value(row.Key, placeholder)})
		}
		if row.hasPrerequisite(PrereqCodeIdentity) {
			binding.PPPC = append(binding.PPPC, PPPCGrant{Row: row.Key, Service: "SystemPolicyAllFiles", Authorization: "Allow", Identity: CodeIdentity{Identifier: testBundle, IdentifierType: "bundleID", CodeRequirement: testRequirement}})
		}
	}
	return binding
}

// syntheticCustomPreference are valid values for a custom-preference row: a
// reverse-DNS domain outside Apple's namespace and a JSON object.
const (
	syntheticCustomDomain = "com.example.agent-preferences"
	syntheticCustomValues = `{"mode":"on","retries":3}`
)

func syntheticValue(row, placeholder string) string {
	if strings.HasSuffix(row, "/endpoint-security-preferences") || strings.HasSuffix(row, "/endpoint-security-onboarding") {
		switch placeholder {
		case "<third-party-domain>":
			return syntheticCustomDomain
		case "<tenant-value>":
			return syntheticCustomValues
		}
	}
	switch placeholder {
	case "<bundle-id>", "<containing-app-bundle-id>":
		return testBundle
	case "<extension-bundle-id>":
		return testExtension
	case "<team-id>":
		return testTeam
	default:
		return "synthetic" + placeholder
	}
}

func validInputs(template Template, revision int64) Inputs {
	return Inputs{
		Template: template,
		Device:   deviceTarget(),
		Facts: DeviceFacts{
			InstalledApps: []InstalledApp{{BundleID: testBundle, TeamID: testTeam}},
			Observed: []ObservedCode{
				{Identifier: testBundle, IdentifierType: "bundleID", DesignatedRequirement: testRequirement, TeamID: testTeam, BindingRevision: revision},
				{Identifier: testReceiver, IdentifierType: "bundleID", DesignatedRequirement: testReceiverReq, BindingRevision: revision},
			},
			UserSession: template == TemplateLaptop,
		},
	}
}
