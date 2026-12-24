package declarative

import (
	"encoding/json"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"testing"
)

func TestStatusItemCapabilitiesFailClosedWithoutChangingDeclarations(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{`null`, `{}`, `"wildcard"`, `[null,"device.operating-system.version"]`, `[1,"device.operating-system.version"]`, `[]`} {
		c := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]},"status-items":` + raw + `}}`))
		if !c.Permits("activation", "com.apple.activation.simple") {
			t.Fatal("status-item parsing changed declaration capability semantics")
		}
		if c.PermitsStatusItem("device.operating-system.version") {
			t.Fatalf("malformed/empty advertisement permitted item: %s", raw)
		}
	}
}

func TestStatusSubscriptionTargetFiltering(t *testing.T) {
	t.Parallel()
	c := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.operating-system.version","package.list","mdm.is-awaiting-configuration","mdm.push-token"]}}`))
	target := schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "supervised", Scope: "system"}
	payload, err := BuildStatusSubscriptionPayload(c, target)
	var document struct{ StatusItems []struct{ Name string } }
	if err != nil || json.Unmarshal(payload, &document) != nil || len(document.StatusItems) != 2 || document.StatusItems[0].Name != "device.operating-system.version" || document.StatusItems[1].Name != "package.list" {
		t.Fatalf("target filtering payload=%s err=%v", payload, err)
	}
	for _, axis := range []string{"unsupervised-target", "unknown-supervision", "unproven-ios", "missing-pair"} {
		next := target
		caps := c
		switch axis {
		case "unsupervised-target":
			next.Enrollment = "device"
		case "unknown-supervision":
			next.Enrollment = ""
		case "unproven-ios":
			next.OS = "iOS"
		case "missing-pair":
			caps = ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"]},"status-items":["device.operating-system.version"]}}`))
		}
		if payload, err := BuildStatusSubscriptionPayload(caps, next); err != nil || payload != nil {
			t.Fatalf("%s did not fail closed: %s %v", axis, payload, err)
		}
	}
}

func TestUnreportedCapabilitiesWithholdEveryDeclaration(t *testing.T) {
	t.Parallel()
	for _, raw := range [][]byte{[]byte(`{}`), []byte(`{"supported-payloads":{}}`), []byte(`not json`)} {
		capabilities := ParseClientCapabilities(raw)
		if capabilities.Permits("configuration", "com.apple.configuration.management.test") {
			t.Fatalf("raw %q permitted an unadvertised declaration", raw)
		}
	}
}
func TestKnownCapabilitiesPermitsOnlyExactAdvertisedType(t *testing.T) {
	t.Parallel()
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}`))
	if !capabilities.Known || !capabilities.Readable || !capabilities.Permits("configuration", "com.apple.configuration.management.test") || capabilities.Permits("asset", "com.apple.asset.credential.acme") {
		t.Fatalf("capabilities=%#v", capabilities)
	}
}

func TestClientCapabilitiesCarryProtocolVersionsAndFeatures(t *testing.T) {
	t.Parallel()
	const payloads = `"supported-payloads":{"declarations":{"management":["com.apple.management.server-capabilities"]}}`
	c := ParseClientCapabilities([]byte(`{"supported-versions":["1.0.0","1.1.0"],"supported-features":{"com.example.feature":{"level":2},"com.example.bare":true},` + payloads + `}`))
	if !c.SupportsVersion("1.0.0") || !c.SupportsVersion("1.1.0") || c.SupportsVersion("2.0.0") || !c.SupportsFeature("com.example.feature") || !c.SupportsFeature("com.example.bare") || c.SupportsFeature("level") {
		t.Fatalf("versions=%v features=%v", c.SupportedVersions, c.SupportedFeatures)
	}
	for _, raw := range []string{`{` + payloads + `}`, `{"supported-versions":null,"supported-features":null,` + payloads + `}`, `{"supported-versions":"1.0.0","supported-features":["com.example.feature"],` + payloads + `}`, `{"supported-versions":[null,1,""],"supported-features":"com.example.feature",` + payloads + `}`} {
		c := ParseClientCapabilities([]byte(raw))
		if c.SupportsVersion("1.0.0") || c.SupportsVersion("") || c.SupportsFeature("com.example.feature") {
			t.Fatalf("%s advertised versions=%v features=%v", raw, c.SupportedVersions, c.SupportedFeatures)
		}
		if !c.Permits("management", "com.apple.management.server-capabilities") {
			t.Fatalf("%s: a malformed version or feature list changed the declaration list", raw)
		}
	}
	var unreported ClientCapabilities
	if unreported.SupportsVersion("1.0.0") || unreported.SupportsFeature("com.example.feature") {
		t.Fatal("an unreported client advertised something")
	}
}
