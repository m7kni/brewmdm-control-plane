package declarative

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestMigrationProgressClosedValuesAndExactPinnedStates(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"waiting", "migrating", "completed", "failed", "cancelled", "unknown"} {
		raw, _ := json.Marshal(state)
		got := projectMigrationProgress(MigrationStatePath, raw, true)
		if got.Status != "observed" || got.State == nil || *got.State != state {
			t.Errorf("pinned state %s not preserved", state)
		}
	}
	for _, c := range []struct{ path, raw, want string }{
		{MigrationStatePath, `"none"`, "unknown"}, // prose is not a rangelist extension
		{MigrationStatePath, `"future-sensitive-extension"`, "unknown"},
		{MigrationStatePath, `null`, "invalid"},
		{MigrationReportPath, `{"completed-file-count":1.5}`, "invalid"},
		{MigrationReportPath, `{"total-data-size":9223372036854775808}`, "invalid"},
		{MigrationReportPath, `{"completion-time":"2026-02-30T12:00:00Z"}`, "invalid"},
		{MigrationReportPath, `{"errors":[1]}`, "invalid"},
		{MigrationReportPath, `{"completed-data-size":9223372036854775807,"start-time":"2026-10-01T13:00:00+01:00","source-user":"private","errors":["private"],"future":"private"}`, "observed"},
	} {
		got := projectMigrationProgress(c.path, []byte(c.raw), true)
		if got.Status != c.want {
			t.Errorf("%s => %s want %s", c.path, got.Status, c.want)
		}
		encoded, _ := json.Marshal(got)
		if strings.Contains(string(encoded), "private") || strings.Contains(string(encoded), "sensitive") {
			t.Fatal("sensitive value escaped closed view")
		}
	}
}

func TestMigrationSubscriptionsUseExactTargetAndCapabilityIntersection(t *testing.T) {
	t.Parallel()
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["migration-assistant.state","migration-assistant.report"]}}`))
	target := schema.Target{OS: "macOS", OSVersion: "26.4", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	payload, err := BuildStatusSubscriptionPayload(capabilities, target)
	if err != nil || !strings.Contains(string(payload), MigrationStatePath) || !strings.Contains(string(payload), MigrationReportPath) {
		t.Fatalf("migration subscriptions=%s %v", payload, err)
	}
	for _, change := range []func(*schema.Target){func(t *schema.Target) { t.OSVersion = "26.3" }, func(t *schema.Target) { t.Channel = "user"; t.Scope = "user" }, func(t *schema.Target) { t.Enrollment = "device"; t.SupervisionKnown = false }, func(t *schema.Target) { t.Enrollment = "device"; t.Supervised = false }, func(t *schema.Target) { t.OS = "iOS"; t.Platform = "iphone"; t.ModelFamily = "iPhone" }} {
		next := target
		change(&next)
		payload, err := BuildStatusSubscriptionPayload(capabilities, next)
		if err != nil || payload != nil {
			t.Fatalf("ineligible migration subscription=%s %v", payload, err)
		}
	}
	limited := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["migration-assistant.state"]}}`))
	payload, err = BuildStatusSubscriptionPayload(limited, target)
	if err != nil || !strings.Contains(string(payload), MigrationStatePath) || strings.Contains(string(payload), MigrationReportPath) {
		t.Fatalf("capability intersection=%s %v", payload, err)
	}
}
