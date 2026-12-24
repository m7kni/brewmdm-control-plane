package brewconfiguration

import (
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Receipt is deliberately excluded from this test: a receipt only proves
// delivery. Drift changes only when the independently reported applied state
// differs from the selected document.
func TestDriftedSeparatesReceiptFromAppliedConfiguration(t *testing.T) {
	intended := &Document{HashRevision: protocol.BrewConfigurationV1HashRevision, Revision: 8, IssuedAt: "2026-08-11T12:00:00Z", Settings: []protocol.BrewConfigurationSettingV1{{Name: "HOMEBREW_NO_ANALYTICS", Value: true}}}
	if !drifted(intended, nil) {
		t.Fatal("missing effective report must be drift, even if a receipt exists")
	}
	if drifted(intended, intended) {
		t.Fatal("same selected and effective document must not drift")
	}
	changed := *intended
	changed.Settings = []protocol.BrewConfigurationSettingV1{{Name: "HOMEBREW_NO_ANALYTICS", Value: false}}
	if !drifted(intended, &changed) {
		t.Fatal("different applied settings must drift")
	}
}
