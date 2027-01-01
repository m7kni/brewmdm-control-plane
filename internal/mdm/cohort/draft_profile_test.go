package cohort

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settingoverlap"
)

func TestDraftProfileDNSNestedAvailability(t *testing.T) {
	target := schema.Target{OS: "macOS", OSVersion: "15.0", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	draft := Draft{PayloadType: "com.apple.dnsSettings.managed", Keys: []string{"DNSSettings", "DNSSettings.DNSProtocol"}}
	if why := draft.refusal(ProfileWorkload, &target, 8191); why != "" {
		t.Fatalf("supported settings: %s", why)
	}
	draft.Keys = append(draft.Keys, "DNSSettings.AllowFailover")
	if why := draft.refusal(ProfileWorkload, &target, 8191); why == "" {
		t.Fatal("macOS 15 accepted AllowFailover")
	}
	target.OSVersion = "26.0"
	if why := draft.refusal(ProfileWorkload, &target, 8191); why != "" {
		t.Fatalf("macOS 26 refused AllowFailover: %s", why)
	}
	profile := settingoverlap.DraftPayload(true, "example.dns", draft.PayloadType, draft.Keys)
	if len(profile.Settings) != 1 || profile.Settings[0].Key != "DNSSettings" {
		t.Fatalf("profile overlap changed: %+v", profile.Settings)
	}
}
