package agentrollout

import (
	"bytes"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/micromdm/plist"
)

func TestLimitsLoad(t *testing.T) {
	t.Parallel()
	bounds, err := loadLimits()
	if err != nil {
		t.Fatal(err)
	}
	if bounds.TokenLifetimeSeconds != 3600 || bounds.AttemptsPerGeneration != 3 {
		t.Fatalf("limits = %+v, want a one-hour token and three attempts", bounds)
	}
}

// The profile that replaces a used token must carry the same identifier, or the
// Mac would keep both.
func TestEnrolmentProfileReplacesItselfWithoutAToken(t *testing.T) {
	t.Parallel()
	read := func(raw []byte) (string, string, map[string]any) {
		var profile struct {
			PayloadIdentifier string
			PayloadContent    []struct {
				PayloadType       string
				ManagedEnrollment map[string]any
			}
		}
		if err := plist.Unmarshal(raw, &profile); err != nil || len(profile.PayloadContent) != 1 {
			t.Fatalf("profile = %+v, %v", profile, err)
		}
		return profile.PayloadIdentifier, profile.PayloadContent[0].PayloadType, profile.PayloadContent[0].ManagedEnrollment
	}
	sent, err := enrolmentProfile(updatevariant.Production, "https://devices.example.test", "https://console.example.test", "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	cleared, err := enrolmentProfile(updatevariant.Production, "https://devices.example.test", "https://console.example.test", "")
	if err != nil {
		t.Fatal(err)
	}
	sentID, sentDomain, settings := read(sent)
	clearedID, clearedDomain, kept := read(cleared)
	if sentID != clearedID || sentDomain != clearedDomain || sentDomain != "app.brewmdm.daemon" {
		t.Fatalf("sent %s %s, cleared %s %s", sentID, sentDomain, clearedID, clearedDomain)
	}
	if settings["token"] != "fixture-token" || settings["origin"] != kept["origin"] || settings["approvalOrigin"] != "https://console.example.test" {
		t.Fatalf("sent settings = %v, kept %v", settings, kept)
	}
	if _, found := kept["token"]; found || bytes.Contains(cleared, []byte("token")) {
		t.Fatal("the replacement profile names a token")
	}
	test, err := enrolmentProfile(updatevariant.Test, "https://devices.example.test", "", "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	if _, domain, settings := read(test); domain != "uk.brewmdm.daemon" || settings["approvalOrigin"] != nil {
		t.Fatalf("test build domain = %s, settings %v", domain, settings)
	}
}
