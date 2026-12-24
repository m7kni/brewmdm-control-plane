package brewconfiguration

import (
	"encoding/json"
	"strings"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func verifySettings() []protocol.BrewConfigurationSettingV1 {
	return []protocol.BrewConfigurationSettingV1{{Name: "HOMEBREW_NO_ANALYTICS", Value: true}, {Name: VerifyAttestationsSetting, Value: true}}
}

func TestEncodeDocumentAdmitsVerifyAttestations(t *testing.T) {
	document := Document{HashRevision: protocol.BrewConfigurationV1HashRevision, Revision: 3, IssuedAt: "2026-11-26T12:00:00Z", Settings: verifySettings()}
	raw, err := EncodeDocument(document)
	if err != nil {
		t.Fatalf("a document carrying %s was refused: %v", VerifyAttestationsSetting, err)
	}
	if !strings.Contains(string(raw), protocol.BrewConfigurationV2HashRevision) {
		t.Fatalf("attestation document is not v2: %s", raw)
	}
	decoded, err := DecodeDocument(raw)
	if err != nil || decoded.Revision != 3 || len(decoded.Settings) != 2 || decoded.Settings[1].Name != VerifyAttestationsSetting {
		t.Fatalf("round trip = %#v, %v", decoded, err)
	}
	plain, err := EncodeDocument(Document{HashRevision: protocol.BrewConfigurationV1HashRevision, IssuedAt: "2026-11-26T12:00:00Z", Settings: verifySettings()[:1]})
	if err != nil || !strings.Contains(string(plain), protocol.BrewConfigurationV1HashRevision) {
		t.Fatalf("a document without the setting must stay v1: %s, %v", plain, err)
	}
	if back, err := DecodeDocument(plain); err != nil || back.HashRevision != protocol.BrewConfigurationV1HashRevision {
		t.Fatalf("v1 round trip = %#v, %v", back, err)
	}
}

func TestEncodeDocumentRefusesInvalidAttestationValue(t *testing.T) {
	bad := Document{IssuedAt: "2026-11-26T12:00:00Z", Settings: []protocol.BrewConfigurationSettingV1{{Name: VerifyAttestationsSetting, Value: "yes"}}}
	if _, err := EncodeDocument(bad); err == nil {
		t.Fatal("a non-boolean attestation setting was admitted")
	}
}

func TestAllFourteenSettingsFit(t *testing.T) {
	settings := []protocol.BrewConfigurationSettingV1{}
	for _, name := range []string{"HOMEBREW_NO_ANALYTICS", "HOMEBREW_NO_AUTO_UPDATE", "HOMEBREW_NO_INSTALL_CLEANUP", "HOMEBREW_NO_INSTALL_UPGRADE", "HOMEBREW_NO_ENV_HINTS", "HOMEBREW_DISPLAY_INSTALL_TIMES", "HOMEBREW_VERBOSE", "HOMEBREW_BAT", "HOMEBREW_NO_COLOR", "HOMEBREW_NO_EMOJI", VerifyAttestationsSetting} {
		settings = append(settings, protocol.BrewConfigurationSettingV1{Name: name, Value: true})
	}
	settings = append(settings, protocol.BrewConfigurationSettingV1{Name: "HOMEBREW_AUTO_UPDATE_SECS", Value: json.Number("60")}, protocol.BrewConfigurationSettingV1{Name: "HOMEBREW_CLEANUP_MAX_AGE_DAYS", Value: json.Number("1")}, protocol.BrewConfigurationSettingV1{Name: "HOMEBREW_DOWNLOAD_CONCURRENCY", Value: json.Number("2")})
	if _, err := EncodeDocument(Document{IssuedAt: "2026-11-26T12:00:00Z", Settings: settings}); err != nil {
		t.Fatalf("every admitted setting together was refused: %v", err)
	}
}

func TestDriftSeesAttestationSetting(t *testing.T) {
	intended := &Document{HashRevision: protocol.BrewConfigurationV2HashRevision, Revision: 4, IssuedAt: "2026-11-26T12:00:00Z", Settings: verifySettings()}
	effective := *intended
	effective.Settings = verifySettings()[:1]
	if !drifted(intended, &effective) {
		t.Fatal("a device missing the attestation setting was not drifted")
	}
	effective.Settings = verifySettings()
	if drifted(intended, &effective) {
		t.Fatal("matching attestation settings drifted")
	}
}

func TestAttestationPostureSaysConfiguredNeverVerified(t *testing.T) {
	on := &Document{Settings: verifySettings()}
	off := &Document{Settings: verifySettings()[:1]}
	falseValue := &Document{Settings: []protocol.BrewConfigurationSettingV1{{Name: VerifyAttestationsSetting, Value: false}}}
	for got, want := range map[string]string{AttestationPosture(on): "configured", AttestationPosture(off): "not configured", AttestationPosture(falseValue): "not configured", AttestationPosture(nil): "unknown"} {
		if got != want {
			t.Fatalf("posture = %q, want %q", got, want)
		}
		if strings.Contains(got, "verified") {
			t.Fatalf("posture %q claims verification", got)
		}
	}
}
