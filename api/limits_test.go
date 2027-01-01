package adminapi

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func TestEmbeddedLimitsAreStrictAndUsable(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatalf("LimitsV1() error = %v", err)
	}
	if limits.PageItems == 0 || limits.CursorUTF8Bytes == 0 || limits.ResponseBytes == 0 ||
		limits.CustodianLabelUTF8Bytes == 0 || limits.NoteBodyUTF8Bytes == 0 || limits.DeviceDetailImportRows == 0 ||
		limits.DeviceGroupNameUTF8Bytes == 0 || limits.DeviceGroupDescriptionUTF8Bytes == 0 || limits.EndpointRetirementMaximumDevices == 0 {
		// Additional schedule bounds are asserted separately for a clearer failure.
		t.Fatalf("LimitsV1() = %#v", limits)
	}
	if limits.OperationScheduleMaximumLeadSeconds == 0 || limits.OperationScheduleMaximumWindowSeconds == 0 {
		t.Fatalf("schedule limits = %#v", limits)
	}
	if limits.SoftwareUpdateLatestMaximumDelayDays != 90 {
		t.Fatalf("enforce-latest delay bound = %d, want 0..90 days", limits.SoftwareUpdateLatestMaximumDelayDays)
	}
	if limits.OIDCStepUpAuthTimeLeewaySeconds != 60 || limits.OIDCStepUpAuthTimeLeewaySeconds > uint64(browserauth.BrowserAuthFreshAuthenticationLifetimeSeconds) {
		t.Fatalf("step-up auth_time leeway = %d, want 60 and inside the fresh-authentication lifetime", limits.OIDCStepUpAuthTimeLeewaySeconds)
	}
	if limits.MDMSecretRevealFreshnessSeconds != 120 || limits.MDMSecretRevealAssertionLifetimeSeconds != 60 {
		t.Fatalf("FileVault reveal limits = %#v", limits)
	}
	if limits.MDMSecretRevealFreshnessSeconds > uint64(browserauth.BrowserAuthFreshAuthenticationLifetimeSeconds) ||
		limits.MDMSecretRevealAssertionLifetimeSeconds > uint64(browserauth.BrowserAuthWebauthnChallengeLifetimeSeconds) {
		t.Fatal("FileVault reveal bounds exceed the pinned browser authority")
	}
}

func TestParseLimitsRejectsUnknownAndMissingMembers(t *testing.T) {
	for _, raw := range []string{
		`{"formatVersion":1,"systemShutdownDrainSecondsMaximum":60,"declarationAssetBytes":1,"declarationArchiveAssetBytes":1,"declarationProtectedValueItems":1,"declarationProtectedHeaderUtf8Bytes":1,"declarationProtectedValueUtf8Bytes":1,"fileVaultRotationIntervalMinimumMonths":1,"fileVaultRotationIntervalMaximumMonths":12,"sessionIdleTimeoutMinimumSeconds":300,"sessionIdleTimeoutMaximumSeconds":28800,"sessionAbsoluteLifetimeMinimumSeconds":3600,"sessionAbsoluteLifetimeMaximumSeconds":86400,"pageItems":1,"compliancePageItems":1,"deviceDetailImportRows":1,"cursorUtf8Bytes":1,"responseBytes":1,"custodianLabelUtf8Bytes":1,"noteBodyUtf8Bytes":1,"homebrewClearanceReasonUtf8Bytes":1,"deviceGroupNameUtf8Bytes":1,"deviceGroupDescriptionUtf8Bytes":1,"endpointRetirementMaximumDevices":1,"declarationDisplayNameUtf8Bytes":1,"inactiveEnrolmentRetirementMinimumDays":1,"inactiveEnrolmentRetirementMaximumDays":1,"operationScheduleMaximumLeadSeconds":1,"operationScheduleMaximumWindowSeconds":1,"mdmSecretRevealFreshnessSeconds":1,"mdmSecretRevealAssertionLifetimeSeconds":1,"oidcStepUpAuthTimeLeewaySeconds":1,"softwareUpdateLatestMaximumDelayDays":1,"mdmBaselineBindingRequestBytes":1,"profileRefusalParameterCharacters":1,"extra":1}`,
		`{"formatVersion":1,"systemShutdownDrainSecondsMaximum":60,"declarationAssetBytes":1,"declarationArchiveAssetBytes":1,"declarationProtectedValueItems":1,"declarationProtectedHeaderUtf8Bytes":1,"declarationProtectedValueUtf8Bytes":1,"fileVaultRotationIntervalMinimumMonths":1,"fileVaultRotationIntervalMaximumMonths":12,"sessionIdleTimeoutMinimumSeconds":300,"sessionIdleTimeoutMaximumSeconds":28800,"sessionAbsoluteLifetimeMinimumSeconds":3600,"sessionAbsoluteLifetimeMaximumSeconds":86400,"pageItems":1,"compliancePageItems":1,"deviceDetailImportRows":1,"cursorUtf8Bytes":1,"responseBytes":1,"custodianLabelUtf8Bytes":1,"noteBodyUtf8Bytes":1,"homebrewClearanceReasonUtf8Bytes":1,"deviceGroupNameUtf8Bytes":1,"deviceGroupDescriptionUtf8Bytes":1,"operationScheduleMaximumLeadSeconds":1,"operationScheduleMaximumWindowSeconds":1,"mdmSecretRevealFreshnessSeconds":1,"mdmSecretRevealAssertionLifetimeSeconds":1,"oidcStepUpAuthTimeLeewaySeconds":1,"softwareUpdateLatestMaximumDelayDays":1,"mdmBaselineBindingRequestBytes":1,"profileRefusalParameterCharacters":1}`,
	} {
		if _, err := parseLimits([]byte(raw)); err == nil {
			t.Fatalf("parseLimits(%s) accepted invalid source", raw)
		}
	}
}

func TestParseLimitsRejectsScheduleBoundsOutsideSignedDurationRange(t *testing.T) {
	for _, raw := range []string{
		`{"formatVersion":1,"systemShutdownDrainSecondsMaximum":60,"declarationAssetBytes":1,"declarationArchiveAssetBytes":1,"declarationProtectedValueItems":1,"declarationProtectedHeaderUtf8Bytes":1,"declarationProtectedValueUtf8Bytes":1,"fileVaultRotationIntervalMinimumMonths":1,"fileVaultRotationIntervalMaximumMonths":12,"sessionIdleTimeoutMinimumSeconds":300,"sessionIdleTimeoutMaximumSeconds":28800,"sessionAbsoluteLifetimeMinimumSeconds":3600,"sessionAbsoluteLifetimeMaximumSeconds":86400,"pageItems":1,"compliancePageItems":1,"deviceDetailImportRows":1,"cursorUtf8Bytes":1,"responseBytes":1,"custodianLabelUtf8Bytes":1,"noteBodyUtf8Bytes":1,"homebrewClearanceReasonUtf8Bytes":1,"deviceGroupNameUtf8Bytes":1,"deviceGroupDescriptionUtf8Bytes":1,"endpointRetirementMaximumDevices":1,"declarationDisplayNameUtf8Bytes":1,"inactiveEnrolmentRetirementMinimumDays":1,"inactiveEnrolmentRetirementMaximumDays":1,"operationScheduleMaximumLeadSeconds":` + maxInt64Decimal + `,"operationScheduleMaximumWindowSeconds":1,"mdmSecretRevealFreshnessSeconds":1,"mdmSecretRevealAssertionLifetimeSeconds":1,"oidcStepUpAuthTimeLeewaySeconds":1,"softwareUpdateLatestMaximumDelayDays":1,"mdmBaselineBindingRequestBytes":1,"profileRefusalParameterCharacters":1}`,
		`{"formatVersion":1,"systemShutdownDrainSecondsMaximum":60,"declarationAssetBytes":1,"declarationArchiveAssetBytes":1,"declarationProtectedValueItems":1,"declarationProtectedHeaderUtf8Bytes":1,"declarationProtectedValueUtf8Bytes":1,"fileVaultRotationIntervalMinimumMonths":1,"fileVaultRotationIntervalMaximumMonths":12,"sessionIdleTimeoutMinimumSeconds":300,"sessionIdleTimeoutMaximumSeconds":28800,"sessionAbsoluteLifetimeMinimumSeconds":3600,"sessionAbsoluteLifetimeMaximumSeconds":86400,"pageItems":1,"compliancePageItems":1,"deviceDetailImportRows":1,"cursorUtf8Bytes":1,"responseBytes":1,"custodianLabelUtf8Bytes":1,"noteBodyUtf8Bytes":1,"homebrewClearanceReasonUtf8Bytes":1,"deviceGroupNameUtf8Bytes":1,"deviceGroupDescriptionUtf8Bytes":1,"endpointRetirementMaximumDevices":1,"declarationDisplayNameUtf8Bytes":1,"inactiveEnrolmentRetirementMinimumDays":1,"inactiveEnrolmentRetirementMaximumDays":1,"operationScheduleMaximumLeadSeconds":1,"operationScheduleMaximumWindowSeconds":` + maxInt64Decimal + `,"mdmSecretRevealFreshnessSeconds":1,"mdmSecretRevealAssertionLifetimeSeconds":1,"oidcStepUpAuthTimeLeewaySeconds":1,"softwareUpdateLatestMaximumDelayDays":1,"mdmBaselineBindingRequestBytes":1,"profileRefusalParameterCharacters":1}`,
	} {
		if _, err := parseLimits([]byte(raw)); err == nil {
			t.Fatalf("parseLimits(%s) accepted an out-of-range schedule bound", raw)
		}
	}
}

func TestInactiveEnrolmentRetirementBoundsComeFromTheLimitsFile(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.InactiveEnrolmentRetirementMinimumDays != 7 || limits.InactiveEnrolmentRetirementMaximumDays != 365 {
		t.Fatalf("inactive enrolment retirement bounds = %d..%d", limits.InactiveEnrolmentRetirementMinimumDays, limits.InactiveEnrolmentRetirementMaximumDays)
	}
	base := `{"formatVersion":1,"systemShutdownDrainSecondsMaximum":60,"declarationAssetBytes":1,"declarationArchiveAssetBytes":1,"declarationProtectedValueItems":1,"declarationProtectedHeaderUtf8Bytes":1,"declarationProtectedValueUtf8Bytes":1,"fileVaultRotationIntervalMinimumMonths":1,"fileVaultRotationIntervalMaximumMonths":12,"sessionIdleTimeoutMinimumSeconds":300,"sessionIdleTimeoutMaximumSeconds":28800,"sessionAbsoluteLifetimeMinimumSeconds":3600,"sessionAbsoluteLifetimeMaximumSeconds":86400,"pageItems":1,"compliancePageItems":1,"deviceDetailImportRows":1,"cursorUtf8Bytes":1,"responseBytes":1,"custodianLabelUtf8Bytes":1,"noteBodyUtf8Bytes":1,"homebrewClearanceReasonUtf8Bytes":1,"deviceGroupNameUtf8Bytes":1,"deviceGroupDescriptionUtf8Bytes":1,"endpointRetirementMaximumDevices":1,"declarationDisplayNameUtf8Bytes":1,"operationScheduleMaximumLeadSeconds":1,"operationScheduleMaximumWindowSeconds":1,"mdmSecretRevealFreshnessSeconds":1,"mdmSecretRevealAssertionLifetimeSeconds":1,"oidcStepUpAuthTimeLeewaySeconds":1,"softwareUpdateLatestMaximumDelayDays":1,"mdmBaselineBindingRequestBytes":1,"profileRefusalParameterCharacters":1,`
	for name, tail := range map[string]string{
		"minimum zero":      `"inactiveEnrolmentRetirementMinimumDays":0,"inactiveEnrolmentRetirementMaximumDays":5}`,
		"maximum below min": `"inactiveEnrolmentRetirementMinimumDays":9,"inactiveEnrolmentRetirementMaximumDays":5}`,
		"maximum overflow":  `"inactiveEnrolmentRetirementMinimumDays":1,"inactiveEnrolmentRetirementMaximumDays":4294967296}`,
		"members missing":   `"inactiveEnrolmentRetirementMinimumDays":1}`,
	} {
		if _, err := parseLimits([]byte(base + tail)); err == nil {
			t.Fatalf("%s: parseLimits accepted invalid inactive enrolment bounds", name)
		}
	}
	if _, err := parseLimits([]byte(base + `"inactiveEnrolmentRetirementMinimumDays":1,"inactiveEnrolmentRetirementMaximumDays":1}`)); err != nil {
		t.Fatalf("valid minimal bounds rejected: %v", err)
	}
}

func TestFileVaultRotationIntervalBoundsComeFromTheLimitsFile(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.FileVaultRotationIntervalMinimumMonths != 1 || limits.FileVaultRotationIntervalMaximumMonths != 12 {
		t.Fatalf("FileVault rotation interval bounds = %d..%d, want 1..12", limits.FileVaultRotationIntervalMinimumMonths, limits.FileVaultRotationIntervalMaximumMonths)
	}
	valid := `"fileVaultRotationIntervalMinimumMonths":1,"fileVaultRotationIntervalMaximumMonths":12,`
	source, err := limitsV1SourceWith(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseLimits(source); err != nil {
		t.Fatalf("valid bounds rejected: %v", err)
	}
	for name, members := range map[string]string{
		"minimum zero":      `"fileVaultRotationIntervalMinimumMonths":0,"fileVaultRotationIntervalMaximumMonths":12,`,
		"maximum below min": `"fileVaultRotationIntervalMinimumMonths":6,"fileVaultRotationIntervalMaximumMonths":3,`,
		"maximum over 24":   `"fileVaultRotationIntervalMinimumMonths":1,"fileVaultRotationIntervalMaximumMonths":25,`,
		"maximum missing":   `"fileVaultRotationIntervalMinimumMonths":1,`,
	} {
		source, err := limitsV1SourceWith(members)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseLimits(source); err == nil {
			t.Fatalf("%s: parseLimits accepted invalid FileVault rotation bounds", name)
		}
	}
}

// limitsV1SourceWith is the embedded source with its FileVault rotation
// members replaced by members (a JSON member list ending in a comma).
func limitsV1SourceWith(members string) ([]byte, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(limitsV1Source, &document); err != nil {
		return nil, err
	}
	delete(document, "fileVaultRotationIntervalMinimumMonths")
	delete(document, "fileVaultRotationIntervalMaximumMonths")
	rest, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	return []byte("{" + members + string(rest[1:])), nil
}

func TestDeclarationProtectedValueBoundsComeFromTheLimitsFile(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.DeclarationProtectedValueItems != 16 || limits.DeclarationProtectedHeaderUTF8Bytes != 128 || limits.DeclarationProtectedValueUTF8Bytes != 4096 {
		t.Fatalf("declaration protected value bounds = %d, %d, %d, want 16, 128, 4096", limits.DeclarationProtectedValueItems, limits.DeclarationProtectedHeaderUTF8Bytes, limits.DeclarationProtectedValueUTF8Bytes)
	}
	for _, member := range []string{"declarationProtectedValueItems", "declarationProtectedHeaderUtf8Bytes", "declarationProtectedValueUtf8Bytes"} {
		for name, value := range map[string]string{"zero": "0", "overflow": "2147483648", "missing": ""} {
			var document map[string]json.RawMessage
			if err := json.Unmarshal(limitsV1Source, &document); err != nil {
				t.Fatal(err)
			}
			if value == "" {
				delete(document, member)
			} else {
				document[member] = json.RawMessage(value)
			}
			source, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := parseLimits(source); err == nil {
				t.Fatalf("%s %s: parseLimits accepted an invalid bound", member, name)
			}
		}
	}
}

func TestDeclarationDisplayNameBoundComesFromTheLimitsFile(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.DeclarationDisplayNameUTF8Bytes != 1024 {
		t.Fatalf("declaration display name bound = %d, want 1024", limits.DeclarationDisplayNameUTF8Bytes)
	}
	base := `{"formatVersion":1,"systemShutdownDrainSecondsMaximum":60,"declarationAssetBytes":1,"declarationArchiveAssetBytes":1,"declarationProtectedValueItems":1,"declarationProtectedHeaderUtf8Bytes":1,"declarationProtectedValueUtf8Bytes":1,"fileVaultRotationIntervalMinimumMonths":1,"fileVaultRotationIntervalMaximumMonths":12,"sessionIdleTimeoutMinimumSeconds":300,"sessionIdleTimeoutMaximumSeconds":28800,"sessionAbsoluteLifetimeMinimumSeconds":3600,"sessionAbsoluteLifetimeMaximumSeconds":86400,"pageItems":1,"compliancePageItems":1,"deviceDetailImportRows":1,"cursorUtf8Bytes":1,"responseBytes":1,"custodianLabelUtf8Bytes":1,"noteBodyUtf8Bytes":1,"homebrewClearanceReasonUtf8Bytes":1,"deviceGroupNameUtf8Bytes":1,"deviceGroupDescriptionUtf8Bytes":1,"endpointRetirementMaximumDevices":1,"inactiveEnrolmentRetirementMinimumDays":1,"inactiveEnrolmentRetirementMaximumDays":1,"operationScheduleMaximumLeadSeconds":1,"operationScheduleMaximumWindowSeconds":1,"mdmSecretRevealFreshnessSeconds":1,"mdmSecretRevealAssertionLifetimeSeconds":1,"oidcStepUpAuthTimeLeewaySeconds":1,"softwareUpdateLatestMaximumDelayDays":1,"mdmBaselineBindingRequestBytes":1,"profileRefusalParameterCharacters":1`
	for name, tail := range map[string]string{
		"zero":     `,"declarationDisplayNameUtf8Bytes":0}`,
		"overflow": `,"declarationDisplayNameUtf8Bytes":2147483648}`,
		"missing":  `}`,
	} {
		if _, err := parseLimits([]byte(base + tail)); err == nil {
			t.Fatalf("%s: parseLimits accepted an invalid declaration display name bound", name)
		}
	}
	if _, err := parseLimits([]byte(base + `,"declarationDisplayNameUtf8Bytes":1}`)); err != nil {
		t.Fatalf("valid minimal bound rejected: %v", err)
	}
}

const maxInt64Decimal = "9223372036854775807"

func TestParseLimitsRequiresTheEnforceLatestDelayBound(t *testing.T) {
	const prefix = `{"formatVersion":1,"systemShutdownDrainSecondsMaximum":60,"declarationAssetBytes":1,"declarationArchiveAssetBytes":1,"declarationProtectedValueItems":1,"declarationProtectedHeaderUtf8Bytes":1,"declarationProtectedValueUtf8Bytes":1,"fileVaultRotationIntervalMinimumMonths":1,"fileVaultRotationIntervalMaximumMonths":12,"sessionIdleTimeoutMinimumSeconds":300,"sessionIdleTimeoutMaximumSeconds":28800,"sessionAbsoluteLifetimeMinimumSeconds":3600,"sessionAbsoluteLifetimeMaximumSeconds":86400,"pageItems":1,"compliancePageItems":1,"deviceDetailImportRows":1,"cursorUtf8Bytes":1,"responseBytes":1,"custodianLabelUtf8Bytes":1,"noteBodyUtf8Bytes":1,"homebrewClearanceReasonUtf8Bytes":1,"deviceGroupNameUtf8Bytes":1,"deviceGroupDescriptionUtf8Bytes":1,"endpointRetirementMaximumDevices":1,"declarationDisplayNameUtf8Bytes":1,"inactiveEnrolmentRetirementMinimumDays":1,"inactiveEnrolmentRetirementMaximumDays":1,"operationScheduleMaximumLeadSeconds":1,"operationScheduleMaximumWindowSeconds":1,"mdmSecretRevealFreshnessSeconds":1,"mdmSecretRevealAssertionLifetimeSeconds":1,"oidcStepUpAuthTimeLeewaySeconds":1,"mdmBaselineBindingRequestBytes":1,"profileRefusalParameterCharacters":1`
	if _, err := parseLimits([]byte(prefix + `,"softwareUpdateLatestMaximumDelayDays":90}`)); err != nil {
		t.Fatalf("valid source rejected: %v", err)
	}
	for _, raw := range []string{prefix + `}`, prefix + `,"softwareUpdateLatestMaximumDelayDays":0}`, prefix + `,"softwareUpdateLatestMaximumDelayDays":4294967296}`} {
		if _, err := parseLimits([]byte(raw)); err == nil {
			t.Fatalf("parseLimits(%s) accepted an absent or out-of-range enforce-latest bound", raw)
		}
	}
}

func TestBaselineBindingRequestBoundComesFromTheLimitsFile(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.MDMBaselineBindingRequestBytes != 524288 {
		t.Fatalf("baseline binding request bound = %d, want 524288", limits.MDMBaselineBindingRequestBytes)
	}
	base := `{"formatVersion":1,"systemShutdownDrainSecondsMaximum":60,"declarationAssetBytes":1,"declarationArchiveAssetBytes":1,"declarationProtectedValueItems":1,"declarationProtectedHeaderUtf8Bytes":1,"declarationProtectedValueUtf8Bytes":1,"fileVaultRotationIntervalMinimumMonths":1,"fileVaultRotationIntervalMaximumMonths":12,"sessionIdleTimeoutMinimumSeconds":300,"sessionIdleTimeoutMaximumSeconds":28800,"sessionAbsoluteLifetimeMinimumSeconds":3600,"sessionAbsoluteLifetimeMaximumSeconds":86400,"pageItems":1,"compliancePageItems":1,"deviceDetailImportRows":1,"cursorUtf8Bytes":1,"responseBytes":1,"custodianLabelUtf8Bytes":1,"noteBodyUtf8Bytes":1,"homebrewClearanceReasonUtf8Bytes":1,"deviceGroupNameUtf8Bytes":1,"deviceGroupDescriptionUtf8Bytes":1,"endpointRetirementMaximumDevices":1,"inactiveEnrolmentRetirementMinimumDays":1,"inactiveEnrolmentRetirementMaximumDays":1,"operationScheduleMaximumLeadSeconds":1,"operationScheduleMaximumWindowSeconds":1,"mdmSecretRevealFreshnessSeconds":1,"mdmSecretRevealAssertionLifetimeSeconds":1,"oidcStepUpAuthTimeLeewaySeconds":1,"softwareUpdateLatestMaximumDelayDays":1,"profileRefusalParameterCharacters":1,"declarationDisplayNameUtf8Bytes":1`
	for name, tail := range map[string]string{
		"missing":  `}`,
		"zero":     `,"mdmBaselineBindingRequestBytes":0}`,
		"overflow": `,"mdmBaselineBindingRequestBytes":2147483647}`,
	} {
		if _, err := parseLimits([]byte(base + tail)); err == nil {
			t.Fatalf("%s: parseLimits accepted an invalid baseline binding request bound", name)
		}
	}
	if _, err := parseLimits([]byte(base + `,"mdmBaselineBindingRequestBytes":1,"profileRefusalParameterCharacters":1}`)); err != nil {
		t.Fatalf("valid minimal bound rejected: %v", err)
	}
}

func TestProfileRefusalParameterBoundComesFromTheLimitsFile(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.ProfileRefusalParameterCharacters != 256 {
		t.Fatalf("profile refusal parameter bound = %d, want 256", limits.ProfileRefusalParameterCharacters)
	}
	base := `{"formatVersion":1,"systemShutdownDrainSecondsMaximum":60,"declarationAssetBytes":1,"declarationArchiveAssetBytes":1,"declarationProtectedValueItems":1,"declarationProtectedHeaderUtf8Bytes":1,"declarationProtectedValueUtf8Bytes":1,"fileVaultRotationIntervalMinimumMonths":1,"fileVaultRotationIntervalMaximumMonths":12,"sessionIdleTimeoutMinimumSeconds":300,"sessionIdleTimeoutMaximumSeconds":28800,"sessionAbsoluteLifetimeMinimumSeconds":3600,"sessionAbsoluteLifetimeMaximumSeconds":86400,"pageItems":1,"compliancePageItems":1,"deviceDetailImportRows":1,"cursorUtf8Bytes":1,"responseBytes":1,"custodianLabelUtf8Bytes":1,"noteBodyUtf8Bytes":1,"homebrewClearanceReasonUtf8Bytes":1,"deviceGroupNameUtf8Bytes":1,"deviceGroupDescriptionUtf8Bytes":1,"endpointRetirementMaximumDevices":1,"declarationDisplayNameUtf8Bytes":1,"inactiveEnrolmentRetirementMinimumDays":1,"inactiveEnrolmentRetirementMaximumDays":1,"operationScheduleMaximumLeadSeconds":1,"operationScheduleMaximumWindowSeconds":1,"mdmSecretRevealFreshnessSeconds":1,"mdmSecretRevealAssertionLifetimeSeconds":1,"oidcStepUpAuthTimeLeewaySeconds":1,"softwareUpdateLatestMaximumDelayDays":1,"mdmBaselineBindingRequestBytes":1`
	for name, tail := range map[string]string{
		"missing":  `}`,
		"zero":     `,"profileRefusalParameterCharacters":0}`,
		"overflow": `,"profileRefusalParameterCharacters":2147483647}`,
	} {
		if _, err := parseLimits([]byte(base + tail)); err == nil {
			t.Fatalf("%s: parseLimits accepted an invalid profile refusal parameter bound", name)
		}
	}
	if _, err := parseLimits([]byte(base + `,"profileRefusalParameterCharacters":1}`)); err != nil {
		t.Fatalf("valid minimal bound rejected: %v", err)
	}
}

func TestSessionLifetimeBoundsComeFromTheLimitsFile(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.SessionIdleTimeoutMinimumSeconds != 300 || limits.SessionIdleTimeoutMaximumSeconds != 28800 ||
		limits.SessionAbsoluteLifetimeMinimumSeconds != 3600 || limits.SessionAbsoluteLifetimeMaximumSeconds != 86400 {
		t.Fatalf("session lifetime bounds = %#v, want idle 300..28800 and absolute 3600..86400", limits)
	}
	// The shipped defaults are the protocol's browser authentication lifetimes.
	if idle := uint64(browserauth.BrowserAuthGeneralSessionIdleLifetimeSeconds); idle < limits.SessionIdleTimeoutMinimumSeconds || idle > limits.SessionIdleTimeoutMaximumSeconds {
		t.Fatalf("protocol idle lifetime %d is outside the bounds", idle)
	}
	if absolute := uint64(browserauth.BrowserAuthGeneralSessionAbsoluteLifetimeSeconds); absolute < limits.SessionAbsoluteLifetimeMinimumSeconds || absolute > limits.SessionAbsoluteLifetimeMaximumSeconds {
		t.Fatalf("protocol absolute lifetime %d is outside the bounds", absolute)
	}
	keys := []string{"sessionIdleTimeoutMinimumSeconds", "sessionIdleTimeoutMaximumSeconds", "sessionAbsoluteLifetimeMinimumSeconds", "sessionAbsoluteLifetimeMaximumSeconds"}
	member := func(idleMinimum, idleMaximum, absoluteMinimum, absoluteMaximum uint64) string {
		return fmt.Sprintf(`"sessionIdleTimeoutMinimumSeconds":%d,"sessionIdleTimeoutMaximumSeconds":%d,"sessionAbsoluteLifetimeMinimumSeconds":%d,"sessionAbsoluteLifetimeMaximumSeconds":%d,`, idleMinimum, idleMaximum, absoluteMinimum, absoluteMaximum)
	}
	source, err := limitsV1SourceReplacing(keys, member(300, 1800, 43200, 43200))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseLimits(source); err != nil {
		t.Fatalf("bounds that only just hold the defaults rejected: %v", err)
	}
	for name, members := range map[string]string{
		"idle minimum below a fresh proof":   member(299, 28800, 3600, 86400),
		"idle minimum above the default":     member(1801, 28800, 3600, 86400),
		"idle maximum below the default":     member(300, 1799, 3600, 86400),
		"absolute minimum zero":              member(300, 28800, 0, 86400),
		"absolute minimum above the default": member(300, 28800, 43201, 86400),
		"absolute maximum below the default": member(300, 28800, 3600, 43199),
		"idle maximum above absolute":        member(300, 86401, 3600, 86400),
		"absolute maximum overflows":         member(300, 28800, 3600, 2147483648),
		"members missing":                    `"sessionIdleTimeoutMinimumSeconds":300,"sessionIdleTimeoutMaximumSeconds":28800,`,
	} {
		source, err := limitsV1SourceReplacing(keys, members)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseLimits(source); err == nil {
			t.Fatalf("%s: parseLimits accepted invalid session lifetime bounds", name)
		}
	}
}

// limitsV1SourceReplacing is the embedded source with keys removed and members
// (a JSON member list ending in a comma) put in their place.
func limitsV1SourceReplacing(keys []string, members string) ([]byte, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(limitsV1Source, &document); err != nil {
		return nil, err
	}
	for _, key := range keys {
		delete(document, key)
	}
	rest, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	return []byte("{" + members + string(rest[1:])), nil
}

func TestDeclarationAssetBoundsComeFromTheLimitsFile(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.DeclarationAssetBytes != 1048576 || limits.DeclarationArchiveAssetBytes != 67108864 {
		t.Fatalf("declaration asset bounds = %d, %d, want 1048576, 67108864", limits.DeclarationAssetBytes, limits.DeclarationArchiveAssetBytes)
	}
	keys := []string{"declarationAssetBytes", "declarationArchiveAssetBytes"}
	member := func(bounded, archive uint64) string {
		return fmt.Sprintf(`"declarationAssetBytes":%d,"declarationArchiveAssetBytes":%d,`, bounded, archive)
	}
	source, err := limitsV1SourceReplacing(keys, member(1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseLimits(source); err != nil {
		t.Fatalf("equal minimal bounds rejected: %v", err)
	}
	for name, members := range map[string]string{
		"bounded zero":          member(0, 1),
		"archive below bounded": member(2, 1),
		"archive overflows":     member(1, 2147483647),
		"archive missing":       `"declarationAssetBytes":1,`,
		"bounded missing":       `"declarationArchiveAssetBytes":1,`,
	} {
		source, err := limitsV1SourceReplacing(keys, members)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseLimits(source); err == nil {
			t.Fatalf("%s: parseLimits accepted invalid declaration asset bounds", name)
		}
	}
}

func TestShutdownDrainBoundComesFromTheLimitsFile(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.SystemShutdownDrainSecondsMaximum != 60 {
		t.Fatalf("shutdown drain bound = %d, want 60 seconds", limits.SystemShutdownDrainSecondsMaximum)
	}
	source := strings.Replace(string(limitsV1Source), `"systemShutdownDrainSecondsMaximum": 60`, `"systemShutdownDrainSecondsMaximum": 0`, 1)
	if source == string(limitsV1Source) {
		t.Fatal("the limits file does not carry the shutdown drain bound")
	}
	if _, err := parseLimits([]byte(source)); err == nil {
		t.Fatal("parseLimits accepted a zero shutdown drain bound")
	}
}

func TestCompliancePageBound(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil || limits.CompliancePageItems <= limits.PageItems {
		t.Fatalf("compliance page size %d, ordinary %d, error %v", limits.CompliancePageItems, limits.PageItems, err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(limitsV1Source, &fields); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", "1", "2147483648"} {
		delete(fields, "compliancePageItems")
		if value != "" {
			fields["compliancePageItems"] = json.RawMessage(value)
		}
		data, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseLimits(data); err == nil {
			t.Fatalf("accepted compliance page bound %q", value)
		}
	}
}

func TestHomebrewClearanceReasonBound(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil || limits.HomebrewClearanceReasonUTF8Bytes != 1024 {
		t.Fatalf("clearance reason limit = %d, %v", limits.HomebrewClearanceReasonUTF8Bytes, err)
	}
	source := map[string]json.RawMessage{}
	if err := json.Unmarshal(limitsV1Source, &source); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", "0", "9223372036854775807"} {
		const field = "homebrewClearanceReasonUtf8Bytes"
		if value == "" {
			delete(source, field)
		} else {
			source[field] = json.RawMessage(value)
		}
		raw, err := json.Marshal(source)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseLimits(raw); err == nil {
			t.Fatalf("invalid clearance limit accepted: %q", value)
		}
	}
}
