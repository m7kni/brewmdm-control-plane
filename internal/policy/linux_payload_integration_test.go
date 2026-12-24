package policy

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// linuxPolicyFixture is a fleet policy with formula and cask terms, and one
// Linux device to receive it.
type linuxPolicyFixture struct {
	harness *testdb.Harness
	owner   policyOwnerFixture
	device  policyDeviceFixture
	service *Service
}

func startLinuxPolicyFixture(t *testing.T) linuxPolicyFixture {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	ctx := context.Background()
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test', agent_origin='https://control.example.test' WHERE singleton;
		-- The shared enrolment seed names neither column.
		ALTER TABLE managed_endpoints ALTER COLUMN platform SET DEFAULT 'macos', ALTER COLUMN homebrew_prefix SET DEFAULT '/opt/homebrew';
		ALTER TABLE device_authentication_challenges ALTER COLUMN platform SET DEFAULT 'macos', ALTER COLUMN homebrew_prefix SET DEFAULT '/opt/homebrew'`); err != nil {
		t.Fatal(err)
	}
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE device_authentication_challenges ALTER COLUMN platform DROP DEFAULT, ALTER COLUMN homebrew_prefix DROP DEFAULT`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, device.deviceID); err != nil {
		t.Fatalf("make the device Linux: %v", err)
	}
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())

	section := func(identity string) protocol.EffectivePolicySectionV2 {
		return protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{identity}, Required: []string{identity}}
	}
	forbidden := []protocol.EffectivePolicyBundleV2PackageReference{
		{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindCask, Identity: "homebrew/cask/forbidden"},
		{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/forbidden"},
	}
	safety := *safetyBearingPolicy(t).payload.UpgradeSafety
	safety.Packages = append([]protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{{
		Package:       protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindCask, Identity: "homebrew/cask/firefox"},
		TargetVersion: "1.0", UpgradeRequirementID: "22222222-2222-2222-2222-222222222222",
		BlockingBehavior:  protocol.EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorProceed,
		BlockingProcesses: []protocol.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess{},
	}}, safety.Packages...)
	input, err := NewAuthoringInputWithUpgradeSafety(section("homebrew/core/git"), section("homebrew/cask/firefox"), nil, &forbidden, nil, nil, &safety)
	if err != nil {
		t.Fatal(err)
	}
	input = withCeilings(t, input, []protocol.VersionCeilingV1{
		{Package: protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindCask, Identity: "homebrew/cask/firefox"}, MaximumVersion: "1.0"},
		{Package: protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/git"}, MaximumVersion: "2.0"},
	})
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "linux-fleet", input)); err != nil {
		t.Fatal(err)
	}
	return linuxPolicyFixture{harness: harness, owner: owner, device: device, service: service}
}

// A Linux device's signed policy carries the formula terms and ceilings. It
// carries no cask term.
func TestEffectivePolicyForALinuxDeviceCarriesNoCaskTerm(t *testing.T) {
	fixture := startLinuxPolicyFixture(t)
	ctx := t.Context()
	raw, err := fixture.service.Effective(ctx, endpoint.SessionTokenDigest(fixture.device.tokenDigest))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := protocol.DecodeEffectivePolicyTransportV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	casks := decoded.Payload.Casks
	if casks.Admission != protocol.EffectivePolicyAdmissionV2Open || len(casks.Allowed)+len(casks.Required)+len(casks.Prohibited) != 0 {
		t.Errorf("casks = %+v, want no cask term", casks)
	}
	if !slices.Equal(decoded.Payload.Formulae.Required, []string{"homebrew/core/git"}) {
		t.Errorf("formulae = %+v", decoded.Payload.Formulae)
	}
	if forbidden := decoded.Payload.ForbiddenPackages; forbidden == nil || len(*forbidden) != 1 || (*forbidden)[0].Identity != "homebrew/core/forbidden" {
		t.Errorf("forbidden packages = %+v, want the formula only", forbidden)
	}

	token := mintPolicyReaderSession(t, fixture.harness, fixture.device, []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1})
	raw, err = fixture.service.Effective(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	ceilings := decodeV4Ceilings(t, raw).Payload.VersionCeilings
	if len(ceilings) != 1 || ceilings[0].Package.Identity != "homebrew/core/git" {
		t.Errorf("ceilings = %+v, want the formula only", ceilings)
	}
	again, err := fixture.service.Effective(ctx, token)
	if err != nil || string(again) != string(raw) {
		t.Fatalf("stored readback differs: %v", err)
	}
}

// The preview lists what the Linux device receives, and lists each cask term
// apart with the platform reason.
func TestExplainNamesTheCaskTermsALinuxDeviceDoesNotReceive(t *testing.T) {
	fixture := startLinuxPolicyFixture(t)
	explained, err := fixture.service.Explain(t.Context(), fixture.device.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(explained)
	if err != nil {
		t.Fatal(err)
	}
	type entry struct {
		Path   string          `json:"path"`
		Value  json.RawMessage `json:"value"`
		Reason string          `json:"reason"`
	}
	var wire struct {
		Entries []entry `json:"entries"`
		Omitted []entry `json:"omitted"`
	}
	if err := json.Unmarshal(encoded, &wire); err != nil {
		t.Fatal(err)
	}
	for _, delivered := range wire.Entries {
		if strings.HasPrefix(delivered.Path, "casks.") || strings.Contains(string(delivered.Value), "cask") {
			t.Errorf("delivered entry %s = %s", delivered.Path, delivered.Value)
		}
	}
	omitted := map[string]string{}
	for _, left := range wire.Omitted {
		if left.Reason != "platform-unsupported" {
			t.Errorf("%s reason = %q", left.Path, left.Reason)
		}
		omitted[left.Path] = string(left.Value)
	}
	for path, value := range map[string]string{
		"casks.required[0]":             `"homebrew/cask/firefox"`,
		"forbiddenPackages[0].identity": `"homebrew/cask/forbidden"`,

		"upgradeSafety.packages[0].package.identity": `"homebrew/cask/firefox"`,
	} {
		if omitted[path] != value {
			t.Errorf("omitted[%s] = %s, want %s", path, omitted[path], value)
		}
	}
}

// A cask ceiling covers no Linux device, so its counts leave them out.
func TestCaskCeilingCountsLeaveOutLinuxDevices(t *testing.T) {
	fixture := startLinuxPolicyFixture(t)
	page, err := versionceiling.NewService(fixture.harness.ApplicationPool(), 100).List(t.Context(), ceilingActor(fixture.owner))
	if err != nil {
		t.Fatal(err)
	}
	covered := map[string]uint64{}
	for _, item := range page.Items {
		covered[item.Package.Kind] = item.Devices.Covered
	}
	if len(covered) != 2 || covered["cask"] != 0 || covered["formula"] != 1 {
		t.Errorf("covered devices = %v, want formula 1 and cask 0", covered)
	}
}

func TestLinuxFormulaReaderGetsSignedFormulaTerms(t *testing.T) {
	fixture := startLinuxPolicyFixture(t)
	manifest := seedVersionLockAssignmentForPolicy(t.Context(), t, fixture.harness, fixture.owner.userID, fixture.device.deviceID, 1, 2)
	readers := deviceauthv2.LinuxFormulaReaderCapabilitiesV11()
	token := mintPolicyReaderSession(t, fixture.harness, fixture.device, readers)
	raw, err := fixture.service.Effective(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := protocol.DecodeEffectivePolicyTransportV4(raw, readers)
	if err != nil {
		t.Fatal(err)
	}
	payload := bundle.Payload
	if got := payload.VersionCeilings; len(got) != 1 || got[0].Package.Identity != "homebrew/core/git" || got[0].MaximumVersion != "2.0" {
		t.Errorf("Linux ceiling = %+v", got)
	}
	if got := payload.UpgradeSafety; got == nil || len(got.Packages) != 1 || got.Packages[0].Package.Identity != "homebrew/core/hello" || got.Packages[0].TargetVersion != "2.12.3" {
		t.Errorf("Linux safety = %+v", got)
	}
	if got := payload.VersionLockAssignment; got == nil || got.ManifestDigest != hex.EncodeToString(manifest) || got.EffectiveRevision != bundle.EffectiveRevision {
		t.Errorf("Linux lock = %+v", got)
	}
	if again, err := fixture.service.Effective(t.Context(), token); err != nil || string(again) != string(raw) {
		t.Fatalf("stored Linux policy changed: %v", err)
	}
	casks := bundle.Payload.Casks
	if !slices.Equal(bundle.Payload.Formulae.Required, []string{"homebrew/core/git"}) || len(casks.Allowed)+len(casks.Required)+len(casks.Prohibited) != 0 || len(bundle.Signatures) == 0 {
		t.Fatal("expected a signed Linux formula policy without cask terms")
	}
}
