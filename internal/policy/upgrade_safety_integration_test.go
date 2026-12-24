package policy

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
	"github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

const authoredUpgradePackage = "homebrew/core/hello"

func authoredUpgradeInput(t *testing.T, target string, offset *uint64) AuthoringInput {
	t.Helper()
	formulae := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Required: []string{authoredUpgradePackage}}
	casks := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := NewAuthoringInputWithTerms(formulae, casks, &[]string{}, &[]protocol.EffectivePolicyBundleV2PackageReference{}, &[]string{})
	if err != nil {
		t.Fatal(err)
	}
	if target == "" {
		return input
	}
	input, err = input.withUpgradeSafetyIntent(UpgradeSafetyIntent{
		QuietHours: protocol.EffectivePolicyBundleV2UpgradeSafetyQuietHours{StartMinute: 60, EndMinute: 120, TimeZone: "Europe/London"},
		Packages: []UpgradeSafetyPackageIntent{{
			Package:       protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: authoredUpgradePackage},
			TargetVersion: target, BlockingBehavior: protocol.EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorProceed,
			BlockingProcesses: []protocol.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess{}, DeadlineOffsetSeconds: offset,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return input
}

func TestAuthoredUpgradeRequirementSurvivesReissueAndRetiresOnOfflineRemoval(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx := t.Context()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	first := seedPolicyEnrollment(ctx, t, h, owner.userID)
	second := seedPolicyEnrollment(ctx, t, h, owner.userID)
	firstReader := mintPolicyReaderSession(t, h, first, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1})
	secondReader := mintPolicyReaderSession(t, h, second, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1})
	service := NewService(h.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	var revision uint64
	activate := func(label string, input AuthoringInput) {
		t.Helper()
		receipt, err := service.Activate(ctx, testActivationRequest(t, owner, revision, label, input))
		if err != nil {
			t.Fatal(err)
		}
		revision = receipt.Revision
	}
	fetch := func(token endpoint.SessionTokenDigest) (protocol.EffectivePolicyBundleV2, []byte) {
		t.Helper()
		raw, err := service.Effective(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("deadlineOffsetSeconds")) {
			t.Fatal("signed policy exposed authoring offset")
		}
		bundle, err := protocol.DecodeEffectivePolicyTransportV2(raw)
		if err != nil {
			t.Fatal(err)
		}
		return bundle, raw
	}
	entry := func(bundle protocol.EffectivePolicyBundleV2, target string) protocol.EffectivePolicyBundleV2UpgradeSafetyPackage {
		t.Helper()
		if bundle.Payload.UpgradeSafety == nil || len(bundle.Payload.UpgradeSafety.Packages) != 1 {
			t.Fatalf("missing signed rule for %q", target)
		}
		rule := bundle.Payload.UpgradeSafety.Packages[0]
		id, err := uuid.Parse(rule.UpgradeRequirementID)
		if err != nil || id == uuid.Nil || rule.TargetVersion != target || rule.Package.Identity != authoredUpgradePackage {
			t.Fatalf("wrong signed rule: %#v", rule)
		}
		return rule
	}
	confirmDeadline := func(rule protocol.EffectivePolicyBundleV2UpgradeSafetyPackage, want uint64) {
		t.Helper()
		if rule.DeadlineAt == nil || *rule.DeadlineAt != want {
			t.Fatalf("deadline = %v, want %d", rule.DeadlineAt, want)
		}
	}

	activate("without-deadline", authoredUpgradeInput(t, "2.0.0", nil))
	absent, _ := fetch(firstReader)
	if absent.Payload.UpgradeSafety != nil {
		t.Fatal("rule projected without accepted inventory")
	}
	seedUpgradeInventory(t, h, first.deviceID, "homebrew/core", "3.0.0", "1.0.0")
	mismatch, _ := fetch(firstReader)
	if mismatch.EffectiveRevision != absent.EffectiveRevision || mismatch.Payload.UpgradeSafety != nil {
		t.Fatal("wrong available target changed the projection")
	}
	seedUpgradeInventory(t, h, first.deviceID, "homebrew/core", "2.0.0", "2.0.0")
	upToDate, _ := fetch(firstReader)
	if upToDate.EffectiveRevision != absent.EffectiveRevision || upToDate.Payload.UpgradeSafety != nil {
		t.Fatal("already installed target changed the projection")
	}
	seedUpgradeInventory(t, h, first.deviceID, "homebrew/core", "2.0.0", "1.0.0")
	seedUpgradeInventory(t, h, first.deviceID, "example/tools", "2.0.0", "1.0.0")
	mixed, _ := fetch(firstReader)
	if mixed.EffectiveRevision != absent.EffectiveRevision || mixed.Payload.UpgradeSafety != nil {
		t.Fatal("mixed taps changed the projection")
	}
	if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM device_homebrew_inventory_current_packages WHERE device_id=$1 AND tap_key='example/tools'`, first.deviceID); err != nil {
		t.Fatal(err)
	}
	seedUpgradeInventory(t, h, second.deviceID, "homebrew/core", "2.0.0", "1.0.0")
	if legacy, _ := fetch(second.tokenDigest); legacy.Payload.UpgradeSafety != nil {
		t.Fatal("incapable reader received safety")
	}
	var anchors int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_upgrade_requirements`).Scan(&anchors); err != nil || anchors != 0 {
		t.Fatalf("unqualified reads created %d anchors, err=%v", anchors, err)
	}
	qualified, firstRaw := fetch(firstReader)
	firstRule := entry(qualified, "2.0.0")
	if qualified.EffectiveRevision != absent.EffectiveRevision+1 || qualified.BaselineRevision != absent.BaselineRevision || firstRule.DeadlineAt != nil {
		t.Fatal("same baseline did not reissue a nullable requirement")
	}
	var firstRequired uint64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT first_required_at FROM policy_upgrade_requirements WHERE device_id=$1`, first.deviceID).Scan(&firstRequired); err != nil || firstRequired != qualified.IssuedAt {
		t.Fatalf("first required clock = %d, want %d; err=%v", firstRequired, qualified.IssuedAt, err)
	}
	if _, retry := fetch(firstReader); !bytes.Equal(retry, firstRaw) {
		t.Fatal("unchanged projection was reissued")
	}

	maxOffset := upgradesafety.MaximumUpgradeDeadlineHorizonSeconds
	activate("assign-deadline", authoredUpgradeInput(t, "2.0.0", &maxOffset))
	firstDeadline, _ := fetch(firstReader)
	anchored := entry(firstDeadline, "2.0.0")
	want := firstDeadline.IssuedAt + maxOffset
	confirmDeadline(anchored, want)
	if anchored.UpgradeRequirementID != firstRule.UpgradeRequirementID {
		t.Fatal("adding an offset replaced the requirement")
	}
	secondDeadline, _ := fetch(secondReader)
	secondRule := entry(secondDeadline, "2.0.0")
	confirmDeadline(secondRule, secondDeadline.IssuedAt+maxOffset)
	if secondRule.UpgradeRequirementID == anchored.UpgradeRequirementID {
		t.Fatal("different devices shared a requirement ID")
	}

	zero := uint64(0)
	activate("new-target", authoredUpgradeInput(t, "3.0.0", &zero))
	seedUpgradeInventory(t, h, first.deviceID, "homebrew/core", "3.0.0", "1.0.0")
	changed, _ := fetch(firstReader)
	changedRule := entry(changed, "3.0.0")
	confirmDeadline(changedRule, want)
	if changedRule.UpgradeRequirementID != anchored.UpgradeRequirementID {
		t.Fatal("target change replaced the requirement")
	}
	activate("unrelated-edit", authoredUpgradeInput(t, "", nil))
	preserved, _ := fetch(firstReader)
	confirmDeadline(entry(preserved, "3.0.0"), want)
	activate("clear-offset", authoredUpgradeInput(t, "3.0.0", nil))
	withoutOffset, _ := fetch(firstReader)
	confirmDeadline(entry(withoutOffset, "3.0.0"), want)

	cleared, err := authoredUpgradeInput(t, "", nil).withUpgradeSafetyIntent(UpgradeSafetyIntent{
		QuietHours: protocol.EffectivePolicyBundleV2UpgradeSafetyQuietHours{TimeZone: "Europe/London"},
		Packages:   []UpgradeSafetyPackageIntent{},
	})
	if err != nil {
		t.Fatal(err)
	}
	activate("clear-rules", cleared)
	if empty, _ := fetch(firstReader); empty.Payload.UpgradeSafety != nil {
		t.Fatal("an explicit empty set did not clear the rules")
	}
	activate("restore-rules", authoredUpgradeInput(t, "3.0.0", &zero))
	restored, _ := fetch(firstReader)
	restoredRule := entry(restored, "3.0.0")
	confirmDeadline(restoredRule, want)
	if restoredRule.UpgradeRequirementID != anchored.UpgradeRequirementID {
		t.Fatal("clearing rules ended a still-required package lifetime")
	}

	activate("remove-required", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Open))
	activate("readd-while-offline", authoredUpgradeInput(t, "3.0.0", &zero))
	readded, _ := fetch(firstReader)
	newRule := entry(readded, "3.0.0")
	confirmDeadline(newRule, readded.IssuedAt)
	if newRule.UpgradeRequirementID == anchored.UpgradeRequirementID {
		t.Fatal("offline removal did not retire the old requirement")
	}
}

func TestAuthoredUpgradeSafetyReissuesAuthenticatedV3AndV4(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx := t.Context()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	v3Device := seedPolicyEnrollment(ctx, t, h, owner.userID)
	v4Device := seedPolicyEnrollment(ctx, t, h, owner.userID)
	seedVersionLockAssignmentForPolicy(ctx, t, h, owner.userID, v3Device.deviceID, 2, 3)
	input := withCeilings(t, authoredUpgradeInput(t, "2.0.0", nil), gitCeiling)
	service := NewService(h.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "authored-wrapper", input)); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		device  policyDeviceFixture
		readers []string
		decode  func(*testing.T, []byte) (uint64, uint64, *protocol.EffectivePolicyBundleV2UpgradeSafety)
	}{
		{"v3", v3Device, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1}, func(t *testing.T, raw []byte) (uint64, uint64, *protocol.EffectivePolicyBundleV2UpgradeSafety) {
			t.Helper()
			bundle, err := protocol.DecodeEffectivePolicyTransportV3(raw, []string{protocol.VisibilityCapabilityV1})
			if err != nil || bundle.Payload.VersionLockAssignment == nil || bundle.Payload.ForbiddenLicences == nil {
				t.Fatalf("v3 lost its assignment or explicit empty terms: %v", err)
			}
			return bundle.BaselineRevision, bundle.EffectiveRevision, bundle.Payload.UpgradeSafety
		}},
		{"v4", v4Device, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1, deviceauthv2.VersionCeilingsEnforcementCapabilityV1}, func(t *testing.T, raw []byte) (uint64, uint64, *protocol.EffectivePolicyBundleV2UpgradeSafety) {
			t.Helper()
			bundle := decodeV4Ceilings(t, raw)
			return bundle.BaselineRevision, bundle.EffectiveRevision, bundle.Payload.UpgradeSafety
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			token := mintPolicyReaderSession(t, h, tt.device, tt.readers)
			read := func() []byte {
				t.Helper()
				raw, err := service.Effective(ctx, token)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			baseline, first, safety := tt.decode(t, read())
			if safety != nil {
				t.Fatal("safety appeared without positive inventory")
			}
			seedUpgradeInventory(t, h, tt.device.deviceID, "homebrew/core", "2.0.0", "1.0.0")
			changedRaw := read()
			gotBaseline, successor, safety := tt.decode(t, changedRaw)
			if gotBaseline != baseline || successor != first+1 || safety == nil || len(safety.Packages) != 1 || safety.Packages[0].TargetVersion != "2.0.0" {
				t.Fatal("same baseline did not issue a new signed projection")
			}
			if raw := read(); !bytes.Equal(raw, changedRaw) {
				t.Fatal("unchanged wrapper was not reusable")
			}
		})
	}
}

func seedUpgradeInventory(t *testing.T, h *testdb.Harness, deviceID, tap, target, installed string) {
	t.Helper()
	// Seed the accepted package projection rather than starting an agent or
	// giving the test a bypass in the policy service.
	observation, digest := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(t.Context(), `WITH evidence AS (
		INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
		VALUES($1,$2,'gzip',1,clock_timestamp()) RETURNING device_id,evidence_digest
	), observation AS (
		INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome,package_changes_complete)
		SELECT device_id,$3,statement_timestamp(),statement_timestamp(),statement_timestamp(),statement_timestamp(),'test','test','test',evidence_digest,true,'advanced-changed',false FROM evidence
		RETURNING device_id,observation_id
	)
	INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
	SELECT device_id,'formula',$4,'hello',observation_id,statement_timestamp(),
		jsonb_build_object('outdated',true,'currentVersion',$5::text,'installed',jsonb_build_array(jsonb_build_object('version',$6::text)))
	FROM observation ON CONFLICT(device_id,kind,tap_key,token)
	DO UPDATE SET observation_id=EXCLUDED.observation_id,facts=EXCLUDED.facts`, deviceID, digest[:], observation, tap, target, installed); err != nil {
		t.Fatal(err)
	}
}
