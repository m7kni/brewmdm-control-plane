package policy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestEffectiveDeliversAssignedVersionLockAsV3AndReadsItBack(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	manifestDigest := seedVersionLockAssignmentForPolicy(ctx, t, harness, owner.userID, device.deviceID, 1, 2)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "version-lock-v3", safetyBearingPolicy(t))); err != nil {
		t.Fatal(err)
	}
	transport, err := service.Effective(ctx, device.tokenDigest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protocol.DecodeEffectivePolicyTransportV2(transport); err == nil {
		t.Fatal("assigned endpoint received v2 transport")
	}
	decoded, err := protocol.DecodeEffectivePolicyTransportV3(transport, []string{protocol.VisibilityCapabilityV1})
	if err != nil || decoded.Payload.VersionLockAssignment == nil {
		t.Fatalf("v3 transport=%#v err=%v", decoded, err)
	}
	if hasUpgradeSafety(t, transport) || decoded.Payload.UpgradeSafety != nil {
		t.Fatal("empty reader received upgradeSafety in V3")
	}
	var raw []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT signed_assignment FROM version_lock_assignments WHERE endpoint_id=$1 AND effective_revision=1`, device.deviceID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	stored, err := versionlock.DecodeSignedAssignment(raw)
	if err != nil {
		t.Fatal(err)
	}
	assignment := decoded.Payload.VersionLockAssignment
	if assignment.EffectiveRevision != stored.Assignment.EffectiveRevision || assignment.ManifestDigest != stored.Assignment.ManifestDigest || assignment.ManifestDigest != hex.EncodeToString(manifestDigest) {
		t.Fatalf("returned assignment=%#v stored=%#v", assignment, stored.Assignment)
	}
	var assignedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT assigned_at FROM version_lock_assignments WHERE endpoint_id=$1 AND effective_revision=1`, device.deviceID).Scan(&assignedAt); err != nil {
		t.Fatal(err)
	}
	if assignment.IssuedAt != assignedAt.UTC().Format(time.RFC3339Nano) || assignment.IssuedAt == stored.Assignment.IssuedAt {
		t.Fatalf("returned issuedAt=%q assignedAt=%q untrusted=%q", assignment.IssuedAt, assignedAt.UTC().Format(time.RFC3339Nano), stored.Assignment.IssuedAt)
	}
	second, err := service.Effective(ctx, device.tokenDigest)
	if err != nil || !bytes.Equal(second, transport) {
		t.Fatalf("stored v3 readback differs err=%v", err)
	}

	capable := mintPolicyReaderSession(t, harness, device, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1})
	capableRaw, err := service.Effective(ctx, capable)
	if err != nil {
		t.Fatal(err)
	}
	capableV3, err := protocol.DecodeEffectivePolicyTransportV3(capableRaw, []string{protocol.VisibilityCapabilityV1})
	if err != nil || capableV3.EffectiveRevision != 2 || capableV3.Payload.VersionLockAssignment == nil || capableV3.Payload.VersionLockAssignment.EffectiveRevision != 2 || capableV3.Payload.VersionLockAssignment.ManifestDigest != hex.EncodeToString(manifestDigest) || !hasUpgradeSafety(t, capableRaw) {
		t.Fatalf("capable reader did not get safety and its own revision-2 V3 assignment: %v", err)
	}
	if retry, err := service.Effective(ctx, capable); err != nil || !bytes.Equal(retry, capableRaw) {
		t.Fatalf("capable V3 readback differs: %v", err)
	}
	// Only revisions 1 and 2 have assignments. Returning to the empty set
	// must not retrieve revision 1 or carry either assignment to revision 3.
	third, err := service.Effective(ctx, device.tokenDigest)
	if err != nil {
		t.Fatal(err)
	}
	thirdV2, err := protocol.DecodeEffectivePolicyTransportV2(third)
	if err != nil || thirdV2.EffectiveRevision != 3 || hasUpgradeSafety(t, third) {
		t.Fatalf("unassigned successor did not use revision-3 V2: %v", err)
	}
}

func TestEffectiveV3ServesAnExplicitlyClearedTapAllowlist(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := t.Context()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	seedVersionLockAssignmentForPolicy(ctx, t, harness, owner.userID, device.deviceID, 1, 2)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	publish := func(expected uint64, fingerprint string, taps []string) {
		t.Helper()
		input, err := NewAuthoringInputWithTerms(open, open, nil, nil, &taps)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.Activate(ctx, testActivationRequest(t, owner, expected, fingerprint, input)); err != nil {
			t.Fatalf("activate %s: %v", fingerprint, err)
		}
	}
	fetch := func() ([]byte, protocol.EffectivePolicyBundleV3) {
		t.Helper()
		raw, err := service.Effective(ctx, device.tokenDigest)
		if err != nil {
			t.Fatalf("fetch signed v3 policy: %v", err)
		}
		bundle, err := protocol.DecodeEffectivePolicyTransportV3(raw, []string{protocol.VisibilityCapabilityV1})
		if err != nil {
			t.Fatalf("decode signed v3 policy: %v", err)
		}
		return raw, bundle
	}

	publish(0, "v3-with-tap", []string{"example/tools"})
	_, before := fetch()
	if taps := before.Payload.AllowedTaps; len(taps) != 1 || taps[0] != "example/tools" {
		t.Fatalf("initial allowedTaps = %v", taps)
	}

	publish(1, "v3-cleared-taps", []string{})
	raw, cleared := fetch()
	if cleared.BaselineRevision <= before.BaselineRevision || cleared.EffectiveRevision <= before.EffectiveRevision {
		t.Fatal("clearing allowedTaps did not advance the served policy")
	}
	if taps := cleared.Payload.AllowedTaps; taps == nil || len(taps) != 0 {
		t.Fatalf("cleared allowedTaps = %#v, want a present empty list", taps)
	}
	if again, _ := fetch(); !bytes.Equal(raw, again) {
		t.Fatal("readback changed the signed policy")
	}
}

func seedVersionLockAssignmentForPolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, actorID, endpointID string, revisions ...uint64) []byte {
	t.Helper()
	brewfileID := uuid.New()
	source := bytes.Repeat([]byte{0x11}, 32)
	rawManifest, err := os.ReadFile("../versionlock/testdata/manifest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := versionlock.DecodeManifest(rawManifest)
	if err != nil {
		t.Fatal(err)
	}
	canonicalManifest, manifestDigestText, err := versionlock.CanonicalManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest, err := hex.DecodeString(manifestDigestText)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO brewfiles(id,name,source,source_digest,created_by_user_id,created_at,updated_at) VALUES($1,'version lock',E'{}',$2,$3,clock_timestamp(),clock_timestamp())`, brewfileID, source, actorID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO version_lock_manifests(manifest_id,brewfile_id,source_digest,snapshot_id,manifest_digest,canonical_document,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp())`, manifest.ManifestID, brewfileID, source, manifest.Snapshot.ID, manifestDigest, canonicalManifest, actorID); err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := versionlock.NewService(harness.ApplicationPool())
	for _, revision := range revisions {
		assignment, err := versionlock.SignAssignment(versionlock.Assignment{SchemaID: versionlock.AssignmentSchemaID, SchemaVersion: 1, Semantic: versionlock.AdvisoryDesiredState, RequiredConsumerCapability: versionlock.VisibilityCapabilityV1, EffectiveRevision: revision, ManifestDigest: hex.EncodeToString(manifestDigest), SnapshotID: manifest.Snapshot.ID, IssuedAt: "2099-08-30T12:00:00Z"}, "policy-v3-test", private)
		if err != nil {
			t.Fatal(err)
		}
		if err := service.Assign(ctx, endpointID, assignment); err != nil {
			t.Fatal(err)
		}
	}
	return manifestDigest
}
