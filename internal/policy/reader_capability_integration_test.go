package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestEffectiveBundleIsKeyedByReaderCapabilitySet(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx, app := t.Context(), h.ApplicationPool()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, h, owner.userID)
	empty := mintPolicyReaderSession(t, h, device, []string{})
	capable := mintPolicyReaderSession(t, h, device, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1})
	var role string
	var bothActive, emptyIsOlder bool
	if err := app.QueryRow(ctx, `SELECT current_user, empty.status = 'active' AND capable.status = 'active'
		AND least(empty.idle_expires_at, empty.absolute_expires_at, capable.idle_expires_at, capable.absolute_expires_at) > clock_timestamp(),
		empty.created_at < capable.created_at
		FROM device_sessions AS empty JOIN device_sessions AS capable USING (device_id, key_id)
		WHERE empty.token_digest=$1 AND capable.token_digest=$2`, empty, capable).Scan(&role, &bothActive, &emptyIsOlder); err != nil || role != "brewmdm_app" || !bothActive || !emptyIsOlder {
		t.Fatalf("expected two live sessions on one endpoint/key, empty first; role=%s active=%t older=%t err=%v", role, bothActive, emptyIsOlder, err)
	}

	input := safetyBearingPolicy(t)
	service := NewService(app, testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "reader-set", input)); err != nil {
		t.Fatal(err)
	}
	var preissued []byte
	if err := app.QueryRow(ctx, `SELECT transport FROM policy_effective_bundles WHERE device_id=$1 AND effective_revision=1`, device.deviceID).Scan(&preissued); err != nil {
		t.Fatal(err)
	}
	fetch := func(token endpoint.SessionTokenDigest) []byte {
		t.Helper()
		raw, err := service.Effective(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	capableRaw := fetch(capable)
	emptyRaw := fetch(empty)
	if bytes.Equal(capableRaw, emptyRaw) {
		t.Error("different authenticated reader sets received identical transport")
	}
	if hasUpgradeSafety(t, emptyRaw) {
		t.Error("older empty reader's signed payload contains upgradeSafety")
	}
	if t.Failed() {
		t.FailNow()
	}
	var publicKey []byte
	if err := app.QueryRow(ctx, `SELECT public_key FROM policy_signing_roots WHERE epoch=1`).Scan(&publicKey); err != nil {
		t.Fatal(err)
	}
	check := func(raw []byte, revision uint64, safety bool) {
		t.Helper()
		decoded, err := protocol.DecodeEffectivePolicyTransportV2(raw)
		if err != nil {
			t.Fatal(err)
		}
		if decoded.DeviceID != device.deviceID || decoded.EffectiveRevision != revision || decoded.BaselineRevision != 1 || decoded.SigningKeyEpoch != 1 {
			t.Fatalf("wrong bundle coordinates at revision %d", revision)
		}
		want := input.payload
		if !safety {
			want.UpgradeSafety = nil
		}
		wantCanonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(want)
		if err != nil {
			t.Fatal(err)
		}
		canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(decoded.Payload)
		if err != nil || hasUpgradeSafety(t, raw) != safety || !bytes.Equal(canonical, wantCanonical) {
			t.Fatalf("wrong payload projection at revision %d", revision)
		}
		envelope := protocol.EffectivePolicySignedEnvelopeV2{InstanceID: decoded.InstanceID, DeviceID: decoded.DeviceID, BaselineRevision: decoded.BaselineRevision, EffectiveRevision: decoded.EffectiveRevision, SigningKeyEpoch: decoded.SigningKeyEpoch, IssuedAt: decoded.IssuedAt, CanonicalPayloadSHA256: decoded.CanonicalPayloadSHA256, CanonicalPayloadLength: decoded.CanonicalPayloadLength}
		verified, err := protocol.VerifyEffectivePolicySignatureV2(base64.RawURLEncoding.EncodeToString(publicKey), decoded.Signatures[0].Signature, envelope)
		if err != nil || !verified {
			t.Fatalf("projected bundle signature verified=%t err=%v", verified, err)
		}
	}
	check(preissued, 1, false)
	check(capableRaw, 2, true)
	check(emptyRaw, 3, false)
	if got := fetch(empty); !bytes.Equal(got, emptyRaw) {
		t.Fatal("same empty set at the head did not get identical bytes")
	}
	capableAgain := fetch(capable)
	check(capableAgain, 4, true)
	if got := fetch(capable); !bytes.Equal(got, capableAgain) {
		t.Fatal("same capable set at the head did not get identical bytes")
	}

	// Use the pinned V1 vectors, not a second invocation of the implementation.
	for i, expected := range []struct {
		transport []byte
		setDigest string
	}{{preissued, emptyPolicyReaderDigest}, {capableRaw, capablePolicyReaderDigest}, {emptyRaw, emptyPolicyReaderDigest}, {capableAgain, capablePolicyReaderDigest}} {
		var transport, digest []byte
		var activationPreissued bool
		if err := app.QueryRow(ctx, `SELECT transport, reader_capability_set_digest, setup_delivery_preissued FROM policy_effective_bundles
			WHERE device_id=$1 AND effective_revision=$2 AND baseline_revision=1 AND signing_epoch=1`, device.deviceID, i+1).Scan(&transport, &digest, &activationPreissued); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(transport, expected.transport) || hex.EncodeToString(digest) != expected.setDigest {
			t.Fatalf("wrong stored evidence at revision %d", i+1)
		}
		if activationPreissued != (i == 0) {
			t.Fatalf("revision %d preissued at activation = %t, want %t", i+1, activationPreissued, i == 0)
		}
	}
	var head int64
	var deliveries []int64
	if err := app.QueryRow(ctx, `SELECT highest_effective_revision,
		ARRAY(SELECT effective_revision FROM policy_delivery_records WHERE endpoint_id=$1 AND baseline_revision=1 ORDER BY effective_revision)
		FROM policy_device_heads WHERE device_id=$1`, device.deviceID).Scan(&head, &deliveries); err != nil || head != 4 || !slices.Equal(deliveries, []int64{2, 3, 4}) {
		t.Fatalf("head=%d deliveries=%v err=%v", head, deliveries, err)
	}
	var baseline, baselineDigest []byte
	wantBaselineDigest := sha256.Sum256(input.canonical)
	if err := app.QueryRow(ctx, `SELECT canonical_payload, canonical_payload_digest FROM policy_baselines WHERE revision=1`).Scan(&baseline, &baselineDigest); err != nil || !bytes.Equal(baseline, input.canonical) || !bytes.Equal(baselineDigest, wantBaselineDigest[:]) {
		t.Fatalf("baseline evidence not preserved: %v", err)
	}
}

const (
	emptyPolicyReaderDigest   = "151677465d8a8d3b9ebb781c517b890a66459c2181e32a952279b2e447c8281c"
	capablePolicyReaderDigest = "e13071106438acdc909ab9ca7eb4e495f9bfe958b56f7b892e4d0292c62c671d"
	// The pinned V2 candidate vectors' ceiling-only and both set digests.
	ceilingsPolicyReaderDigest        = "94d8b40186701105ef70c9b201bac0181238e7c15e23ef0a5e7f93f9282eb2c3"
	capableCeilingsPolicyReaderDigest = "ae88c52df007e778299db3c717e20d50009e2adf8c61cd16a4dfc8d4ca2e1b62"
)

// A session advertising the version-ceilings capability is served (#1416). The
// capability keys its own bundle and opens nothing: upgradeSafety still follows
// the upgrade-safety capability alone.
func TestEffectiveServesEveryV2ReaderCapabilitySet(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx, app := t.Context(), h.ApplicationPool()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, h, owner.userID)
	ceilings := mintPolicyReaderSession(t, h, device, []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1})
	both := mintPolicyReaderSession(t, h, device, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1, deviceauthv2.VersionCeilingsEnforcementCapabilityV1})
	service := NewService(app, testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "reader-set-v2", safetyBearingPolicy(t))); err != nil {
		t.Fatal(err)
	}
	for index, reader := range []struct {
		token  endpoint.SessionTokenDigest
		safety bool
		digest string
	}{{ceilings, false, ceilingsPolicyReaderDigest}, {both, true, capableCeilingsPolicyReaderDigest}} {
		raw, err := service.Effective(ctx, reader.token)
		if err != nil {
			t.Fatalf("effective policy for reader %d: %v", index, err)
		}
		if hasUpgradeSafety(t, raw) != reader.safety {
			t.Fatalf("reader %d upgradeSafety = %t, want %t", index, !reader.safety, reader.safety)
		}
		again, err := service.Effective(ctx, reader.token)
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("same set at the head did not get identical bytes: %v", err)
		}
		var transport []byte
		var digest string
		// Revision 1 is the bundle issued at activation.
		if err := app.QueryRow(ctx, `SELECT transport, encode(reader_capability_set_digest, 'hex') FROM policy_effective_bundles
			WHERE device_id=$1 AND effective_revision=$2`, device.deviceID, index+2).Scan(&transport, &digest); err != nil || !bytes.Equal(transport, raw) || digest != reader.digest {
			t.Fatalf("stored bundle for reader %d: digest=%q want %q err=%v", index, digest, reader.digest, err)
		}
	}
}

func TestEffectiveAdvancesForNoTermReaderSwitchAndUnboundHead(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx, app := t.Context(), h.ApplicationPool()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, h, owner.userID)
	capable := mintPolicyReaderSession(t, h, device, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1})
	service := NewService(app, testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "reader-set-no-term", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	fetch := func(token endpoint.SessionTokenDigest, revision uint64) ([]byte, protocol.EffectivePolicyBundleV2) {
		t.Helper()
		raw, err := service.Effective(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := protocol.DecodeEffectivePolicyTransportV2(raw)
		if err != nil || decoded.EffectiveRevision != revision || hasUpgradeSafety(t, raw) {
			t.Fatalf("no-term bundle: got revision %d, want %d, err=%v", decoded.EffectiveRevision, revision, err)
		}
		return raw, decoded
	}
	_, empty := fetch(device.tokenDigest, 1)
	_, bound := fetch(capable, 2)
	if empty.CanonicalPayloadSHA256 != bound.CanonicalPayloadSHA256 {
		t.Fatal("no-term payload digest changed with the reader set")
	}
	var digests []string
	if err := app.QueryRow(ctx, `SELECT ARRAY(SELECT encode(reader_capability_set_digest, 'hex')
		FROM policy_effective_bundles WHERE device_id=$1 ORDER BY effective_revision)`, device.deviceID).Scan(&digests); err != nil || !slices.Equal(digests, []string{emptyPolicyReaderDigest, capablePolicyReaderDigest}) {
		t.Fatalf("no-term stored set digests=%v err=%v", digests, err)
	}
	legacyRaw, _ := fetch(device.tokenDigest, 3)
	// Simulate an unbound legacy row using real signed empty-set evidence at
	// its actual revision. NULL must not match even the empty set.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE policy_effective_bundles SET reader_capability_set_digest=NULL WHERE device_id=$1 AND effective_revision=3`, device.deviceID); err != nil {
		t.Fatal(err)
	}
	readLegacy := func() string {
		t.Helper()
		var evidence string
		var raw []byte
		if err := app.QueryRow(ctx, `SELECT b.xmin::text || to_jsonb(b)::text, transport FROM policy_effective_bundles AS b
			WHERE device_id=$1 AND effective_revision=3 AND reader_capability_set_digest IS NULL`, device.deviceID).Scan(&evidence, &raw); err != nil || !bytes.Equal(raw, legacyRaw) {
			t.Fatalf("legacy row not preserved: %v", err)
		}
		return evidence
	}
	legacy := readLegacy()
	replacement, next := fetch(device.tokenDigest, 4)
	if next.CanonicalPayloadSHA256 != empty.CanonicalPayloadSHA256 || bytes.Equal(replacement, legacyRaw) {
		t.Fatal("unbound head was reused or changed the no-term payload")
	}
	if retry, _ := fetch(device.tokenDigest, 4); !bytes.Equal(retry, replacement) {
		t.Fatal("new bound head did not byte-hit")
	}
	if readLegacy() != legacy {
		t.Fatal("refetch rewrote the legacy row")
	}
	var revision int64
	var digest string
	if err := app.QueryRow(ctx, `SELECT h.highest_effective_revision, encode(b.reader_capability_set_digest,'hex')
		FROM policy_device_heads AS h JOIN policy_effective_bundles AS b ON b.device_id=h.device_id AND b.effective_revision=h.highest_effective_revision
		WHERE h.device_id=$1`, device.deviceID).Scan(&revision, &digest); err != nil || revision != 4 || digest != emptyPolicyReaderDigest {
		t.Fatalf("expected replacement head at revision 4 with the empty-set digest: revision=%d digest=%q err=%v", revision, digest, err)
	}
}

func hasUpgradeSafety(t *testing.T, raw []byte) bool {
	t.Helper()
	var transport struct {
		Payload map[string]json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(raw, &transport); err != nil || transport.Payload == nil {
		t.Fatalf("read raw payload: %v", err)
	}
	_, present := transport.Payload["upgradeSafety"]
	return present
}

func safetyBearingPolicy(t *testing.T) AuthoringInput {
	t.Helper()
	base := testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist).payload
	safety := &protocol.EffectivePolicyBundleV2UpgradeSafety{
		QuietHours: protocol.EffectivePolicyBundleV2UpgradeSafetyQuietHours{StartMinute: 60, EndMinute: 120, TimeZone: "Europe/London"},
		Packages: []protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{{
			Package:       protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/hello"},
			TargetVersion: "2.12.3", UpgradeRequirementID: "11111111-1111-1111-1111-111111111111",
			BlockingBehavior:  protocol.EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorDefer,
			BlockingProcesses: []protocol.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess{{Kind: "bundle-identifier", Value: "com.example.Hello"}},
		}},
	}
	contact := &protocol.EffectivePolicyBundleV2AdministratorContact{Email: "it-support@example.com"}
	input, err := NewAuthoringInputWithUpgradeSafety(base.Formulae, base.Casks, nil, nil, nil, contact, safety)
	if err != nil {
		t.Fatal(err)
	}
	return input
}

func mintPolicyReaderSession(t *testing.T, h *testdb.Harness, device policyDeviceFixture, readers []string) endpoint.SessionTokenDigest {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	sessionID, challengeID := uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte("policy-reader-session-" + sessionID.String()))
	if err := store.WithTx(ctx, app, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_authentication_challenges
			(id,device_id,key_id,challenge_digest,body_digest,purpose,status,reader_capabilities,issued_at,expires_at,consumed_at)
			VALUES ($1,$2,$3,$4,$5,'device-session','consumed',$6,$7,$8,$7)`, challengeID, device.deviceID, device.keyID,
			[]byte("reader-challenge"), []byte("reader-body"), readers, now, now.Add(time.Second*time.Duration(deviceauthv2.DeviceAuthenticationV2AuthenticationChallengeLifetimeSeconds))); err != nil {
			return err
		}
		rows, err := devicedb.New(tx).CreateDeviceSessionFromAuthenticationChallenge(ctx, devicedb.CreateDeviceSessionFromAuthenticationChallengeParams{
			ID: pgconv.UUID(sessionID), DeviceID: pgconv.UUID(uuid.MustParse(device.deviceID)), KeyID: pgconv.UUID(uuid.MustParse(device.keyID)),
			AuthenticationChallengeID: pgconv.UUID(challengeID), TokenDigest: digest[:], CreatedAt: pgconv.Timestamptz(now.UTC()),
			IdleExpiresAt:     pgconv.Timestamptz(now.Add(time.Second * time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds)).UTC()),
			AbsoluteExpiresAt: pgconv.Timestamptz(now.Add(time.Second * time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds)).UTC()),
		})
		if err == nil && rows != 1 {
			return pgx.ErrNoRows
		}
		return err
	}); err != nil {
		t.Fatalf("mint policy session: %v", err)
	}
	var stored []string
	if err := app.QueryRow(ctx, `SELECT session.reader_capabilities FROM device_sessions AS session
		JOIN device_authentication_challenges AS challenge ON session.authentication_challenge_id=challenge.id
		WHERE session.id=$1 AND session.token_digest=$2 AND challenge.id=$3 AND session.reader_capabilities=challenge.reader_capabilities`, sessionID, digest[:], challengeID).Scan(&stored); err != nil || !slices.Equal(stored, readers) {
		t.Fatalf("stored session reader binding = %v, want %v, err=%v", stored, readers, err)
	}
	return endpoint.SessionTokenDigest(digest[:])
}
