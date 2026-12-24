package upgradesafety

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	runtime "github.com/m7kni/brewmdm-protocol/go/protocol"
	protocol "github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

// operationAuthorityFixture stores one ordinary upgrade offer, the effective
// bundle it names (signed upgradeSafety entry included) and, on request, the
// ordinary start receipt the server accepted for it, as the server's own
// records. Foreign keys to the operation and policy tables these rows hang off
// are not under test, so the fixture writes with replication-role triggers off.
type operationAuthorityFixture struct {
	device, operation, attempt uuid.UUID
	instanceID                 string
	envelope                   []byte
	offer                      runtime.OperationOfferV1
	entry                      runtime.EffectivePolicyBundleV2UpgradeSafetyPackage
}

func seedOperationAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness, revision uint64, withEntry, v9 bool) operationAuthorityFixture {
	t.Helper()
	fixture := operationAuthorityFixture{device: uuid.New(), operation: uuid.New(), attempt: uuid.New(), envelope: bytes.Repeat([]byte{7}, 32)}
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity`).Scan(&fixture.instanceID); err != nil {
		t.Fatal(err)
	}
	deadline := uint64(1_800_000_000)
	fixture.entry = runtime.EffectivePolicyBundleV2UpgradeSafetyPackage{
		Package:       runtime.EffectivePolicyBundleV2PackageReference{Kind: runtime.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/hello"},
		TargetVersion: "2.12.3", UpgradeRequirementID: uuid.NewString(), DeadlineAt: &deadline,
		BlockingBehavior:  runtime.EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorDefer,
		BlockingProcesses: []runtime.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess{{Kind: "bundle-identifier", Value: "com.example.Hello"}},
	}
	section := runtime.EffectivePolicySectionV2{Admission: runtime.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	payload := runtime.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: section, Casks: section}
	if withEntry {
		payload.UpgradeSafety = &runtime.EffectivePolicyBundleV2UpgradeSafety{
			QuietHours: runtime.EffectivePolicyBundleV2UpgradeSafetyQuietHours{StartMinute: 0, EndMinute: 0, TimeZone: "Etc/UTC"},
			Packages:   []runtime.EffectivePolicyBundleV2UpgradeSafetyPackage{fixture.entry},
		}
	}
	canonical, err := runtime.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	payloadDigest := sha256.Sum256(canonical)
	bundle := runtime.EffectivePolicyBundleV2{
		SchemaID: "urn:brewmdm:protocol:effective-policy:v2", ProtocolVersion: 2, InstanceID: fixture.instanceID, DeviceID: fixture.device.String(),
		BaselineRevision: 1, EffectiveRevision: revision, SigningKeyEpoch: 1, IssuedAt: 1_700_000_000, Payload: payload,
		CanonicalPayloadSHA256: base64.RawURLEncoding.EncodeToString(payloadDigest[:]), CanonicalPayloadLength: uint64(len(canonical)),
		Signatures: []runtime.EffectivePolicySignatureV2{{Epoch: 1, Signature: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))}},
	}
	transport, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.DecodeEffectivePolicyTransportV2(transport); err != nil {
		t.Fatalf("fixture bundle does not decode: %v", err)
	}
	if v9 {
		transport, payloadDigest, fixture.envelope = signedV9UpgradeSafetyFixture(t, bundle)
	}
	fixture.offer, err = runtime.BuildOperationOfferV1(runtime.OperationOfferDraftV1{
		OperationID: fixture.operation.String(), DeliveryAttemptID: fixture.attempt.String(), RequestDigest: digest("request"),
		TargetBinding: runtime.TargetBindingV1{EndpointID: fixture.device.String(), DeviceKeyID: uuid.NewString(), DeviceKeyFingerprint: digest("key"), AuthorityVersion: 1},
		Operation:     runtime.HomebrewPolicyOperationV1Upgrade, Target: runtime.HomebrewPackageReferenceV1{Kind: runtime.HomebrewPackageKindV1Formula, Identity: "homebrew/core/hello"},
		PolicyIdentity: runtime.PolicyIdentityV1{EffectiveRevision: revision, AuthenticatedEnvelopeDigest: base64.RawURLEncoding.EncodeToString(fixture.envelope)},
		OfferedAt:      1_700_000_000, LeaseExpiresAt: 1_700_000_000 + runtime.OperationTransportOfferLeaseSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	offerJSON, err := json.Marshal(fixture.offer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.DecodeOperationOfferV1(offerJSON); err != nil {
		t.Fatalf("fixture offer does not decode: %v", err)
	}
	offerDigest, err := base64.RawURLEncoding.DecodeString(fixture.offer.OfferDigest)
	if err != nil {
		t.Fatal(err)
	}
	transportDigest := sha256.Sum256(transport)
	storedRevision, ok := boundedInt64(revision)
	if !ok {
		t.Fatal("revision out of range")
	}
	fixtureTx(ctx, t, harness, func(tx pgx.Tx) {
		mustExec(ctx, t, tx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, fixture.device, "upgrade-safety-authority "+fixture.device.String(), uuid.New())
		mustExec(ctx, t, tx, `INSERT INTO policy_effective_bundles (device_id, effective_revision, baseline_revision, signing_epoch, issued_at, canonical_payload_digest, authenticated_envelope_digest, transport, transport_digest) VALUES ($1,$2,1,1,now(),$3,$4,$5,$6)`, fixture.device, storedRevision, payloadDigest[:], fixture.envelope, transport, transportDigest[:])
		mustExec(ctx, t, tx, `INSERT INTO operation_delivery_attempts (id, operation_id, endpoint_id, attempt_number, offer_digest, offer_json, state, offered_at, lease_expires_at) VALUES ($1,$2,$3,1,$4,$5,'offered',now(),now()+interval '10 minutes')`, fixture.attempt, fixture.operation, fixture.device, offerDigest, offerJSON)
	})
	return fixture
}

func signedV9UpgradeSafetyFixture(t *testing.T, coordinates runtime.EffectivePolicyBundleV2) ([]byte, [sha256.Size]byte, []byte) {
	t.Helper()
	reader := []string{deviceauthv2.LocalHomebrewWritesReaderCapabilityV1, deviceauthv2.UpgradeSafetyReaderCapabilityV1}
	deny := runtime.LocalHomebrewWritesDenyV1
	payload := runtime.EffectivePolicyPayloadV9{
		SchemaRevision: runtime.EffectivePolicyPayloadSchemaRevisionV9, LocalHomebrewWrites: &deny,
		Formulae: coordinates.Payload.Formulae, Casks: coordinates.Payload.Casks, UpgradeSafety: coordinates.Payload.UpgradeSafety,
	}
	canonical, err := runtime.CanonicalizeEffectivePolicyPayloadV9(payload)
	if err != nil {
		t.Fatal(err)
	}
	payloadDigest := sha256.Sum256(canonical)
	bundle := runtime.EffectivePolicyBundleV9{
		SchemaID: runtime.EffectivePolicySchemaIDV9, ProtocolVersion: runtime.EffectivePolicyProtocolVersionV9,
		InstanceID: coordinates.InstanceID, DeviceID: coordinates.DeviceID, BaselineRevision: coordinates.BaselineRevision,
		EffectiveRevision: coordinates.EffectiveRevision, SigningKeyEpoch: coordinates.SigningKeyEpoch, IssuedAt: coordinates.IssuedAt,
		Payload: payload, CanonicalPayloadSHA256: base64.RawURLEncoding.EncodeToString(payloadDigest[:]), CanonicalPayloadLength: uint64(len(canonical)),
	}
	signed, err := runtime.BuildEffectivePolicySignedBytesV9(bundle, reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	otherS := new(big.Int).Sub(private.Curve.Params().N, s)
	if s.Cmp(otherS) > 0 {
		s = otherS
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	bundle.Signatures = []runtime.EffectivePolicySignatureV2{{Epoch: bundle.SigningKeyEpoch, Signature: base64.RawURLEncoding.EncodeToString(signature)}}
	transport, err := runtime.EncodeEffectivePolicyTransportV9(bundle, reader)
	if err != nil {
		t.Fatal(err)
	}
	signatures, err := json.Marshal(bundle.Signatures)
	if err != nil {
		t.Fatal(err)
	}
	envelope := sha256.Sum256(append(signed, signatures...))
	return transport, payloadDigest, envelope[:]
}

func (fixture operationAuthorityFixture) acceptStart(ctx context.Context, t *testing.T, harness *testdb.Harness, acceptedAt uint64) {
	t.Helper()
	receipt := runtime.OperationStartReceiptV1{
		OperationBaseV1: runtime.OperationBaseV1{SchemaID: runtime.OperationStartReceiptV1SchemaID, ProtocolVersion: runtime.OperationCommandProtocolVersion},
		OperationID:     fixture.offer.OperationID, DeliveryAttemptID: fixture.offer.DeliveryAttemptID, OfferDigest: fixture.offer.OfferDigest, State: "running",
		PolicyIdentity: fixture.offer.PolicyIdentity, AcceptedAt: acceptedAt,
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.DecodeOperationStartReceiptV1(raw); err != nil {
		t.Fatalf("fixture start receipt does not decode: %v", err)
	}
	offerDigest, _ := base64.RawURLEncoding.DecodeString(fixture.offer.OfferDigest)
	storedRevision, ok := boundedInt64(fixture.offer.PolicyIdentity.EffectiveRevision)
	if !ok {
		t.Fatal("revision out of range")
	}
	fixtureTx(ctx, t, harness, func(tx pgx.Tx) {
		mustExec(ctx, t, tx, `INSERT INTO operation_starts (delivery_attempt_id, operation_id, endpoint_id, offer_digest, request_digest, request_json, receipt_json, pre_state_digest, policy_effective_revision, policy_envelope_digest, started_at) VALUES ($1,$2,$3,$4,$5,'{}',$6,$7,$8,$9,now())`,
			fixture.attempt, fixture.operation, fixture.device, offerDigest, bytes.Repeat([]byte{2}, 32), raw, bytes.Repeat([]byte{3}, 32), storedRevision, fixture.envelope)
	})
}

// status is the endpoint's view of the fixture offer at one chain position.
func (fixture operationAuthorityFixture) status(t *testing.T, sequence uint64, previous *string, state protocol.StateV1, startAcceptedAt *uint64) Status {
	t.Helper()
	value := Status{
		SchemaID: protocol.StatusSchemaIDV1, ProtocolVersion: protocol.ProtocolVersion, DeferralID: uuid.NewSHA1(fixture.attempt, []byte("deferral")).String(), Sequence: sequence, PreviousStatusDigest: previous,
		InstanceID: fixture.instanceID, DeviceID: fixture.device.String(), OperationID: fixture.offer.OperationID, DeliveryAttemptID: fixture.offer.DeliveryAttemptID, OfferDigest: fixture.offer.OfferDigest,
		PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: fixture.offer.PolicyIdentity.EffectiveRevision, AuthenticatedEnvelopeDigest: fixture.offer.PolicyIdentity.AuthenticatedEnvelopeDigest},
		Package:        protocol.PackageReferenceV1{Kind: "formula", Identity: "homebrew/core/hello"}, TargetVersion: fixture.entry.TargetVersion, UpgradeRequirementID: fixture.entry.UpgradeRequirementID,
		DeadlineAt: fixture.entry.DeadlineAt, DeadlineDisposition: protocol.DeadlineDispositionV1NotReached, State: state, ObservedAt: 1_700_000_100, OperationStartReceiptAcceptedAt: startAcceptedAt,
	}
	if state == protocol.StateV1Ready || state == protocol.StateV1Started {
		processes, count := []protocol.ObservedBlockingProcessV1{}, uint64(0)
		value.ObservedBlockingProcesses, value.ObservedBlockingProcessCount = &processes, &count
	}
	return redigest(t, value)
}

func redigest(t *testing.T, value Status) Status {
	t.Helper()
	_, calculated, err := protocol.StatusDigestV1(value)
	if err != nil {
		t.Fatal(err)
	}
	value.StatusDigest = calculated
	if !protocol.ValidStatusV1(value) {
		t.Fatalf("invalid status fixture: %#v", value)
	}
	return value
}

func fixtureTx(ctx context.Context, t *testing.T, harness *testdb.Harness, write func(pgx.Tx)) {
	t.Helper()
	tx, err := harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	mustExec(ctx, t, tx, `SET LOCAL session_replication_role = replica`)
	write(tx)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func mustExec(ctx context.Context, t *testing.T, tx pgx.Tx, sql string, arguments ...any) {
	t.Helper()
	if _, err := tx.Exec(ctx, sql, arguments...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func TestOperationAuthorityBindsV9UpgradeSafetyToExactIssuedEnvelope(t *testing.T) {
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	fixture := seedOperationAuthority(ctx, t, harness, 7, true, true)
	authority := NewOperationAuthority(harness.ApplicationPool())
	service := NewService(harness.ApplicationPool(), authority, authority)
	status := fixture.status(t, 0, nil, protocol.StateV1Evaluating, nil)
	if result, err := service.Report(ctx, fixture.device.String(), mustJSON(t, status)); err != nil || result.Replayed {
		t.Fatalf("upgrade safety report under the issued v9 policy = %#v, %v", result, err)
	}
	// The term must come from the exact envelope named in the offer, not a
	// different envelope that happens to carry the same coordinates and term.
	var transport []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT transport FROM policy_effective_bundles WHERE device_id=$1 AND effective_revision=7`, fixture.device).Scan(&transport); err != nil {
		t.Fatal(err)
	}
	if _, ok := signedUpgradeSafetyEntry(transport, fixture.instanceID, fixture.device.String(), status.PolicyIdentity.EffectiveRevision, digest("other-envelope"), fixture.offer.Target); ok {
		t.Fatal("upgrade safety was accepted under the wrong authenticated envelope digest")
	}
}

// TestOperationAuthorityBindsStatusToTheRetainedOfferAndSignedEntry drives the
// production composition (the service with OperationAuthority as both its
// offer resolver and its start-receipt verifier) against stored offers,
// bundles and start receipts.
func TestOperationAuthorityBindsStatusToTheRetainedOfferAndSignedEntry(t *testing.T) {
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	authority := NewOperationAuthority(harness.ApplicationPool())
	service := NewService(harness.ApplicationPool(), authority, authority)
	fixture := seedOperationAuthority(ctx, t, harness, 7, true, false)

	binding, err := authority.ResolveUpgradeSafetyOffer(ctx, fixture.status(t, 0, nil, protocol.StateV1Evaluating, nil))
	if err != nil {
		t.Fatal(err)
	}
	if binding.InstanceID != fixture.instanceID || binding.RequirementID != fixture.entry.UpgradeRequirementID || binding.TargetVersion != "2.12.3" || binding.DeadlineAt == nil || *binding.DeadlineAt != *fixture.entry.DeadlineAt || binding.OfferDigest != fixture.offer.OfferDigest {
		t.Fatalf("binding = %#v", binding)
	}

	initial := fixture.status(t, 0, nil, protocol.StateV1Evaluating, nil)
	if result, err := service.Report(ctx, fixture.device.String(), mustJSON(t, initial)); err != nil || result.Replayed {
		t.Fatalf("report bound to the stored offer = %#v, %v", result, err)
	}

	for _, test := range []struct {
		name   string
		mutate func(Status) Status
	}{
		{name: "another requirement than the signed entry", mutate: func(s Status) Status { s.UpgradeRequirementID = uuid.NewString(); return s }},
		{name: "another target version than the signed entry", mutate: func(s Status) Status { s.TargetVersion = "9.9.9"; return s }},
		{name: "another package than the offer", mutate: func(s Status) Status { s.Package.Identity = "homebrew/core/other"; return s }},
		{name: "an attempt the server never offered", mutate: func(s Status) Status { s.DeliveryAttemptID = uuid.NewString(); return s }},
		{name: "another instance", mutate: func(s Status) Status { s.InstanceID = uuid.NewString(); return s }},
	} {
		t.Run(test.name, func(t *testing.T) {
			status := redigest(t, test.mutate(fixture.status(t, 0, nil, protocol.StateV1Evaluating, nil)))
			status.DeferralID = uuid.NewString()
			status = redigest(t, status)
			if _, err := service.Report(ctx, fixture.device.String(), mustJSON(t, status)); !errors.Is(err, ErrConflict) {
				t.Fatalf("Report() = %v, want conflict", err)
			}
		})
	}

	t.Run("a bundle without the upgradeSafety member binds nothing", func(t *testing.T) {
		bare := seedOperationAuthority(ctx, t, harness, 8, false, false)
		if _, err := authority.ResolveUpgradeSafetyOffer(ctx, bare.status(t, 0, nil, protocol.StateV1Evaluating, nil)); err == nil || errors.Is(err, ErrUnavailable) {
			t.Fatalf("resolve against a bundle without the member = %v, want an unbound conflict", err)
		}
	})

	t.Run("started observes the exact accepted ordinary start receipt", func(t *testing.T) {
		ready := fixture.status(t, 1, &initial.StatusDigest, protocol.StateV1Ready, nil)
		if _, err := service.Report(ctx, fixture.device.String(), mustJSON(t, ready)); err != nil {
			t.Fatalf("ready = %v", err)
		}
		acceptedAt := uint64(1_700_000_050) // before the status's observedAt
		wrong := acceptedAt + 1
		if _, err := service.Report(ctx, fixture.device.String(), mustJSON(t, fixture.status(t, 2, &ready.StatusDigest, protocol.StateV1Started, &acceptedAt))); !errors.Is(err, ErrConflict) {
			t.Fatalf("started before any start receipt = %v, want conflict", err)
		}
		fixture.acceptStart(ctx, t, harness, acceptedAt)
		if _, err := service.Report(ctx, fixture.device.String(), mustJSON(t, fixture.status(t, 2, &ready.StatusDigest, protocol.StateV1Started, &wrong))); !errors.Is(err, ErrConflict) {
			t.Fatalf("started naming another receipt time = %v, want conflict", err)
		}
		started := fixture.status(t, 2, &ready.StatusDigest, protocol.StateV1Started, &acceptedAt)
		result, err := service.Report(ctx, fixture.device.String(), mustJSON(t, started))
		if err != nil || result.Receipt.AcceptedState != protocol.StateV1Started {
			t.Fatalf("started with the accepted receipt = %#v, %v", result, err)
		}
	})
}
