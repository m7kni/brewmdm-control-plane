package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestEffectiveReturnsActivationSignedBundleToEnrollmentAndOrdinarySessionsWithoutTouch(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "effective", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	ordinary := seedRemintedPolicySession(ctx, t, harness, device)
	var beforeLastSeen time.Time
	var beforeIdle pgtype.Timestamptz
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_seen_at, idle_expires_at FROM device_sessions WHERE token_digest=$1`, ordinary).Scan(&beforeLastSeen, &beforeIdle); err != nil {
		t.Fatal(err)
	}

	fromEnrollment, err := service.Effective(ctx, device.tokenDigest)
	if err != nil {
		t.Fatalf("Effective(enrollment) error = %v", err)
	}
	fromOrdinary, err := service.Effective(ctx, ordinary)
	if err != nil {
		t.Fatalf("Effective(ordinary) error = %v", err)
	}
	if !bytes.Equal(fromEnrollment, fromOrdinary) {
		t.Fatal("ordinary session received different effective-policy bytes")
	}
	decoded, err := protocol.DecodeEffectivePolicyTransportV2(fromEnrollment)
	if err != nil {
		t.Fatal(err)
	}
	var publicKey []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT public_key FROM policy_signing_roots WHERE epoch=$1`, decoded.SigningKeyEpoch).Scan(&publicKey); err != nil {
		t.Fatal(err)
	}
	envelope := protocol.EffectivePolicySignedEnvelopeV2{InstanceID: decoded.InstanceID, DeviceID: decoded.DeviceID, BaselineRevision: decoded.BaselineRevision, EffectiveRevision: decoded.EffectiveRevision, SigningKeyEpoch: decoded.SigningKeyEpoch, IssuedAt: decoded.IssuedAt, CanonicalPayloadSHA256: decoded.CanonicalPayloadSHA256, CanonicalPayloadLength: decoded.CanonicalPayloadLength}
	verified, err := protocol.VerifyEffectivePolicySignatureV2(base64.RawURLEncoding.EncodeToString(publicKey), decoded.Signatures[0].Signature, envelope)
	if err != nil || !verified || decoded.DeviceID != device.deviceID {
		t.Fatalf("effective verification=%t error=%v bundle=%#v", verified, err, decoded)
	}
	var afterLastSeen time.Time
	var afterIdle pgtype.Timestamptz
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_seen_at, idle_expires_at FROM device_sessions WHERE token_digest=$1`, ordinary).Scan(&afterLastSeen, &afterIdle); err != nil {
		t.Fatal(err)
	}
	if !beforeLastSeen.Equal(afterLastSeen) || beforeIdle != afterIdle {
		t.Fatal("effective delivery extended device-session authority")
	}
}

func TestEffectiveAdministratorContactIsAbsentWhenUnsetAndAdvancesWhenSet(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	absent, err := NewAuthoringInputWithTermsAndAdministratorContact(section, section, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "administrator-contact-absent", absent)); err != nil {
		t.Fatal(err)
	}
	firstRaw, err := service.Effective(ctx, device.tokenDigest)
	if err != nil {
		t.Fatal(err)
	}
	first, err := protocol.DecodeEffectivePolicyTransportV2(firstRaw)
	if err != nil || first.Payload.AdministratorContact != nil || first.EffectiveRevision != 1 {
		t.Fatalf("unset issued policy = %#v, %v", first, err)
	}
	contact := &protocol.EffectivePolicyBundleV2AdministratorContact{Email: "it-support@example.com"}
	set, err := NewAuthoringInputWithTermsAndAdministratorContact(section, section, nil, nil, nil, contact)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 1, "administrator-contact-set", set)); err != nil {
		t.Fatal(err)
	}
	secondRaw, err := service.Effective(ctx, device.tokenDigest)
	if err != nil {
		t.Fatal(err)
	}
	second, err := protocol.DecodeEffectivePolicyTransportV2(secondRaw)
	if err != nil || second.Payload.AdministratorContact == nil || second.Payload.AdministratorContact.Email != contact.Email || second.EffectiveRevision != 2 || first.CanonicalPayloadSHA256 == second.CanonicalPayloadSHA256 {
		t.Fatalf("set issued policy = %#v, %v", second, err)
	}
	var stored string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT email FROM policy_administrator_contacts WHERE baseline_revision=2`).Scan(&stored); err != nil || stored != contact.Email {
		t.Fatalf("stored administrator contact = %q, %v", stored, err)
	}
}

func TestEffectiveRecordsPolicyDeliveryWithoutCompiledBrewfile(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "delivery-without-brewfile", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	var brewfiles int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM brewfiles`).Scan(&brewfiles); err != nil {
		t.Fatal(err)
	}
	if brewfiles != 0 {
		t.Fatalf("brewfiles=%d, want zero", brewfiles)
	}
	if _, err := service.Effective(ctx, device.tokenDigest); err != nil {
		t.Fatal(err)
	}
	var deliveries int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_delivery_records WHERE endpoint_id=$1 AND effective_revision=1`, device.deviceID).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Fatalf("production policy delivery records=%d, want 1", deliveries)
	}
}

func TestEffectiveRecordsDistinctDeliveriesForContentIdenticalRevisions(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	input := testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist)
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "identical-delivery-one", input)); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Effective(ctx, device.tokenDigest); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 1, "identical-delivery-two", input)); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Effective(ctx, device.tokenDigest); err != nil {
		t.Fatal(err)
	}
	var distinctPayloads, deliveries int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(DISTINCT canonical_payload_digest) FROM policy_baselines`).Scan(&distinctPayloads); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_delivery_records WHERE endpoint_id=$1 AND effective_revision IN (1,2)`, device.deviceID).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if distinctPayloads != 1 || deliveries != 2 {
		t.Fatalf("distinct payloads=%d deliveries=%d, want 1 and 2", distinctPayloads, deliveries)
	}
}

func TestEffectiveLazilyIssuesForPostActivationEnrollmentAndLinearizesConcurrentFetch(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "before-enrollment", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	start := make(chan struct{})
	results := make(chan []byte, 2)
	errs := make(chan error, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			value, err := service.Effective(ctx, device.tokenDigest)
			results <- value
			errs <- err
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Effective() error = %v", err)
		}
	}
	var first []byte
	for value := range results {
		if first == nil {
			first = value
		} else if !bytes.Equal(first, value) {
			t.Fatal("concurrent effective fetch returned different bytes")
		}
	}
	var bundles int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_effective_bundles WHERE device_id=$1`, device.deviceID).Scan(&bundles); err != nil {
		t.Fatal(err)
	}
	if bundles != 1 {
		t.Fatalf("concurrent effective fetch persisted %d bundles", bundles)
	}
}

func TestEffectiveFailsClosedForMissingPolicyRevokedAuthorityAndCorruptStoredBundle(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	var logs bytes.Buffer
	noPolicyContext := obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
	if _, err := service.Effective(noPolicyContext, device.tokenDigest); !errors.Is(err, ErrPolicyNotFound) {
		t.Fatalf("Effective() without policy = %v, want not found", err)
	}
	if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) {
		t.Fatalf("expected missing policy emitted transaction failure: %s", logs.String())
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "corruption", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	var transport []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT transport FROM policy_effective_bundles WHERE device_id=$1`, device.deviceID).Scan(&transport); err != nil {
		t.Fatal(err)
	}
	transport[len(transport)-1] ^= 1
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_effective_bundles SET transport=$2 WHERE device_id=$1`, device.deviceID, transport); err == nil {
		t.Fatal("application role unexpectedly mutated immutable effective bundle")
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE policy_effective_bundles SET transport=$2 WHERE device_id=$1`, device.deviceID, transport); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Effective(ctx, device.tokenDigest); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("Effective() corrupt stored bundle = %v, want unavailable", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_sessions SET status='revoked', revoked_at=clock_timestamp() WHERE id=$1`, device.sessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Effective(ctx, device.tokenDigest); !errors.Is(err, ErrPolicyUnauthorized) {
		t.Fatalf("Effective() revoked session = %v, want unauthorized", err)
	}
	var bundleCount int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_effective_bundles`).Scan(&bundleCount); err != nil {
		t.Fatal(err)
	}
	if bundleCount != 1 {
		t.Fatalf("failed effective paths created %d bundles", bundleCount)
	}
}

func TestEffectiveUnknownWrappingVersionFailsWithoutReplacingEvidence(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "unknown-wrapping", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_signing_roots SET wrapping_key_version=wrapping_key_version+1`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Effective(ctx, device.tokenDigest); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("Effective() unknown wrapping version = %v, want unavailable", err)
	}
	var bundles int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_effective_bundles`).Scan(&bundles); err != nil {
		t.Fatal(err)
	}
	if bundles != 1 {
		t.Fatalf("unknown wrapping version changed bundle count to %d", bundles)
	}
}

func TestEffectiveTransportDigestMatchesStoredEvidence(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "digest", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	transport, err := service.Effective(ctx, device.tokenDigest)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(transport)
	var stored []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT transport_digest FROM policy_effective_bundles WHERE device_id=$1`, device.deviceID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want[:], stored) {
		t.Fatal("effective transport digest mismatch")
	}
}

func TestEffectiveAuthenticatedEnvelopeDigestIncludesCanonicalSignatureSet(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "authenticated-envelope-digest", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	transport, err := service.Effective(ctx, device.tokenDigest)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := protocol.DecodeEffectivePolicyTransportV2(transport)
	if err != nil {
		t.Fatal(err)
	}
	signedBytes, err := protocol.BuildEffectivePolicySignedBytesV2(protocol.EffectivePolicySignedEnvelopeV2{
		InstanceID: bundle.InstanceID, DeviceID: bundle.DeviceID, BaselineRevision: bundle.BaselineRevision,
		EffectiveRevision: bundle.EffectiveRevision, SigningKeyEpoch: bundle.SigningKeyEpoch, IssuedAt: bundle.IssuedAt,
		CanonicalPayloadSHA256: bundle.CanonicalPayloadSHA256, CanonicalPayloadLength: bundle.CanonicalPayloadLength,
	})
	if err != nil {
		t.Fatal(err)
	}
	canonicalSignatures, err := json.Marshal(bundle.Signatures)
	if err != nil {
		t.Fatal(err)
	}
	authenticatedEnvelope := make([]byte, 0, len(signedBytes)+len(canonicalSignatures))
	authenticatedEnvelope = append(authenticatedEnvelope, signedBytes...)
	authenticatedEnvelope = append(authenticatedEnvelope, canonicalSignatures...)
	want := sha256.Sum256(authenticatedEnvelope)
	var stored []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT authenticated_envelope_digest FROM policy_effective_bundles WHERE device_id=$1`, device.deviceID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want[:], stored) {
		t.Fatalf("authenticated effective-policy envelope digest = %x, want %x over signed frames and canonical signature set", stored, want)
	}
}
