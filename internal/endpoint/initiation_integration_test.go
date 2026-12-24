package endpoint_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentrecord"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

func TestClaimInitiationOwnsAuthorityAndAtomicallyPersistsPreapproval(t *testing.T) {
	harness := startEndpointSchema(t)
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	input := initiationInput(t, base64.RawURLEncoding.EncodeToString(publicKey))
	seed := make([]byte, deviceauthv2.DeviceAuthenticationV2UnsignedRequestBodyBytes)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	first, err := endpoint.NewClaimInitiationService(harness.ApplicationPool(), bytes.NewReader(seed)).Initiate(ctx, input)
	if err != nil {
		t.Fatalf("Initiate: %v", err)
	}
	var storedInstanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&storedInstanceID); err != nil {
		t.Fatalf("read stored instance identity: %v", err)
	}
	if first.InstanceID != storedInstanceID {
		t.Fatalf("initiation instance ID = %q, want stored immutable identity %q", first.InstanceID, storedInstanceID)
	}
	if first.ClaimSecret == "" || first.LocatorCode == "" || first.Challenge == "" {
		t.Fatal("missing one-time presentation")
	}
	if first.ClaimExpiresAt.Sub(first.IssuedAt).Seconds() != float64(deviceauthv2.DeviceAuthenticationV2InteractiveClaimLifetimeSeconds) || first.ChallengeExpiresAt.Sub(first.IssuedAt).Seconds() != float64(deviceauthv2.DeviceAuthenticationV2PreApprovalChallengeLifetimeSeconds) {
		t.Fatal("expiry did not use generated protocol lifetimes")
	}
	if !first.ChallengeExpiresAt.Before(first.ClaimExpiresAt) {
		t.Fatalf("interactive construction expiry ordering changed: claim=%s challenge=%s", first.ClaimExpiresAt, first.ChallengeExpiresAt)
	}
	var secretDigest, locatorDigest, challengeDigest []byte
	var deviceIdentityCustody string
	var proposedAuthorityVersion int64
	var purpose string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT claim.secret_digest, claim.locator_digest, claim.device_identity_custody, claim.proposed_device_authority_version, challenge.challenge_digest, challenge.purpose FROM device_enrollment_claims AS claim JOIN device_authentication_challenges AS challenge ON challenge.device_id = claim.reserved_device_id WHERE claim.id = $1`, first.ClaimID).Scan(&secretDigest, &locatorDigest, &deviceIdentityCustody, &proposedAuthorityVersion, &challengeDigest, &purpose); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(secretDigest, locatorDigest) || bytes.Equal(secretDigest, challengeDigest) || bytes.Equal(locatorDigest, challengeDigest) {
		t.Fatal("purpose-separated digests collided")
	}
	if purpose != "preapproval" {
		t.Fatalf("purpose = %q", purpose)
	}
	if deviceIdentityCustody != enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody {
		t.Fatalf("device identity custody = %q, want %q", deviceIdentityCustody, enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody)
	}
	if proposedAuthorityVersion <= 0 {
		t.Fatalf("PostgreSQL proposed authority floor = %d", proposedAuthorityVersion)
	}
	assertDuplicateInitiationFailure(ctx, t, endpoint.NewClaimInitiationService(harness.ApplicationPool(), bytes.NewReader(seed)), input, first)

	var claims, challenges int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_enrollment_claims), (SELECT count(*) FROM device_authentication_challenges)`).Scan(&claims, &challenges); err != nil {
		t.Fatal(err)
	}
	if claims != 1 || challenges != 1 {
		t.Fatalf("rollback counts claims=%d challenges=%d", claims, challenges)
	}
}

func assertDuplicateInitiationFailure(ctx context.Context, t *testing.T, service *endpoint.ClaimInitiationService, input endpoint.ClaimInitiationInput, first endpoint.ClaimInitiationResult) {
	t.Helper()
	capture := obstest.NewCapture(t)
	ctx = obs.WithLogger(ctx, obs.NewLogger(slog.LevelInfo))
	requestCtx, span := capture.Provider.Tracer("test").Start(ctx, "synthetic enrolment request", trace.WithSpanKind(trace.SpanKindServer))
	_, err := service.Initiate(requestCtx, input)
	span.End()
	if !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatal("duplicate server authority did not return the closed failure")
	}
	if len(capture.Logs) != 1 || capture.Logs[0].Body().AsString() != "brewmdm.store.transaction.failed" {
		t.Fatal("expected one exported transaction failure")
	}
	log := capture.Logs[0]
	if log.TraceID() != span.SpanContext().TraceID() || log.SpanID() != span.SpanContext().SpanID() {
		t.Error("transaction failure log does not correlate with the request span")
	}
	spans := capture.Traces.GetSpans()
	if len(spans) != 1 || spans[0].Status.Code != codes.Error || spans[0].SpanContext.SpanID() != log.SpanID() {
		t.Fatal("expected the correlated request span to export an error")
	}
	fields := make(map[attribute.Key]string)
	log.WalkAttributes(func(kv attribute.KeyValue) bool { fields[kv.Key] = kv.Value.AsString(); return true })
	spanFields := attribute.NewSet(spans[0].Attributes...)
	for key, want := range map[attribute.Key]string{
		"store.transaction.domain": "application", "store.transaction.phase": "operation",
		"store.transaction.operation": "endpoint.enrollment.claim.initiate", "store.transaction.error.type": "unavailable",
	} {
		value, _ := spanFields.Value(key)
		if fields[key] != want || value.AsString() != want {
			t.Errorf("expected %s=%s in the failure log and span", key, want)
		}
	}
	exported := capture.ExportedFields(t)
	for _, marker := range []string{"device_enrollment_claims", "23505", string(input.UnsignedBody), input.ProposedName, input.PublicKey,
		first.ClaimID, first.DeviceID, first.KeyID, first.ChallengeID, first.ClaimSecret, first.Challenge, first.LocatorCode} {
		if bytes.Contains(exported, []byte(marker)) {
			t.Error("private enrolment or PostgreSQL detail reached telemetry")
		}
	}
}

func TestClaimInitiationPersistsAnAbsentProposedPlacementAsNull(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	encodedKey := base64.RawURLEncoding.EncodeToString(publicKey)
	body, err := json.Marshal(map[string]any{
		"messageType":           "interactive-claim-initiation",
		"protocolVersion":       deviceauthv2.DeviceAuthenticationV2ProtocolVersion,
		"proposedDeviceName":    "Build Mac",
		"proposedPlacement":     nil,
		"endpointUpdateVariant": "test",
		"publicKey":             encodedKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := endpoint.NewClaimInitiationService(harness.ApplicationPool(), nil).Initiate(ctx, endpoint.ClaimInitiationInput{
		ProposedName:          "Build Mac",
		EndpointUpdateVariant: updatevariant.Test,
		PublicKey:             encodedKey,
		UnsignedBody:          body,
	})
	if err != nil {
		t.Fatalf("Initiate without proposed placement: %v", err)
	}
	var placementIsNull bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT proposed_placement IS NULL FROM device_enrollment_claims WHERE id = $1`, result.ClaimID).Scan(&placementIsNull); err != nil {
		t.Fatal(err)
	}
	if !placementIsNull {
		t.Fatal("absent proposed placement was not persisted as null")
	}
}

func TestClaimInitiationRejectsVariantMismatchWithoutPersistingClaim(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	input := initiationInput(t, base64.RawURLEncoding.EncodeToString(publicKey))
	input.EndpointUpdateVariant = updatevariant.Production

	if _, err := endpoint.NewClaimInitiationService(harness.ApplicationPool(), nil).Initiate(ctx, input); err == nil {
		t.Fatal("claim initiation accepted a variant different from its signed body")
	}
	var claims int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_enrollment_claims`).Scan(&claims); err != nil {
		t.Fatal(err)
	}
	if claims != 0 {
		t.Fatalf("variant mismatch persisted %d claims", claims)
	}
}

func TestConcurrentClaimInitiationWithSameGeneratedAuthorityHasOneWinner(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	input := initiationInput(t, base64.RawURLEncoding.EncodeToString(publicKey))
	seed := make([]byte, deviceauthv2.DeviceAuthenticationV2UnsignedRequestBodyBytes)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	outcomes := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			_, err := endpoint.NewClaimInitiationService(harness.ApplicationPool(), bytes.NewReader(seed)).Initiate(ctx, input)
			outcomes <- err
		}()
	}
	close(start)
	var successes, rejected int
	for range 2 {
		if err := <-outcomes; err == nil {
			successes++
		} else {
			rejected++
		}
	}
	if successes != 1 || rejected != 1 {
		t.Fatalf("concurrent outcomes successes=%d rejected=%d", successes, rejected)
	}
	var claims, challenges int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_enrollment_claims), (SELECT count(*) FROM device_authentication_challenges WHERE status = 'pending' AND purpose = 'preapproval')`).Scan(&claims, &challenges); err != nil {
		t.Fatal(err)
	}
	if claims != 1 || challenges != 1 {
		t.Fatalf("active admission claims=%d challenges=%d", claims, challenges)
	}
}

func initiationInput(t *testing.T, publicKey string) endpoint.ClaimInitiationInput {
	t.Helper()
	body := map[string]any{"messageType": "interactive-claim-initiation", "protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion, "proposedDeviceName": "Build Mac", "proposedPlacement": "engineering/macos", "endpointUpdateVariant": "test", "publicKey": publicKey}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return endpoint.ClaimInitiationInput{ProposedName: "Build Mac", ProposedPlacement: "engineering/macos", EndpointUpdateVariant: updatevariant.Test, PublicKey: publicKey, UnsignedBody: raw}
}
