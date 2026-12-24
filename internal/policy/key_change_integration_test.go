package policy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// Changing the key must not change or stop the policy of a Mac that holds the
// old one: that Mac accepts no other key.
func TestEachMacKeepsPolicyUnderTheKeyItHoldsAfterAChange(t *testing.T) {
	harness := startKeyChangeSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	old := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	enrolling := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	activate := func(expected uint64, name string) {
		t.Helper()
		if _, err := service.Activate(ctx, testActivationRequest(t, owner, expected, name, testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
			t.Fatalf("Activate(%s) error = %v", name, err)
		}
	}
	activate(0, "before")
	before := fetchVerifiedPolicy(ctx, t, harness, service, old.tokenDigest, 1)
	bootstrap, err := service.Bootstrap(ctx, old.tokenDigest)
	if err != nil {
		t.Fatal(err)
	}

	changeTestSigningKey(ctx, t, harness, service)

	if after := fetchVerifiedPolicy(ctx, t, harness, service, old.tokenDigest, 1); !bytes.Equal(before, after) {
		t.Fatal("a change of key changed the policy bytes of a Mac on the old key")
	}
	if again, err := service.Bootstrap(ctx, old.tokenDigest); err != nil || !bytes.Equal(bootstrap, again) {
		t.Fatalf("bootstrap retry after a change: same=%t err=%v", bytes.Equal(bootstrap, again), err)
	}
	// A Mac that enrolled before the change and had not yet asked for its trust
	// document expects the key it enrolled with.
	late, err := service.Bootstrap(ctx, enrolling.tokenDigest)
	if err != nil {
		t.Fatalf("Bootstrap() for a Mac that was enrolling = %v", err)
	}
	if decoded, err := protocol.DecodePolicyTrustBootstrapTransportV2(late); err != nil || decoded.PolicyKeyEpoch != 1 {
		t.Fatalf("late bootstrap epoch = %d, err=%v, want 1", decoded.PolicyKeyEpoch, err)
	}

	added := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	activate(1, "after")
	for _, mac := range []struct {
		name  string
		token endpoint.SessionTokenDigest
		id    string
		epoch int64
	}{
		{"old", old.tokenDigest, old.deviceID, 1},
		{"enrolling", enrolling.tokenDigest, enrolling.deviceID, 1},
		{"added", added.tokenDigest, added.deviceID, 2},
	} {
		served := fetchVerifiedPolicy(ctx, t, harness, service, mac.token, mac.epoch)
		if decoded, err := protocol.DecodeEffectivePolicyTransportV2(served); err != nil || decoded.BaselineRevision != 2 {
			t.Errorf("%s Mac follows revision %d, err=%v, want 2", mac.name, decoded.BaselineRevision, err)
		}
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			selected, err := LockSelectedCoordinates(ctx, tx, uuid.MustParse(mac.id))
			if err == nil && (selected.BaselineRevision != 2 || selected.SigningEpoch != mac.epoch) {
				t.Errorf("%s Mac coordinates = %+v, want revision 2 under key %d", mac.name, selected, mac.epoch)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// One Mac whose key no longer signs loses new policy itself. It must not stop
// the publication for the rest.
func TestARetiredKeyStopsPolicyOnlyForTheMacsThatHoldIt(t *testing.T) {
	harness := startKeyChangeSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	left := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "first", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	changeTestSigningKey(ctx, t, harness, service)
	moved := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_signing_roots SET state='retired',retired_at=clock_timestamp(),nonce=NULL,ciphertext=NULL,tag=NULL WHERE epoch=1`); err != nil {
		t.Fatal(err)
	}

	capture := obstest.NewCapture(t)
	var logs bytes.Buffer
	logged := obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
	if _, err := service.Activate(logged, testActivationRequest(t, owner, 1, "second", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatalf("one Mac on a retired key stopped the publication: %v", err)
	}
	const signal = "brewmdm.policy.key.unavailable"
	if strings.Count(logs.String(), signal) != 1 || !strings.Contains(logs.String(), `"brewmdm.policy.signing_epoch":1,"brewmdm.policy.devices":1`) {
		t.Fatalf("the Mac that got no policy was not logged once: %s", logs.String())
	}
	var counted int64
	for _, scope := range capture.Metrics(t).ScopeMetrics {
		for _, metric := range scope.Metrics {
			if sum, ok := metric.Data.(metricdata.Sum[int64]); ok && metric.Name == signal {
				for _, point := range sum.DataPoints {
					counted += point.Value
				}
			}
		}
	}
	if counted != 1 {
		t.Fatalf("%s = %d, want 1", signal, counted)
	}
	fetchVerifiedPolicy(ctx, t, harness, service, moved.tokenDigest, 2)
	if _, err := service.Effective(ctx, left.tokenDigest); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("Effective() under a retired key = %v, want unavailable", err)
	}
}

// The active key must be stored as active. A retiring key must not take new
// enrolments or be changed again.
func TestARetiringKeyIsNotTakenForTheActiveOne(t *testing.T) {
	harness := startKeyChangeSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	seedPolicyEnrollment(ctx, t, harness, owner.userID)
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "first", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_signing_roots SET state='retiring' WHERE epoch=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 1, "second", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); !errors.Is(err, ErrPolicyUnavailable) {
		t.Errorf("Activate() with a retiring key = %v, want unavailable", err)
	}
	if err := service.ChangeSigningKey(ctx, owner.actor(), 1, nil); !errors.Is(err, ErrPolicyUnavailable) {
		t.Errorf("ChangeSigningKey() with a retiring key = %v, want unavailable", err)
	}
}

// startKeyChangeSchema is the whole schema, where an endpoint and the claim that
// made it have a platform and the server has an agent address.
// The shared enrolment seed also runs on a smaller schema that has none.
func startKeyChangeSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	harness := startCompletePolicySchema(t)
	if _, err := harness.AdminPool().Exec(t.Context(), `
		UPDATE brewmdm_instance_identity SET agent_origin='https://control.example.test' WHERE singleton;
		ALTER TABLE managed_endpoints ALTER COLUMN platform SET DEFAULT 'macos', ALTER COLUMN homebrew_prefix SET DEFAULT '/opt/homebrew';
		ALTER TABLE device_authentication_challenges ALTER COLUMN platform SET DEFAULT 'macos', ALTER COLUMN homebrew_prefix SET DEFAULT '/opt/homebrew'`); err != nil {
		t.Fatal(err)
	}
	return harness
}

// changeTestSigningKey makes a second real key active.
func changeTestSigningKey(ctx context.Context, t *testing.T, harness *testdb.Harness, service *Service) {
	t.Helper()
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		instance, err := policydb.New(tx).LockPolicyInstance(ctx)
		if err != nil {
			return err
		}
		root, err := generateSigningRoot(ctx, service.keys, uuid.UUID(instance.InstanceID.Bytes), 2)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE policy_signing_roots SET state='retiring' WHERE epoch=1`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
			VALUES(2,$1,$2,$3,$4,$5,$6,$7,'active',clock_timestamp())`, instance.InstanceID, root.PublicKey, root.Fingerprint, int64(root.WrappingKeyVersion), root.Nonce, root.Ciphertext, root.Tag); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE policy_state SET active_signing_epoch=2 WHERE singleton`)
		return err
	}); err != nil {
		t.Fatalf("change the signing key: %v", err)
	}
}

// fetchVerifiedPolicy fetches a Mac's policy as its agent does and checks it
// against one key.
func fetchVerifiedPolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, service *Service, token endpoint.SessionTokenDigest, epoch int64) []byte {
	t.Helper()
	served, err := service.Effective(ctx, token)
	if err != nil {
		t.Fatalf("Effective() under key %d = %v", epoch, err)
	}
	decoded, err := protocol.DecodeEffectivePolicyTransportV2(served)
	if err != nil {
		t.Fatal(err)
	}
	var publicKey []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT public_key FROM policy_signing_roots WHERE epoch=$1`, epoch).Scan(&publicKey); err != nil {
		t.Fatal(err)
	}
	envelope := protocol.EffectivePolicySignedEnvelopeV2{InstanceID: decoded.InstanceID, DeviceID: decoded.DeviceID, BaselineRevision: decoded.BaselineRevision, EffectiveRevision: decoded.EffectiveRevision, SigningKeyEpoch: decoded.SigningKeyEpoch, IssuedAt: decoded.IssuedAt, CanonicalPayloadSHA256: decoded.CanonicalPayloadSHA256, CanonicalPayloadLength: decoded.CanonicalPayloadLength}
	verified, err := protocol.VerifyEffectivePolicySignatureV2(base64.RawURLEncoding.EncodeToString(publicKey), decoded.Signatures[0].Signature, envelope)
	if err != nil || !verified || decoded.SigningKeyEpoch != uint64(epoch) { // #nosec G115 -- small test epochs.
		t.Fatalf("policy names key %d and verifies=%t with key %d, err=%v", decoded.SigningKeyEpoch, verified, epoch, err)
	}
	return served
}
