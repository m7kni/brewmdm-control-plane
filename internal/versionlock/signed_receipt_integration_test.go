package versionlock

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
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocolversionlock "github.com/m7kni/brewmdm-protocol/go/versionlock"
)

func TestAcceptApplicationReceiptBindsActiveSessionKeyAuthorityAssignmentAndReplays(t *testing.T) {
	h := testdb.Start(t)
	ctx := context.Background()
	signedReceiptSchema(ctx, t, h)
	seed := signedReceiptSeed(ctx, t, h)
	service := NewService(h.ApplicationPool())
	receipt, raw := signedReceipt(t, seed, uuid.New())
	first, err := service.AcceptApplicationReceipt(ctx, endpoint.SessionTokenDigest(seed.token), raw)
	if err != nil || first.Status != "committed" {
		t.Fatalf("first accept=%#v err=%v", first, err)
	}
	replayed, err := service.AcceptApplicationReceipt(ctx, endpoint.SessionTokenDigest(seed.token), raw)
	if err != nil || replayed.Status != "replayed" || !replayed.ReceivedAt.Equal(first.ReceivedAt) {
		t.Fatalf("replay=%#v err=%v", replayed, err)
	}
	var storedRaw []byte
	var wire string
	var authority int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT signed_receipt,occurred_at_wire,device_authority_version FROM version_lock_signed_application_receipts WHERE receipt_id=$1`, receipt.ReceiptID).Scan(&storedRaw, &wire, &authority); err != nil {
		t.Fatal(err)
	}
	if string(storedRaw) != string(raw) || wire != receipt.OccurredAt || authority != 1 {
		t.Fatalf("stored receipt projection did not preserve the signed envelope")
	}
	changed := receipt
	changed.Outcome = protocolversionlock.OutcomeFailedV1
	reason := "different signed field"
	changed.Reason = &reason
	changedRaw := signedReceiptRaw(t, seed.private, changed)
	if _, err := service.AcceptApplicationReceipt(ctx, endpoint.SessionTokenDigest(seed.token), changedRaw); !errors.Is(err, ErrConflict) {
		t.Fatalf("same receipt id changed signed field error=%v", err)
	}
}

func TestAcceptApplicationReceiptRejectsInactiveAuthorityAndWrongAssignment(t *testing.T) {
	for _, mutation := range []func(context.Context, *signedReceiptSeedValue){
		func(ctx context.Context, seed *signedReceiptSeedValue) {
			_, _ = seed.h.ApplicationPool().Exec(ctx, `UPDATE device_sessions SET status='revoked' WHERE token_digest=$1`, seed.token)
		},
		func(ctx context.Context, seed *signedReceiptSeedValue) {
			_, _ = seed.h.ApplicationPool().Exec(ctx, `UPDATE device_keys SET status='revoked' WHERE id=$1`, seed.key)
		},
		func(ctx context.Context, seed *signedReceiptSeedValue) {
			_, _ = seed.h.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET authority_version=2 WHERE id=$1`, seed.endpoint)
		},
		func(ctx context.Context, seed *signedReceiptSeedValue) {
			_, _ = seed.h.ApplicationPool().Exec(ctx, `DELETE FROM version_lock_assignments WHERE endpoint_id=$1`, seed.endpoint)
		},
	} {
		h := testdb.Start(t)
		ctx := context.Background()
		signedReceiptSchema(ctx, t, h)
		seed := signedReceiptSeed(ctx, t, h)
		mutation(ctx, &seed)
		_, raw := signedReceipt(t, seed, uuid.New())
		_, err := NewService(h.ApplicationPool()).AcceptApplicationReceipt(ctx, endpoint.SessionTokenDigest(seed.token), raw)
		if err == nil || (!errors.Is(err, ErrUnauthorized) && !errors.Is(err, ErrConflict) && !errors.Is(err, ErrNotFound)) {
			t.Fatalf("authority or assignment mutation accepted: %v", err)
		}
	}
}

func TestApplicationReceiptRejectsHighSAndSignedFieldMutations(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := signedReceiptSeedValue{instance: uuid.New(), endpoint: uuid.New(), key: uuid.New(), private: private}
	public, err := private.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(public)
	seed.fingerprint = fingerprint[:]
	_, raw := signedReceipt(t, seed, uuid.New())
	receipt, err := DecodeApplicationReceiptV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyApplicationReceiptV1(receipt, public); err != nil {
		t.Fatalf("signed receipt did not verify before mutation: %v", err)
	}
	for _, mutate := range []func(*protocolversionlock.ApplicationReceiptV1){
		func(v *protocolversionlock.ApplicationReceiptV1) { v.ManifestDigest = strings.Repeat("b", 64) },
		func(v *protocolversionlock.ApplicationReceiptV1) { v.EffectiveRevision++ },
		func(v *protocolversionlock.ApplicationReceiptV1) { v.DeviceAuthorityVersion++ },
	} {
		v := receipt
		mutate(&v)
		if err := VerifyApplicationReceiptV1(v, public); err == nil {
			t.Fatal("mutated signed field verified")
		}
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(document["signature"].(map[string]any)["value"].(string))
	n := elliptic.P256().Params().N
	s := new(big.Int).SetBytes(sig[32:])
	high := new(big.Int).Sub(n, s).FillBytes(make([]byte, 32))
	copy(sig[32:], high)
	document["signature"].(map[string]any)["value"] = base64.RawURLEncoding.EncodeToString(sig)
	highRaw, _ := json.Marshal(document)
	if _, err := DecodeApplicationReceiptV1(highRaw); err == nil {
		t.Fatal("high-S receipt accepted")
	}
}

type signedReceiptSeedValue struct {
	h                       *testdb.Harness
	instance, endpoint, key uuid.UUID
	private                 *ecdsa.PrivateKey
	fingerprint, token      []byte
}

func signedReceiptSchema(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	for _, statement := range []string{
		`CREATE TABLE brewmdm_instance_identity(instance_id uuid PRIMARY KEY,singleton boolean NOT NULL UNIQUE)`,
		`CREATE TABLE managed_endpoints(id uuid PRIMARY KEY,status text NOT NULL,authority_version bigint NOT NULL)`,
		`CREATE TABLE device_keys(id uuid PRIMARY KEY,device_id uuid NOT NULL,generation integer NOT NULL,public_key bytea NOT NULL,key_fingerprint bytea NOT NULL,status text NOT NULL,UNIQUE(device_id,id))`,
		`CREATE TABLE device_sessions(id uuid PRIMARY KEY,device_id uuid NOT NULL,key_id uuid NOT NULL,token_digest bytea NOT NULL,status text NOT NULL,idle_expires_at timestamptz NOT NULL,absolute_expires_at timestamptz NOT NULL)`,
		`CREATE TABLE version_lock_manifests(manifest_digest bytea PRIMARY KEY)`,
		`CREATE TABLE version_lock_assignments(endpoint_id uuid NOT NULL,effective_revision bigint NOT NULL,manifest_digest bytea NOT NULL REFERENCES version_lock_manifests(manifest_digest),snapshot_id text NOT NULL,signed_assignment bytea NOT NULL,assigned_at timestamptz NOT NULL,PRIMARY KEY(endpoint_id,effective_revision))`,
		`CREATE TABLE version_lock_application_receipts(receipt_id uuid PRIMARY KEY,endpoint_id uuid NOT NULL,effective_revision bigint NOT NULL,manifest_digest bytea NOT NULL,outcome text NOT NULL,occurred_at timestamptz NOT NULL,received_at timestamptz NOT NULL)`,
		`GRANT SELECT,INSERT,UPDATE,DELETE ON brewmdm_instance_identity,managed_endpoints,device_keys,device_sessions,version_lock_manifests,version_lock_assignments,version_lock_application_receipts TO brewmdm_app`,
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile("../../db/schema/000000000172_version_lock_signed_receipts.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range strings.Split(string(raw), ";") {
		if strings.TrimSpace(statement) != "" {
			if _, err := h.MigrationPool().Exec(ctx, statement); err != nil {
				t.Fatalf("apply 172: %v", err)
			}
		}
	}
}

func signedReceiptSeed(ctx context.Context, t *testing.T, h *testdb.Harness) signedReceiptSeedValue {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := private.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(public)
	seed := signedReceiptSeedValue{h: h, instance: uuid.New(), endpoint: uuid.New(), key: uuid.New(), private: private, fingerprint: fingerprint[:]}
	token := sha256.Sum256([]byte(uuid.NewString()))
	seed.token = token[:]
	for _, item := range []struct {
		statement string
		args      []any
	}{
		{`INSERT INTO brewmdm_instance_identity(instance_id,singleton) VALUES($1,true)`, []any{seed.instance}},
		{`INSERT INTO managed_endpoints(id,status,authority_version) VALUES($1,'active',1)`, []any{seed.endpoint}},
		{`INSERT INTO device_keys(id,device_id,generation,public_key,key_fingerprint,status) VALUES($1,$2,1,$3,$4,'active')`, []any{seed.key, seed.endpoint, public, seed.fingerprint}},
		{`INSERT INTO device_sessions(id,device_id,key_id,token_digest,status,idle_expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,'active',clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{uuid.New(), seed.endpoint, seed.key, seed.token}},
		{`INSERT INTO version_lock_manifests(manifest_digest) VALUES($1)`, []any{bytes32(0xaa)}},
		{`INSERT INTO version_lock_assignments(endpoint_id,effective_revision,manifest_digest,snapshot_id,signed_assignment,assigned_at) VALUES($1,3,$2,'snapshot',E'{}',clock_timestamp())`, []any{seed.endpoint, bytes32(0xaa)}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, item.statement, item.args...); err != nil {
			t.Fatal(err)
		}
	}
	return seed
}

func signedReceipt(t *testing.T, seed signedReceiptSeedValue, id uuid.UUID) (protocolversionlock.ApplicationReceiptV1, []byte) {
	t.Helper()
	v := protocolversionlock.ApplicationReceiptV1{SchemaID: protocolversionlock.ReceiptSchemaIDV1, ProtocolVersion: protocolversionlock.ProtocolVersionV1, InstanceID: seed.instance.String(), DeviceID: seed.endpoint.String(), DeviceKeyID: seed.key.String(), DeviceKeyFingerprint: base64.RawURLEncoding.EncodeToString(seed.fingerprint), DeviceAuthorityVersion: 1, ReceiptID: id.String(), EffectiveRevision: 3, ManifestDigest: strings.Repeat("a", 64), Outcome: protocolversionlock.OutcomeAppliedV1, OccurredAt: "2026-08-30T12:00:00.123Z", Signature: protocolversionlock.SignatureV1{Purpose: protocolversionlock.ReceiptPurposeV1, Domain: protocolversionlock.ReceiptDomainV1, Algorithm: protocolversionlock.ReceiptAlgorithmV1, Value: base64.RawURLEncoding.EncodeToString(append(append(make([]byte, 31), 1), append(make([]byte, 31), 1)...))}}
	return v, signedReceiptRaw(t, seed.private, v)
}
func signedReceiptRaw(t *testing.T, private *ecdsa.PrivateKey, value protocolversionlock.ApplicationReceiptV1) []byte {
	t.Helper()
	signed, err := protocolversionlock.BuildApplicationReceiptSignedBytesV1(value)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, private, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
		s.Sub(n, s)
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	value.Signature.Value = base64.RawURLEncoding.EncodeToString(signature)
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func bytes32(v byte) []byte { return bytes.Repeat([]byte{v}, 32) }
