package enrolmentlife

import (
	"context"
	"crypto/sha256"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type adeRetirementFixture struct {
	h       *testdb.Harness
	pool    *pgxpool.Pool
	service *Service
	core    *adebridge.BridgeCore
	request RetirementRequest
	native  retirementFixture
	pending [32]byte
	ctx     context.Context
}

// Complete canonical schema, including the actual ADE forward migration.
// The persisted pending reservation/receipts are storage preconditions, not a
// fabricated VerifiedClaims or issuer/Apple-positive proof. Retire itself uses
// the real Owner session, app-role database, core and audit appender.
func newADERetirementFixture(t *testing.T) *adeRetirementFixture {
	return newRetirementOriginFixture(t, true)
}

func newRetirementOriginFixture(t *testing.T, pending bool) *adeRetirementFixture {
	t.Helper()
	f := &adeRetirementFixture{h: lifecycleDatabase(t)}
	var cancel context.CancelFunc
	f.ctx, cancel = context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	// The existing synthetic fleet must match the push custody installed below.
	f.native = seedRetirementWithTopic(t, f.h, lifecyclePushTopic)
	owner := lifecycleOwner(t, f.h)
	owner.IdempotencyDigest, owner.RequestFingerprint = Digests(uuid.NewString(), &f.native.target)
	f.request = RetirementRequest{IssueRequest: owner, EnrolmentID: f.native.target}
	legacy, _ := issuanceService(t, f.h)
	cfg := f.h.ApplicationPool().Config()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	cfg.ConnConfig.RuntimeParams["default_transaction_isolation"] = "repeatable read"
	var err error
	f.pool, err = pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.pool.Close)
	legacy.config.Pool = f.pool
	f.core = retirementCore(f.ctx, t, f.pool)
	f.service, err = NewADE(legacy.config, f.core)
	if err != nil {
		t.Fatal(err)
	}
	f.pending = sha256.Sum256([]byte("retained unissued ADE retirement reservation"))
	if pending {
		seedADERetirementPending(t, f, f.pending)
	}
	return f
}
func retirementCore(ctx context.Context, t *testing.T, pool *pgxpool.Pool) *adebridge.BridgeCore {
	t.Helper()
	var instance string
	if err := pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("synthetic lifecycle wrapping key"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: key[:]})
	if err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := ade.NewCredentialPreparation(pool, factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	core, err := adebridge.NewBridgeCore(prep, verifier)
	if err != nil {
		t.Fatal(err)
	}
	return core
}
func seedADERetirementPending(t *testing.T, f *adeRetirementFixture, digest [32]byte) {
	t.Helper()
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	version, receipt, intent := uuid.New(), uuid.New(), uuid.New()
	var at time.Time
	if err = tx.QueryRow(f.ctx, `SELECT clock_timestamp()-interval '1 hour'`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	// Expired reservation and unavailable current token are intentional: native
	// Owner retirement must close retained history without opening initial custody.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,1,1,decode(repeat('00',12),'hex'),'x',decode(repeat('00',16),'hex'))`, []any{version}},
		{`INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES('retirement-server',$1)`, []any{version.String()}},
		{`INSERT INTO mdm_ade_sync_attempts(server_id,credential_version) VALUES('retirement-server',$1)`, []any{version.String()}},
		{`INSERT INTO mdm_ade_sync_receipts(receipt_id,attempt_id,server_id,credential_version,baseline_receipt_id,full_fetch,sync_started_at,sync_completed_at) SELECT $1,attempt_id,'retirement-server',$2,$1,true,$3,$3 FROM mdm_ade_sync_attempts WHERE server_id='retirement-server'`, []any{receipt, version.String(), at}},
		{`INSERT INTO mdm_ade_assignment_intents(intent_id,server_id,credential_version,profile_uuid,serials,attempt,registered_at) VALUES($1,'retirement-server',$2,'retirement-profile',ARRAY['RETIRE-SERIAL'],1,$3)`, []any{intent, version.String(), at}},
		{`INSERT INTO mdm_ade_assignment_completions(intent_id,completed_at) VALUES($1,$2)`, []any{intent, at}},
		{`INSERT INTO mdm_ade_bridge_assignment_receipts(intent_id,server_id,credential_version,profile_uuid,serial_number,state,observed_at) VALUES($1,'retirement-server',$2,'retirement-profile','RETIRE-SERIAL','SUCCESS',$3)`, []any{intent, version.String(), at}},
		{`INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES($1,$2::timestamptz+interval '15 minutes')`, []any{digest[:], at}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask,issued_at) VALUES($1,8191,$2)`, []any{digest[:], at}},
		{`INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline) VALUES($1,'retirement-server','postgres:mdm-ade-token',$2,'retirement-profile','RETIRE-SERIAL',$3,'brewmdm.ade.machineinfo.signed-claim-lineage.v1',$1,$1,$1,'{}',8191,$4,$4::timestamptz+interval '15 minutes')`, []any{digest[:], version, f.native.channel, at}},
		{`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,kind,state,occurred_at) VALUES($1,1,'reserved','reserved',$2)`, []any{digest[:], at}},
		{`INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,updated_at) VALUES($1,'retirement-server','RETIRE-SERIAL',$2,1,'reserved',$3)`, []any{digest[:], f.native.channel, at}},
		{`INSERT INTO mdm_ade_bridge_admissions(challenge_sha256,revision,envelope_revision,credential_expires_at,receipt_id,baseline_receipt_id,readback_receipt_id,assignment_intent_id,assignment_receipt_id,sync_started_at,sync_completed_at,checked_at) SELECT $1,1,1,$2::timestamptz+interval '30 minutes',$3,$3,$3,$4,assignment_receipt_id,$2,$2,$2 FROM mdm_ade_bridge_assignment_receipts WHERE intent_id=$4`, []any{digest[:], at, receipt, intent}},
	} {
		if _, err = tx.Exec(f.ctx, q.sql, q.args...); err != nil {
			t.Fatalf("seed storage precondition: %v", err)
		}
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestADERetirementNativeCompleteUnion(t *testing.T) {
	t.Parallel()
	f := newADERetirementFixture(t)
	receipt, err := f.service.Retire(f.ctx, f.request)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.LineageCount != 2 || receipt.IdentityCount != 2 || len(receipt.EnrolmentIDs) != 2 || receipt.ParkedCommandCount != 1 {
		t.Fatalf("native Retire omitted unissued ADE lineage: %+v", receipt)
	}
	var state string
	var events, audits, outbox, live int
	err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state,(SELECT count(*) FROM mdm_ade_bridge_events WHERE kind='retired' AND retirement_id=$2),(SELECT count(*) FROM audit_events WHERE subject_id=$2),(SELECT count(*) FROM outbox_events WHERE payload->>'auditEventId' IN (SELECT id::text FROM audit_events WHERE subject_id=$2)),(SELECT count(*) FROM mdm_enrolments WHERE enabled) FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, f.pending[:], receipt.RetirementID).Scan(&state, &events, &audits, &outbox, &live)
	if err != nil || state != "retired" || events != 1 || audits != 1 || outbox != 1 || live != 0 {
		t.Fatalf("retirement not atomic: %s %d %d %d %d %v", state, events, audits, outbox, live, err)
	}
	replay, err := f.service.Retire(f.ctx, f.request)
	if err != nil || !reflect.DeepEqual(receipt, replay) {
		t.Fatalf("native idempotency changed: %v", err)
	}
}
