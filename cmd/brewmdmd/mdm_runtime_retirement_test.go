package main

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This is expired persisted reservation history, not VerifiedClaims, a fake
// issuer or Apple-positive evidence. Native owner retirement must close this
// unissued lineage even when the current ADE credential cannot be opened.
func seedRuntimePendingRetirement(ctx context.Context, t *testing.T, pool *pgxpool.Pool, channel string) [32]byte {
	t.Helper()
	digest := sha256.Sum256([]byte("synthetic runtime retained pending reservation"))
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	version, receipt, intent := uuid.New(), uuid.New(), uuid.New()
	var at time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()-interval '1 hour'`).Scan(&at); err != nil {
		t.Fatal(err)
	}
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
		{`INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline) VALUES($1,'retirement-server','postgres:mdm-ade-token',$2,'retirement-profile','RETIRE-SERIAL',$3,'brewmdm.ade.machineinfo.signed-claim-lineage.v1',$1,$1,$1,'{}',8191,$4,$4::timestamptz+interval '15 minutes')`, []any{digest[:], version, channel, at}},
		{`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,kind,state,occurred_at) VALUES($1,1,'reserved','reserved',$2)`, []any{digest[:], at}},
		{`INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,updated_at) VALUES($1,'retirement-server','RETIRE-SERIAL',$2,1,'reserved',$3)`, []any{digest[:], channel, at}},
		{`INSERT INTO mdm_ade_bridge_admissions(challenge_sha256,revision,envelope_revision,credential_expires_at,receipt_id,baseline_receipt_id,readback_receipt_id,assignment_intent_id,assignment_receipt_id,sync_started_at,sync_completed_at,checked_at) SELECT $1,1,1,$2::timestamptz+interval '30 minutes',$3,$3,$3,$4,assignment_receipt_id,$2,$2,$2 FROM mdm_ade_bridge_assignment_receipts WHERE intent_id=$4`, []any{digest[:], at, receipt, intent}},
	} {
		if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return digest
}
