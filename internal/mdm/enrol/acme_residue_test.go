package enrol

import (
	"context"
	"testing"
	"time"
)

// The sweep takes expired nonces, old accounts that never had an order and the
// oldest of too many young ones, and nothing that an enrolment may still use.
func TestSweepACMEResidue(t *testing.T) {
	t.Parallel()
	f := newDeviceIdentityFixture(t, time.Hour, true)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_acme_nonces(nonce_sha256,expires_at)
 VALUES(sha256('old'),clock_timestamp()-interval '1 minute'),(sha256('live'),clock_timestamp()+interval '5 minutes')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_acme_accounts(id,jwk_thumbprint,jwk_json,created_at) VALUES
 ('00000000-0000-4000-8000-000000000001',sha256('unused'),'{}',clock_timestamp()-interval '2 hours'),
 ('00000000-0000-4000-8000-000000000002',sha256('ordered'),'{}',clock_timestamp()-interval '2 hours'),
 ('00000000-0000-4000-8000-000000000003',sha256('new'),'{}',clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_acme_orders(id,account_id,challenge_sha256,authz_id,challenge_id,challenge_token,expires_at,
 identifier_dek_generation,identifier_aad_version,identifier_nonce,identifier_ciphertext,identifier_tag)
 SELECT gen_random_uuid(),'00000000-0000-4000-8000-000000000002',digest,gen_random_uuid(),gen_random_uuid(),repeat('t',43),clock_timestamp()-interval '1 hour',
 1,1,decode(repeat('00',12),'hex'),decode('00','hex'),decode(repeat('00',16),'hex') FROM mdm_scep_challenges LIMIT 1`); err != nil {
		t.Fatal(err)
	}
	// As many young accounts as may be held. With the one above that is one too
	// many, so the oldest of these goes.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_acme_accounts(id,jwk_thumbprint,jwk_json,created_at)
 SELECT ('10000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,sha256(n::text::bytea),'{}',clock_timestamp()-interval '1 minute'-n*interval '1 millisecond'
 FROM generate_series(1,10000) AS n`); err != nil {
		t.Fatal(err)
	}
	var now time.Time
	if err := f.pool.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if err := SweepACMEResidue(f.ctx, f.pool, now); err != nil {
		t.Fatal(err)
	}
	var nonces, accounts string
	if err := f.pool.QueryRow(f.ctx, `SELECT
 (SELECT string_agg(CASE nonce_sha256 WHEN sha256('old') THEN 'old' ELSE 'live' END,',') FROM mdm_acme_nonces),
 (SELECT string_agg(right(id::text,1),',' ORDER BY id) FROM mdm_acme_accounts WHERE id::text LIKE '00000000-%')`).Scan(&nonces, &accounts); err != nil {
		t.Fatal(err)
	}
	if nonces != "live" || accounts != "2,3" {
		t.Fatalf("after the sweep nonces=%q accounts=%q, want live and 2,3", nonces, accounts)
	}
	var young int
	var oldestKept bool
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*),bool_or(id='10000000-0000-4000-8000-000000010000') FROM mdm_acme_accounts WHERE id::text LIKE '10000000-%'`).Scan(&young, &oldestKept); err != nil || young != 9999 || oldestKept {
		t.Fatalf("young accounts=%d oldest kept=%t (%v), want the oldest gone", young, oldestKept, err)
	}
}

func TestSweepACMEResidueSkipsAccountTakingAnOrder(t *testing.T) {
	t.Parallel()
	f := newDeviceIdentityFixture(t, time.Hour, true)
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO mdm_acme_accounts(id,jwk_thumbprint,jwk_json,created_at)
 SELECT gen_random_uuid(),sha256(name::bytea),'{}',clock_timestamp()-interval '2 hours'
 FROM (VALUES ('ordering'),('unused')) AS accounts(name)`); err != nil {
		t.Fatal(err)
	}
	// An uncommitted order holds a foreign key lock on one old account.
	order, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = order.Rollback(f.ctx) }()
	tag, err := order.Exec(f.ctx, `INSERT INTO mdm_acme_orders(id,account_id,challenge_sha256,authz_id,challenge_id,challenge_token,expires_at,
 identifier_dek_generation,identifier_aad_version,identifier_nonce,identifier_ciphertext,identifier_tag)
 SELECT gen_random_uuid(),a.id,c.digest,gen_random_uuid(),gen_random_uuid(),repeat('t',43),clock_timestamp()+interval '1 hour',
 1,1,decode(repeat('00',12),'hex'),decode('00','hex'),decode(repeat('00',16),'hex')
 FROM mdm_acme_accounts a CROSS JOIN mdm_scep_challenges c WHERE a.jwk_thumbprint=sha256('ordering') LIMIT 1`)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("staging order: rows=%d err=%v", tag.RowsAffected(), err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	if err := SweepACMEResidue(ctx, f.pool, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := order.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	var kept bool
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*)=1 AND bool_and(jwk_thumbprint=sha256('ordering')) FROM mdm_acme_accounts`).Scan(&kept); err != nil || !kept {
		t.Fatalf("want only the account with an order left, got %t (%v)", kept, err)
	}
}
