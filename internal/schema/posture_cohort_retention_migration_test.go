package schema_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// Walk real retained grants from immutable 112 through 113, not a current-schema
// fixture. The old closed-row deletion failure is the predecessor control.
func TestPostureCohortRetentionMigration113ExtendsExact112(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "113" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "112" {
		t.Fatal("113 requires actual 112 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const predecessor = "9ae7154608e11e1476a8cc53424a64e63e974ca6a806097c8fc43c5492fa43cd"
	if prior.HexDigest() != predecessor || current.Steps[index-1].ToDigest != predecessor || current.Steps[index].FromDigest != predecessor || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("113 predecessor/target is not the exact 112 chain")
	}
	if bytes.Contains(prior.SQL, []byte("ADD COLUMN live_group_id")) || !bytes.Contains(target.SQL, []byte("ADD COLUMN live_group_id")) {
		t.Fatal("113 must add cohort retention to 112")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	app, owner := h.ApplicationPool(), h.MigrationPool()
	actor, group, closed := uuid.New(), uuid.New(), uuid.New()
	live, revoked, expired := uuid.New(), uuid.New(), uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := app.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := owner.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{group, closed} {
		tx, err := app.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{
			`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$3,2,$2,now(),now())`,
			`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Original servers',sha256('one'),$2,now()),($1,2,$3,sha256('two'),$2,now())`,
		} {
			if _, err := tx.Exec(ctx, q, id, actor, "Current-"+id.String()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO posture_cohort_exceptions(id,group_id,group_revision,policy_id,rule_id,granted_by,granted_at,expires_at) VALUES($1,$2,1,'macos','firewall',$3,now()-interval '2 hours',now()+interval '1 hour')`, live, group, actor)
	exec(`INSERT INTO posture_cohort_exceptions(id,group_id,group_revision,policy_id,rule_id,granted_by,granted_at,expires_at,revoked_by,revoked_at) VALUES($1,$2,1,'macos','storage-encryption',$3,now()-interval '2 hours',now()+interval '1 hour',$3,now()-interval '1 hour')`, revoked, closed, actor)
	exec(`INSERT INTO posture_cohort_exceptions(id,group_id,group_revision,policy_id,rule_id,granted_by,granted_at,expires_at) VALUES($1,$2,1,'macos','firewall',$3,now()-interval '2 hours',now()-interval '1 hour')`, expired, closed, actor)
	reject := func(code, query string, args ...any) {
		t.Helper()
		_, err := app.Exec(ctx, query, args...)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != code {
			t.Fatalf("%s: got %v, want SQLSTATE %s", query, err, code)
		}
	}
	// This production removal fails on 112 even though every grant is closed.
	reject("23503", `SELECT fleet_config_delete_resource('group',$1)`, closed)
	t.Log("112 control: production delete rejects retained revoked/expired rows (23503)")
	retained := func() string {
		t.Helper()
		var raw string
		if err := app.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(e)-'live_group_id'-'group_name_snapshot' ORDER BY id)::text FROM posture_cohort_exceptions e`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := retained()
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded 113 catalogue differs from fresh exact113")
	}
	if retained() != before {
		t.Fatal("113 rewrote immutable grant/revoke fields")
	}
	var count int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id='113' AND from_digest=$1 AND to_digest=$2`, prior.HexDigest(), target.HexDigest()).Scan(&count); err != nil || count != 1 {
		t.Fatalf("113 ledger count=%d err=%v", count, err)
	}
	if err := app.QueryRow(ctx, `SELECT count(*) FROM posture_cohort_exceptions WHERE live_group_id=group_id AND group_revision=1 AND group_name_snapshot='Original servers'`).Scan(&count); err != nil || count != 3 {
		t.Fatalf("backfilled identities/names=%d err=%v", count, err)
	}
	// The only live grant is on revision 1, while revision 2 is current.
	reject("23503", `SELECT fleet_config_delete_resource('group',$1)`, group)
	for _, query := range []string{
		`UPDATE posture_cohort_exceptions SET live_group_id=NULL WHERE id=$1`,
		`UPDATE posture_cohort_exceptions SET group_name_snapshot='rewritten' WHERE id=$1`,
		`DELETE FROM posture_cohort_exceptions WHERE id=$1`,
	} {
		reject("42501", query, revoked)
	}
	exec(`SELECT fleet_config_delete_resource('group',$1)`, closed)
	exec(`UPDATE posture_cohort_exceptions SET revoked_by=$2,revoked_at=clock_timestamp() WHERE id=$1`, live, actor)
	exec(`SELECT fleet_config_delete_resource('group',$1)`, group)
	if err := app.QueryRow(ctx, `SELECT count(*) FROM posture_cohort_exceptions WHERE live_group_id IS NULL AND group_name_snapshot='Original servers' AND group_revision=1`).Scan(&count); err != nil || count != 3 {
		t.Fatalf("detached history=%d err=%v", count, err)
	}
	// The original revoked and expired records remain byte-identical.
	var stable int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM posture_cohort_exceptions WHERE id IN ($1,$2) AND (to_jsonb(posture_cohort_exceptions)-'live_group_id'-'group_name_snapshot') IN (SELECT value FROM jsonb_array_elements($3::jsonb))`, revoked, expired, before).Scan(&stable); err != nil || stable != 2 {
		t.Fatalf("closed history changed=%d err=%v", stable, err)
	}
	recreated := uuid.New()
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$3,1,$2,now(),now());`, recreated, actor, "Current-"+closed.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Original servers',sha256('new'),$2,now())`, recreated, actor); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	reject("42501", `UPDATE posture_cohort_exceptions SET live_group_id=$2 WHERE id=$1`, revoked, recreated)
	// Even an owner-role write cannot reattach a detached historical grant.
	_, err = owner.Exec(ctx, `UPDATE posture_cohort_exceptions SET live_group_id=$2 WHERE id=$1`, revoked, recreated)
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23514" {
		t.Fatalf("history reattachment guard: %v", err)
	}
	if err := app.QueryRow(ctx, `SELECT count(*) FROM posture_cohort_exceptions e JOIN device_groups g ON g.id=e.live_group_id WHERE g.id=$1`, recreated).Scan(&count); err != nil || count != 0 {
		t.Fatalf("recreated group revived %d grants: %v", count, err)
	}
	t.Log("actual 112→113 upgrade: retained rows/ledger/privileges, old-revision live refusal, closed delete/recreate, fresh fingerprint PASS")
}
