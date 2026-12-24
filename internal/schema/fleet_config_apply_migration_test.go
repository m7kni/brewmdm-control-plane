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

// The proof enters the production runner at the exact immutable047 digest,
// walks immutable048 forward, and checks its ledger, fresh/migrated catalogue
// equivalence, retained token and Brewfile rows, the refusal of pre-gate apply
// tokens, and that removal exists only through the definer function.
func TestFleetConfigApplyMigration048Composition(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "048" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "047" {
		t.Fatal("048 requires immutable047 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const from = "a6d08a8c03fe8c1fe3f7379ef3a47237616008851bcf20132f1c658446487b4c"
	if prior.HexDigest() != from || current.Steps[index].FromDigest != from || current.Steps[index-1].ToDigest != from {
		t.Fatal("048 predecessor differs from exact047")
	}
	if target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("048 target mismatch")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	owner := h.MigrationPool()
	user, token, group, brew := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	seed := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{user}},
		{`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'legacy apply',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 day')`, []any{token, bytes.Repeat([]byte{7}, 32), user}},
		{`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'fleet-config:apply')`, []any{token}},
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Retained',1,$2,now(),now())`, []any{group, user}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Retained',$2,$3,now())`, []any{group, make([]byte, 32), user}},
		{`INSERT INTO brewfiles(id,name,source,source_digest,authoritative,target_group_id,target_group_revision,target_group_priority,created_by_user_id,created_at,updated_at) VALUES($1,'Pinned',$2,$3,false,$4,1,10,$5,now(),now())`, []any{brew, []byte("brew \"git\"\n"), make([]byte, 32), group, user}},
	}
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range seed {
		if _, err = tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	row := func(table string, id uuid.UUID) string {
		t.Helper()
		var raw string
		if err := owner.QueryRow(ctx, `SELECT (to_jsonb(r) - 'apply_mint_gated')::text FROM `+table+` r WHERE id=$1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	beforeToken, beforeBrew := row("api_tokens", token), row("brewfiles", brew)
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migration048 catalogue differs from fresh exact048 target")
	}
	var ledger int
	if err = owner.QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id='048' AND from_digest=$1 AND to_digest=$2`, prior.HexDigest(), target.HexDigest()).Scan(&ledger); err != nil || ledger != 1 {
		t.Fatalf("exact048 ledger=%d err=%v", ledger, err)
	}
	if row("api_tokens", token) != beforeToken || row("brewfiles", brew) != beforeBrew {
		t.Fatal("migration048 altered a retained token or Brewfile")
	}
	var gated bool
	if err = owner.QueryRow(ctx, `SELECT apply_mint_gated FROM api_tokens WHERE id=$1`, token).Scan(&gated); err != nil || gated {
		t.Fatalf("pre-gate apply token gated=%t err=%v, want false so use refuses it", gated, err)
	}
	var definer bool
	var config []string
	if err = owner.QueryRow(ctx, `SELECT prosecdef,proconfig FROM pg_proc WHERE proname='fleet_config_delete_resource'`).Scan(&definer, &config); err != nil || !definer || len(config) != 1 || config[0] != `search_path=""` {
		t.Fatalf("delete function definer=%t config=%v err=%v", definer, config, err)
	}
	// Owned by the role that owns the tables it deletes from; EXECUTE is held
	// by brewmdm_app and never by PUBLIC.
	var functionOwner, tableOwner string
	var appExecute bool
	var publicGrants int
	if err = owner.QueryRow(ctx, `SELECT pg_get_userbyid(p.proowner),(SELECT tableowner FROM pg_tables WHERE schemaname='public' AND tablename='brewfiles'),has_function_privilege('brewmdm_app','fleet_config_delete_resource(text,uuid)','EXECUTE'),(SELECT count(*) FROM aclexplode(p.proacl) AS acl WHERE acl.grantee=0) FROM pg_proc AS p WHERE p.proname='fleet_config_delete_resource'`).Scan(&functionOwner, &tableOwner, &appExecute, &publicGrants); err != nil || functionOwner != tableOwner || !appExecute || publicGrants != 0 {
		t.Fatalf("delete function owner=%s table owner=%s app execute=%t public grants=%d err=%v", functionOwner, tableOwner, appExecute, publicGrants, err)
	}
	app := h.ApplicationPool()
	// Browser policy.activated keeps empty data; an apply's carries the token.
	policyID, tokenData := uuid.New(), `{"schemaVersion":1,"actorKind":"api-token","tokenId":"`+token.String()+`","tokenScope":"fleet-config:apply"}`
	for _, accepted := range []string{`{}`, tokenData} {
		if _, err = app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('policy.activated',$1,$2,clock_timestamp(),$3::jsonb)`, user, policyID, accepted); err != nil {
			t.Fatalf("policy.activated %s refused: %v", accepted, err)
		}
	}
	for _, refused := range []string{`{"schemaVersion":1,"actorKind":"api-token","tokenId":"` + token.String() + `","tokenScope":"fleet-config:plan"}`, `{"schemaVersion":1,"actorKind":"api-token","tokenId":"` + token.String() + `","tokenScope":"fleet-config:apply","secret":"x"}`} {
		if _, err = app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('policy.activated',$1,$2,clock_timestamp(),$3::jsonb)`, user, policyID, refused); err == nil {
			t.Fatalf("policy.activated accepted %s", refused)
		}
	}
	refusedCode := func(name, code string, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("%s: want SQLSTATE %s, got %v", name, code, err)
		}
	}
	_, err = app.Exec(ctx, `DELETE FROM brewfiles WHERE id=$1`, brew)
	refusedCode("application table delete", "42501", err)
	_, err = app.Exec(ctx, `DELETE FROM fleet_config_apply_receipts`)
	refusedCode("application ledger delete", "42501", err)
	// The retained Brewfile pins the group's revision, so removal is refused.
	_, err = app.Exec(ctx, `SELECT fleet_config_delete_resource('group',$1)`, group)
	refusedCode("referenced group delete", "23503", err)
	if _, err = app.Exec(ctx, `SELECT fleet_config_delete_resource('brewfile',$1)`, brew); err != nil {
		t.Fatalf("unreferenced Brewfile delete: %v", err)
	}
	if _, err = app.Exec(ctx, `SELECT fleet_config_delete_resource('group',$1)`, group); err != nil {
		t.Fatalf("unreferenced group delete: %v", err)
	}
	var remaining int
	if err = owner.QueryRow(ctx, `SELECT (SELECT count(*) FROM device_groups WHERE id=$1)+(SELECT count(*) FROM device_group_revisions WHERE group_id=$1)+(SELECT count(*) FROM brewfiles WHERE id=$2)`, group, brew).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("remaining=%d err=%v", remaining, err)
	}
	t.Logf("exact047 ->048 ledger=%d; retained rows unchanged; pre-gate token ungated; removal definer-only", ledger)
}
