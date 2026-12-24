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

// 073 starts at the exact 072 schema. A revoked API token names exactly one
// revoker, a user or a SCIM bearer credential, and the token audit ledger
// records a SCIM credential only as the actor of a revoke. Rows written under
// 072 survive the step unchanged.
func TestAPITokenSCIMRevokerMigration073ExtendsExact072(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "073" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "072" {
		t.Fatal("073 requires immutable 072 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("073 predecessor is not the exact 072 schema")
	}
	marker := []byte("api_tokens_revoker_check")
	if bytes.Contains(prior.SQL, marker) || !bytes.Contains(target.SQL, marker) {
		t.Fatal("073 is not the SCIM revoker step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)

	app, owner := h.ApplicationPool(), h.MigrationPool()
	user, credential := uuid.New(), uuid.New()
	if _, err := app.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO scim_bearer_credentials(id,token_digest,state,created_at) VALUES($1,$2,'active',clock_timestamp())`, credential, bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	token := func() uuid.UUID {
		id := uuid.New()
		digest := bytes.Repeat([]byte{byte(id[0])}, 31)
		digest = append(digest, id[1])
		if _, err := app.Exec(ctx, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'t',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, id, digest, user); err != nil {
			t.Fatal(err)
		}
		return id
	}
	userRevoked, live := token(), token()
	if _, err := app.Exec(ctx, `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=$2 WHERE id=$1`, userRevoked, user); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,subject_token_id,scopes,occurred_at) VALUES($1,'revoke','browser-user',$2,$3,ARRAY['fleet-config:plan'],clock_timestamp())`, uuid.New(), user, userRevoked); err != nil {
		t.Fatal(err)
	}

	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 073 catalog differs from a fresh install")
	}
	var survivors int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE (id=$1 AND revoked_by_user_id=$3 AND revoked_by_scim_credential_id IS NULL) OR (id=$2 AND revoked_at IS NULL)`, userRevoked, live, user).Scan(&survivors); err != nil || survivors != 2 {
		t.Fatalf("072 token rows after 073=%d err=%v", survivors, err)
	}
	var expiry int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='api_tokens'::regclass AND pg_get_constraintdef(oid)='CHECK ((expires_at > created_at))'`).Scan(&expiry); err != nil || expiry != 1 {
		t.Fatalf("expiry check count=%d err=%v; 073 must drop only the revoker check", expiry, err)
	}

	for name, refusal := range map[string]struct {
		statement string
		args      []any
	}{
		"revoked with no revoker":  {`UPDATE api_tokens SET revoked_at=clock_timestamp() WHERE id=$1`, []any{live}},
		"two revokers":             {`UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=$2,revoked_by_scim_credential_id=$3 WHERE id=$1`, []any{live, user, credential}},
		"revoker without revoking": {`UPDATE api_tokens SET revoked_by_scim_credential_id=$2 WHERE id=$1`, []any{live, credential}},
	} {
		_, err := app.Exec(ctx, refusal.statement, refusal.args...)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Errorf("%s: error=%v, want SQLSTATE 23514", name, err)
		}
	}
	if _, err := app.Exec(ctx, `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_scim_credential_id=$2 WHERE id=$1`, live, credential); err != nil {
		t.Fatalf("SCIM credential revoker refused: %v", err)
	}

	audit := func(operation, kind string, actorUser, actorToken, actorCredential any) error {
		_, err := app.Exec(ctx, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,actor_scim_credential_id,subject_token_id,scopes,occurred_at) VALUES($1,$2,$3,$4,$5,$6,$7,ARRAY['fleet-config:plan'],clock_timestamp())`, uuid.New(), operation, kind, actorUser, actorToken, actorCredential, live)
		return err
	}
	if err := audit("revoke", "scim-credential", nil, nil, credential); err != nil {
		t.Fatalf("SCIM credential revoke audit refused: %v", err)
	}
	for name, err := range map[string]error{
		"SCIM credential use":                audit("use", "scim-credential", nil, nil, credential),
		"SCIM credential mint":               audit("mint", "scim-credential", nil, nil, credential),
		"SCIM revoke without credential":     audit("revoke", "scim-credential", nil, nil, nil),
		"SCIM revoke naming a user":          audit("revoke", "scim-credential", user, nil, credential),
		"browser revoke naming a credential": audit("revoke", "browser-user", user, nil, credential),
		"token use naming a credential":      audit("use", "api-token", nil, live, credential),
		"unknown actor kind":                 audit("revoke", "system", nil, nil, credential),
	} {
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Errorf("%s: error=%v, want SQLSTATE 23514", name, err)
		}
	}
	if err := audit("revoke", "browser-user", user, nil, nil); err != nil {
		t.Fatalf("browser-user revoke audit refused: %v", err)
	}
	if err := audit("use", "api-token", nil, live, nil); err != nil {
		t.Fatalf("api-token use audit refused: %v", err)
	}
}
