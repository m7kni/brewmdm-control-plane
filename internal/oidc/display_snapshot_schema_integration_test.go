package oidc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/store/oidcdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const displaySnapshotPredecessor = "8df51b0919f4a22e1452e580219584054bc8859f6fe4edb3e253c308fcf2e780"

func TestOIDCDisplaySnapshotSchemaFreshAndForward(t *testing.T) {
	t.Parallel()
	t.Run("fresh", func(t *testing.T) {
		f := newDisplayFixture(t)
		user, identity := f.link(t, "fixture-schema", "auditor")
		f.assertBindingAndCascade(t, user, identity, f.insertDisplayUser(t, "auditor"))
	})
	t.Run("forward", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		target, err := dbschema.Source()
		if err != nil {
			t.Fatal("load authoritative display schema", err)
		}
		index := -1
		for i, step := range target.Steps {
			if step.ID == "148" && step.FromDigest == displaySnapshotPredecessor {
				index = i
				break
			}
		}
		if index == -1 {
			t.Fatal("expected migration 148 from the exact predecessor")
		}
		prior := fingerprinttest.SnapshotSource(t, target, index)
		if index+1 < len(target.Steps) {
			target = fingerprinttest.SnapshotSource(t, target, index+1)
		}
		h := testdb.StartWithSchema(t, prior)
		f := newDisplayFixtureOnSchema(t, h)
		// Steps 147 and 148 store roles on users, before access assignments.
		legacyAuditor := func() uuid.UUID {
			t.Helper()
			var user uuid.UUID
			if err := h.ApplicationPool().QueryRow(ctx, `INSERT INTO users (role) VALUES ('auditor') RETURNING id`).Scan(&user); err != nil {
				t.Fatal("insert legacy auditor", err)
			}
			return user
		}
		user := legacyAuditor()
		identity := f.linkDisplayIdentity(t, "fixture-schema", user)
		var absent bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT to_regclass('public.oidc_display_snapshots') IS NULL`).Scan(&absent); err != nil || !absent {
			t.Fatal("predecessor unexpectedly has a display snapshot table")
		}
		fingerprinttest.Apply(ctx, t, h, target)
		var applied bool
		if err := h.MigrationPool().QueryRow(ctx, `
SELECT EXISTS (SELECT FROM brewmdm_schema_migrations WHERE id = '148' AND from_digest = $1 AND to_digest = $2)
   AND (SELECT digest = $2 FROM brewmdm_schema_state WHERE singleton)`, prior.HexDigest(), target.HexDigest(),
		).Scan(&applied); err != nil || !applied {
			t.Fatal("forward display migration did not record the expected transition")
		}
		f.assertBindingAndCascade(t, user, identity, legacyAuditor())
		// Step 148 is proved above. The sign-in below runs today's service,
		// which reads later OIDC schema (the emergency selector, #1666), so it
		// runs on the database walked forward to the current schema.
		if latest, err := dbschema.Source(); err != nil {
			t.Fatal("load current schema", err)
		} else if latest.HexDigest() != target.HexDigest() {
			fingerprinttest.Apply(ctx, t, h, latest)
		}
		user, _ = f.link(t, "fixture-migrated-sign-in", "auditor")
		f.initializeCipher(t)
		f.service.fixtureDisplayCipher = f.factory
		session, err := f.signIn(t, "fixture-migrated-sign-in", map[string]any{"name": fixtureDisplayName})
		if err != nil || session.UserID != user {
			t.Fatal("migrated fixture did not support linked sign-in")
		}
		f.assertDisplay(t, session, `{"name":"Synthetic Display","email":null,"emailVerified":null}`)
		f.assertCeremonyEvidence(t, session, 1)
	})
}

func (f *displayFixture) assertBindingAndCascade(t *testing.T, user, identity, otherUser uuid.UUID) {
	t.Helper()
	app := f.harness.ApplicationPool()
	var empty, private bool
	if err := app.QueryRow(f.ctx, `
SELECT NOT EXISTS (SELECT FROM oidc_display_snapshots), NOT EXISTS (
    SELECT FROM pg_class c, aclexplode(c.relacl) a
    WHERE c.oid = 'oidc_display_snapshots'::regclass AND a.grantee = 0
) AND current_user = 'brewmdm_app'`).Scan(&empty, &private); err != nil || !empty || !private {
		t.Fatal("display table was backfilled or does not have the required app-only fixture access")
	}
	p := oidcdb.ReplaceOIDCDisplaySnapshotParams{
		OidcIdentityID: pgtype.UUID{Bytes: identity, Valid: true}, UserID: pgtype.UUID{Bytes: otherUser, Valid: true},
		Nonce: make([]byte, 12), Ciphertext: []byte{1}, Tag: make([]byte, 16),
	}
	tx, err := app.Begin(f.ctx)
	if err != nil {
		t.Fatal("begin immediate constraint proof", err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, err := tx.Exec(f.ctx, `SET CONSTRAINTS ALL DEFERRED`); err != nil {
		t.Fatal("defer deferrable fixture constraints", err)
	}
	_, err = oidcdb.New(tx).ReplaceOIDCDisplaySnapshot(f.ctx, p)
	assertDisplaySQLState(t, err, "23503")
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal("roll back refused display binding", err)
	}
	queries := oidcdb.New(app)
	p.UserID.Bytes = user
	if n, err := queries.ReplaceOIDCDisplaySnapshot(f.ctx, p); err != nil || n != 1 {
		t.Fatal("valid display binding failed", err)
	}
	p.UserID.Bytes = otherUser
	if n, err := queries.ReplaceOIDCDisplaySnapshot(f.ctx, p); err != nil || n != 0 {
		t.Fatal("conflict replacement did not require the original user")
	}
	for _, query := range []string{
		`UPDATE oidc_display_snapshots SET user_id = user_id`,
		`UPDATE oidc_display_snapshots SET oidc_identity_id = oidc_identity_id`,
		`UPDATE oidc_display_snapshots SET format_version = format_version`,
		`DELETE FROM oidc_display_snapshots`,
	} {
		_, err := app.Exec(f.ctx, query)
		assertDisplaySQLState(t, err, "42501")
	}
	for _, query := range []string{
		`UPDATE oidc_display_snapshots SET nonce = ''::bytea`,
		`UPDATE oidc_display_snapshots SET ciphertext = ''::bytea`,
		`UPDATE oidc_display_snapshots SET tag = ''::bytea`,
	} {
		_, err := app.Exec(f.ctx, query)
		assertDisplaySQLState(t, err, "23514")
	}
	if _, err := app.Exec(f.ctx, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, identity); err != nil {
		t.Fatal("disable isolated fixture identity", err)
	}
	var retained bool
	if err := app.QueryRow(f.ctx, `SELECT EXISTS (SELECT FROM oidc_display_snapshots WHERE oidc_identity_id = $1 AND user_id = $2)`, identity, user).Scan(&retained); err != nil || !retained {
		t.Fatal("snapshot did not retain exact provenance after disable")
	}
	if n, err := f.harness.MigrationPool().Exec(f.ctx, `DELETE FROM oidc_identities WHERE id = $1`, identity); err != nil || n.RowsAffected() != 1 {
		t.Fatal("delete isolated fixture identity without session or SCIM references", err)
	}
	if err := app.QueryRow(f.ctx, `SELECT NOT EXISTS (SELECT FROM oidc_display_snapshots) AND EXISTS (SELECT FROM users WHERE id = $1)`, user).Scan(&empty); err != nil || !empty {
		t.Fatal("actual identity deletion did not cascade only its display row")
	}
}

func assertDisplaySQLState(t *testing.T, err error, want string) {
	t.Helper()
	var dbErr *pgconn.PgError
	if !errors.As(err, &dbErr) || dbErr.Code != want {
		t.Fatalf("display fixture expected PostgreSQL SQLSTATE %s", want)
	}
}
