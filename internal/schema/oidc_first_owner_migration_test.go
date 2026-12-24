package schema_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestOIDCFirstOwnerMigrationDoesNotSeedLegacyHistory(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	// Find the allocating step by its DDL, not its migration number.
	const marker = "CREATE TABLE public.oidc_first_owner_install ("
	index := -1
	for i, step := range current.Steps {
		if !bytes.Contains(step.SQL, []byte(marker)) {
			continue
		}
		if index >= 0 {
			t.Fatalf("migrations %s and %s both create the first Owner marker table", current.Steps[index].ID, step.ID)
		}
		index = i
	}
	if index < 1 {
		t.Fatal("no first Owner migration with an embedded predecessor")
	}
	step := current.Steps[index]
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != step.FromDigest || target.HexDigest() != step.ToDigest {
		t.Fatalf("migration %s does not join its exact predecessor and target", step.ID)
	}

	ctx := t.Context()
	h := startEmptyParallel(t)
	assertMarker := func(path string, wantRows, wantFresh int) {
		t.Helper()
		var rows, fresh int
		err := h.ApplicationPool().QueryRow(ctx, `
SELECT count(*), count(*) FILTER (WHERE singleton AND state = 'fresh' AND connection_id IS NULL)
FROM public.oidc_first_owner_install`).Scan(&rows, &fresh)
		if err != nil {
			t.Fatalf("read %s first Owner marker: %v", path, err)
		}
		if rows != wantRows || fresh != wantFresh {
			t.Fatalf("%s first Owner marker: %d rows, %d eligible; want %d rows, %d eligible", path, rows, fresh, wantRows, wantFresh)
		}
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMarker("fresh", 1, 1)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)

	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	assertNoRelation(ctx, t, h, "oidc_first_owner_install")
	pool := h.ApplicationPool()

	// This installation has sign-in history but no Owner. That is not proof
	// of a fresh install. Only the authoritative fresh schema can seed it.
	user := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'operator', 'active')`, user); err != nil {
		t.Fatalf("seed legacy operator: %v", err)
	}
	var owners int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE role = 'owner'`).Scan(&owners); err != nil || owners != 0 {
		t.Fatalf("legacy Owner count = %d, err = %v; want 0", owners, err)
	}
	const signIn = `INSERT INTO audit_events (id, event_type, actor_user_id, subject_id, occurred_at, data)
VALUES ($1, 'user.authenticated', $2, $2, clock_timestamp(), '{}')`
	auditID := uuid.New()
	var before string
	if err := pool.QueryRow(ctx, signIn+` RETURNING to_jsonb(audit_events)::text`, auditID, user).Scan(&before); err != nil {
		t.Fatalf("seed legacy sign-in fact: %v", err)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	assertMarker("upgraded", 0, 0)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("migration %s: upgraded catalogue differs from the fresh target", step.ID)
	}
	var after string
	if err := pool.QueryRow(ctx, `SELECT to_jsonb(audit_events)::text FROM audit_events WHERE id = $1`, auditID).Scan(&after); err != nil {
		t.Fatalf("read legacy sign-in fact after upgrade: %v", err)
	}
	if after != before {
		t.Fatal("upgrade changed the legacy sign-in fact")
	}
	var fabricatedGrant bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_events WHERE event_type = 'oidc.first-owner.granted')`).Scan(&fabricatedGrant); err != nil || fabricatedGrant {
		t.Fatalf("upgraded history has first Owner grant = %v, err = %v; want false", fabricatedGrant, err)
	}
	if _, err := pool.Exec(ctx, signIn, uuid.New(), user); err != nil {
		t.Fatalf("upgrade refused the existing sign-in audit shape: %v", err)
	}
}
