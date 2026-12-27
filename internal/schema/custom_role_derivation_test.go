package schema_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The derivation step (#1505) is located by content, not by its ledger id, so
// a landing-order renumbering keeps this proof.
const customRoleDerivationMarker = "CREATE FUNCTION advance_custom_role_revision()"

func customRoleDerivationSources(t *testing.T) (prior, target appschema.Source, index int) {
	t.Helper()
	current := currentSchemaCached(t)
	index = -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte(customRoleDerivationMarker)) {
			if index >= 0 {
				t.Fatalf("migrations %s and %s both carry the derivation", current.Steps[index].ID, step.ID)
			}
			index = i
		}
	}
	if index < 1 {
		t.Fatal("no migration step derives name_fold and advances the revision")
	}
	target = current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	return fingerprinttest.SnapshotSource(t, current, index), target, index
}

// customRoleFixture writes custom roles through the application's own role.
type customRoleFixture struct {
	h     *testdb.Harness
	actor uuid.UUID
}

func newCustomRoleFixture(t *testing.T, h *testdb.Harness) customRoleFixture {
	t.Helper()
	f := customRoleFixture{h: h, actor: uuid.New()}
	seedSchemaRole(t, h.MigrationPool(), f.actor, "admin")
	return f
}

type customRoleDB interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

// insert writes a role without naming name_fold.
func (f customRoleFixture) insert(ctx context.Context, db customRoleDB, name string) (uuid.UUID, error) {
	id := uuid.New()
	_, err := db.Exec(ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
		VALUES ($1, $2, 1, $3, now(), $3, now())`, id, name, f.actor)
	return id, err
}

// insertFold writes a role naming its name_fold.
func (f customRoleFixture) insertFold(ctx context.Context, db customRoleDB, name, fold string) (uuid.UUID, error) {
	id := uuid.New()
	_, err := db.Exec(ctx, `INSERT INTO custom_roles (id, name, name_fold, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
		VALUES ($1, $2, $3, 1, $4, now(), $4, now())`, id, name, fold, f.actor)
	return id, err
}

func (f customRoleFixture) role(t *testing.T, name string) uuid.UUID {
	t.Helper()
	id, err := f.insert(t.Context(), f.h.ApplicationPool(), name)
	if err != nil {
		t.Fatalf("insert role %q: %v", name, err)
	}
	return id
}

func (f customRoleFixture) fold(t *testing.T, id uuid.UUID) (fold string) {
	t.Helper()
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT name_fold FROM custom_roles WHERE id = $1`, id).Scan(&fold); err != nil {
		t.Fatal(err)
	}
	return fold
}

func (f customRoleFixture) wantRevision(t *testing.T, id uuid.UUID, want int64) {
	t.Helper()
	var got int64
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT revision FROM custom_roles WHERE id = $1`, id).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("revision = %d; want %d", got, want)
	}
}

func wantCustomRoleError(t *testing.T, err error, code, constraint string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code || pgErr.ConstraintName != constraint {
		t.Fatalf("got %v; want SQLSTATE %s on %q", err, code, constraint)
	}
}

const (
	customRoleReservedCheck = "custom_roles_reserved_name_check"
	customRoleLiveNameIndex = "custom_roles_live_name_idx"
	generatedAlways         = "428C9"
	addRoleCapability       = `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`
	dropRoleCapability      = `DELETE FROM custom_role_capabilities WHERE role_id = $1 AND capability = $2`
	bumpRoleRevision        = `UPDATE custom_roles SET revision = revision + 1 WHERE id = $1`
)

// AC1: name_fold is derived from name by a simple Unicode case fold and no
// writer can set it, so neither the reserved names nor live-name uniqueness can
// be got around through it.
func TestCustomRoleNameFoldIsDerived(t *testing.T) {
	h := startEmptyParallel(t)
	ctx := t.Context()
	current := currentSchemaCached(t)
	fingerprinttest.Apply(ctx, t, h, current)
	f := newCustomRoleFixture(t, h)
	app := h.ApplicationPool()

	t.Run("no writer sets the fold", func(t *testing.T) {
		live := f.role(t, "Writer Probe")
		for _, writer := range []struct {
			label string
			db    customRoleDB
		}{{"application", app}, {"schema owner", h.MigrationPool()}} {
			t.Run(writer.label, func(t *testing.T) {
				_, err := f.insertFold(ctx, writer.db, "Owner", "zzz")
				wantCustomRoleError(t, err, generatedAlways, "")
				_, err = f.insertFold(ctx, writer.db, "Plain Name", "plain name")
				wantCustomRoleError(t, err, generatedAlways, "")
				_, err = writer.db.Exec(ctx, `UPDATE custom_roles SET name_fold = 'zzz', revision = revision + 1 WHERE id = $1`, live)
				wantCustomRoleError(t, err, generatedAlways, "")
			})
		}
		if got := f.fold(t, live); got != "writer probe" {
			t.Fatalf("name_fold = %q", got)
		}
	})
	t.Run("reserved names", func(t *testing.T) {
		live := f.role(t, "Rename Probe")
		for _, name := range []string{"owner", "Owner", "ADMIN", "oPeRaToR", "Auditor", "CUSTOM"} {
			_, err := f.insert(ctx, app, name)
			wantCustomRoleError(t, err, "23514", customRoleReservedCheck)
			_, err = app.Exec(ctx, `UPDATE custom_roles SET name = $2, revision = revision + 1 WHERE id = $1`, live, name)
			wantCustomRoleError(t, err, "23514", customRoleReservedCheck)
		}
		// The name itself must be NFKC, so a compatibility spelling (here the
		// long s) that would fold to a reserved name never reaches the fold.
		_, err := f.insert(ctx, app, "Cuſtom")
		wantCustomRoleError(t, err, "23514", "custom_roles_name_check")
		if got := f.fold(t, live); got != "rename probe" {
			t.Fatalf("name_fold after refused renames = %q", got)
		}
	})
	t.Run("live names are unique by fold", func(t *testing.T) {
		for _, tc := range []struct{ first, fold, second string }{
			{"Field Support", "field support", "FIELD support"},
			{"Équipe", "équipe", "éQUIPE"},
			// A case fold, not a lower-casing: final sigma folds to sigma.
			{"ΣΑΣ", "σασ", "σας"},
		} {
			id := f.role(t, tc.first)
			if got := f.fold(t, id); got != tc.fold {
				t.Fatalf("fold of %q = %q; want %q", tc.first, got, tc.fold)
			}
			_, err := f.insert(ctx, app, tc.second)
			wantCustomRoleError(t, err, "23505", customRoleLiveNameIndex)
		}
		// Simple, not full: one letter never folds to two.
		if got := f.fold(t, f.role(t, "Straße")); got != "straße" {
			t.Fatalf("fold of sharp s = %q", got)
		}
		f.role(t, "STRASSE")
	})
	t.Run("a rename moves the fold", func(t *testing.T) {
		id := f.role(t, "Old Desk")
		if _, err := app.Exec(ctx, `UPDATE custom_roles SET name = 'New Desk', revision = revision + 1 WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
		if got := f.fold(t, id); got != "new desk" {
			t.Fatalf("name_fold after rename = %q", got)
		}
		f.role(t, "old desk") // the old name is free again
	})
}

// AC2: whatever its writer does, a transaction that changes a role's capability
// set commits a higher revision, and one that already advanced it commits
// exactly that advance.
func TestCustomRoleCapabilityRewriteAdvancesRevision(t *testing.T) {
	h := startEmptyParallel(t)
	ctx := t.Context()
	current := currentSchemaCached(t)
	fingerprinttest.Apply(ctx, t, h, current)
	f := newCustomRoleFixture(t, h)
	app, migration := h.ApplicationPool(), h.MigrationPool()
	must := func(t *testing.T, db customRoleDB, sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := app.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(ctx)) })
		return tx
	}
	commit := func(t *testing.T, tx pgx.Tx) {
		t.Helper()
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("statements on their own", func(t *testing.T) {
		role, other := f.role(t, "Statement Probe"), f.role(t, "Untouched Probe")
		must(t, app, addRoleCapability, role, authz.FleetRead)
		f.wantRevision(t, role, 2)
		must(t, app, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2), ($1, $3)`, role, authz.PolicyRead, authz.ReportsRead)
		f.wantRevision(t, role, 3)
		must(t, app, `DELETE FROM custom_role_capabilities WHERE role_id = $1 AND capability <> $2`, role, authz.FleetRead)
		f.wantRevision(t, role, 4)
		must(t, app, dropRoleCapability, role, authz.FleetRead)
		f.wantRevision(t, role, 5)
		f.wantRevision(t, other, 1)
	})
	t.Run("no change, no advance", func(t *testing.T) {
		role := f.role(t, "Unchanged Probe")
		must(t, app, addRoleCapability, role, authz.FleetRead)
		must(t, app, addRoleCapability+` ON CONFLICT DO NOTHING`, role, authz.FleetRead)
		must(t, app, dropRoleCapability, role, authz.PolicyRead)
		must(t, migration, `UPDATE custom_role_capabilities SET capability = capability WHERE role_id = $1`, role)
		_, err := app.Exec(ctx, addRoleCapability, role, authz.AccessMutate)
		wantCustomRoleError(t, err, "23514", "custom_role_capabilities_capability_check")
		f.wantRevision(t, role, 2)
	})
	// The app may insert and delete but does not have capability UPDATE.
	t.Run("update by the schema owner", func(t *testing.T) {
		from, to := f.role(t, "Moved From"), f.role(t, "Moved To")
		must(t, app, addRoleCapability, from, authz.FleetRead)
		must(t, migration, `UPDATE custom_role_capabilities SET capability = $2 WHERE role_id = $1`, from, authz.PolicyRead)
		f.wantRevision(t, from, 3)
		f.wantRevision(t, to, 1)
		must(t, migration, `UPDATE custom_role_capabilities SET role_id = $2 WHERE role_id = $1`, from, to)
		f.wantRevision(t, from, 4)
		f.wantRevision(t, to, 2)
	})
	t.Run("one transaction, one advance", func(t *testing.T) {
		tx := begin(t)
		role, err := f.insert(ctx, tx, "Created Whole")
		if err != nil {
			t.Fatal(err)
		}
		must(t, tx, addRoleCapability, role, authz.FleetRead)
		must(t, tx, addRoleCapability, role, authz.PolicyRead)
		commit(t, tx)
		f.wantRevision(t, role, 1) // the role was never visible at another set

		for _, rewrite := range []struct {
			bump bool
			want int64
		}{{true, 2}, {false, 3}} {
			tx = begin(t)
			if rewrite.bump {
				must(t, tx, bumpRoleRevision, role)
			}
			must(t, tx, `DELETE FROM custom_role_capabilities WHERE role_id = $1`, role)
			must(t, tx, addRoleCapability, role, authz.CommandsRead)
			must(t, tx, addRoleCapability, role, authz.ReportsRead)
			commit(t, tx)
			f.wantRevision(t, role, rewrite.want)
		}
	})
	t.Run("a rolled-back advance does not count", func(t *testing.T) {
		role := f.role(t, "Savepoint Probe")
		tx := begin(t)
		must(t, tx, `SAVEPOINT attempt`)
		must(t, tx, bumpRoleRevision, role)
		must(t, tx, `ROLLBACK TO SAVEPOINT attempt`)
		must(t, tx, addRoleCapability, role, authz.FleetRead)
		commit(t, tx)
		f.wantRevision(t, role, 2)

		tx = begin(t)
		must(t, tx, addRoleCapability, role, authz.PolicyRead)
		must(t, tx, `SAVEPOINT attempt`)
		must(t, tx, dropRoleCapability, role, authz.FleetRead)
		must(t, tx, `ROLLBACK TO SAVEPOINT attempt`)
		commit(t, tx)
		f.wantRevision(t, role, 3)
	})
	t.Run("a removal from a retired role advances too", func(t *testing.T) {
		role := f.role(t, "Retired Probe")
		must(t, app, addRoleCapability, role, authz.FleetRead)
		must(t, app, `UPDATE custom_roles SET retired_at = now(), retired_by_user_id = $2, revision = revision + 1 WHERE id = $1`, role, f.actor)
		f.wantRevision(t, role, 3)
		must(t, app, dropRoleCapability, role, authz.FleetRead)
		f.wantRevision(t, role, 4)
	})
	// A rewrite that waited for another finds the revision advanced by somebody
	// else's transaction, so it must advance it again.
	for _, second := range []struct {
		label, sql string
		capability authz.Capability
	}{{"delete", dropRoleCapability, authz.FleetRead}, {"insert", addRoleCapability, authz.CommandsRead}} {
		t.Run("a waiting "+second.label+" advances again", func(t *testing.T) {
			role := f.role(t, "Waiting "+second.label)
			must(t, app, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2), ($1, $3)`, role, authz.FleetRead, authz.PolicyRead)
			bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			tx := begin(t)
			must(t, tx, bumpRoleRevision, role)
			must(t, tx, dropRoleCapability, role, authz.PolicyRead)
			waiter, err := app.Acquire(bounded)
			if err != nil {
				t.Fatal(err)
			}
			holderPID, waiterPID := tx.Conn().PgConn().PID(), waiter.Conn().PgConn().PID()
			result := make(chan error, 1)
			go func() {
				defer waiter.Release()
				_, err := waiter.Exec(bounded, second.sql, role, second.capability)
				result <- err
			}()
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for blocked := false; !blocked; {
				if err := migration.QueryRow(bounded, `SELECT $2::int = ANY(pg_blocking_pids($1))`, waiterPID, holderPID).Scan(&blocked); err != nil {
					t.Fatalf("inspect lock wait: %v", err)
				}
				select {
				case err := <-result:
					t.Fatalf("second rewrite did not wait for the first: %v", err)
				case <-tick.C:
				}
			}
			commit(t, tx)
			if err := <-result; err != nil {
				t.Fatalf("second rewrite: %v", err)
			}
			f.wantRevision(t, role, 4)
		})
	}
}

// The upgrade derives the fold of every stored role, changes nothing else, and
// equals a fresh install. The predecessor allows what the step refuses.
func TestCustomRoleDerivationMigration(t *testing.T) {
	h := startEmptyParallel(t)
	ctx := t.Context()
	prior, target, index := customRoleDerivationSources(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	f := customRoleFixture{h: h, actor: uuid.New()}
	mustExec(ctx, t, h.MigrationPool(), `INSERT INTO users (id, role, state) VALUES ($1, 'admin', 'active')`, f.actor)
	app := h.ApplicationPool()

	live, err := f.insertFold(ctx, app, "Field Support", "not derived")
	if err != nil {
		t.Fatalf("predecessor refused a fold not derived from its name: %v", err)
	}
	retired, err := f.insertFold(ctx, app, "FIELD SUPPORT", "retired")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{live, retired} {
		if _, err := app.Exec(ctx, addRoleCapability, id, authz.FleetRead); err != nil {
			t.Fatal(err)
		}
		f.wantRevision(t, id, 1) // the predecessor leaves the revision alone
	}
	if _, err := app.Exec(ctx, `UPDATE custom_roles SET retired_at = now(), retired_by_user_id = $2, revision = revision + 1 WHERE id = $1`, retired, f.actor); err != nil {
		t.Fatal(err)
	}
	owner, err := f.insertFold(ctx, app, "Owner", "harmless")
	if err != nil {
		t.Fatalf("predecessor refused the reserved-name bypass: %v", err)
	}
	if _, err := app.Exec(ctx, `UPDATE custom_roles SET name_fold = 'elsewhere', revision = revision + 1 WHERE id = $1`, owner); err != nil {
		t.Fatalf("predecessor refused a fold edit: %v", err)
	}

	// A stored role that the derivation refuses stops the upgrade whole.
	priorIsIntact := func() {
		t.Helper()
		assertStateDigest(ctx, t, h, prior.HexDigest())
		if got := f.fold(t, live); got != "not derived" {
			t.Fatalf("refused upgrade left name_fold %q", got)
		}
	}
	wantCustomRoleError(t, appschema.Apply(ctx, h.MigrationPool(), target), "23514", customRoleReservedCheck)
	priorIsIntact()
	if _, err := app.Exec(ctx, `UPDATE custom_roles SET name = 'field SUPPORT', revision = revision + 1 WHERE id = $1`, owner); err != nil {
		t.Fatal(err)
	}
	wantCustomRoleError(t, appschema.Apply(ctx, h.MigrationPool(), target), "23505", customRoleLiveNameIndex)
	priorIsIntact()
	if _, err := app.Exec(ctx, `UPDATE custom_roles SET name = 'Service Desk', revision = revision + 1 WHERE id = $1`, owner); err != nil {
		t.Fatal(err)
	}

	stored := func() (rows string) {
		t.Helper()
		if err := app.QueryRow(ctx, `SELECT (SELECT string_agg((to_jsonb(r) - 'name_fold')::text, '|' ORDER BY r.id) FROM custom_roles AS r)
			|| (SELECT string_agg(c.xmin::text || to_jsonb(c)::text, '|' ORDER BY c.role_id) FROM custom_role_capabilities AS c)`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	before := stored()
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if after := stored(); after != before {
		t.Fatalf("migration changed more than name_fold: before %s, after %s", before, after)
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from fresh target")
	}
	for id, want := range map[uuid.UUID]string{live: "field support", retired: "field support", owner: "service desk"} {
		if got := f.fold(t, id); got != want {
			t.Fatalf("derived name_fold = %q; want %q", got, want)
		}
	}
	_, err = f.insertFold(ctx, app, "Owner", "harmless")
	wantCustomRoleError(t, err, generatedAlways, "")
	_, err = f.insert(ctx, app, "Owner")
	wantCustomRoleError(t, err, "23514", customRoleReservedCheck)
	if _, err := app.Exec(ctx, addRoleCapability, live, authz.PolicyRead); err != nil {
		t.Fatal(err)
	}
	f.wantRevision(t, live, 2)
}
