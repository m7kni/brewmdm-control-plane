package schema_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestCustomRoleSchemaIntegrity(t *testing.T) {
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	fingerprinttest.Apply(t.Context(), t, h, current)
	checkCustomRoleIntegrity(t, h, true)
}

func TestCustomRoleIntegrityMigration(t *testing.T) {
	h := startEmptyParallel(t)
	ctx := t.Context()
	current := currentSchemaCached(t)
	var index int
	for index = range len(current.Steps) {
		if current.Steps[index].ID == "146" {
			break
		}
	}
	if len(current.Steps) == 0 || current.Steps[index].ID != "146" {
		t.Fatal("missing custom-role integrity migration 146")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	app := h.ApplicationPool()
	var actor, role uuid.UUID
	if err := h.MigrationPool().QueryRow(ctx, `INSERT INTO users (role, state) VALUES ('admin', 'active') RETURNING id`).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	if err := app.QueryRow(ctx, `INSERT INTO custom_roles
		(id, name, name_fold, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
		VALUES (gen_random_uuid(), 'Retained Role', 'retained role', 1, $1, now(), $1, now()) RETURNING id`, actor).Scan(&role); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, role, authz.FleetRead); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `UPDATE custom_roles SET retired_at = now(), retired_by_user_id = $2, revision = 2 WHERE id = $1`, role, actor); err != nil {
		t.Fatal(err)
	}
	readRows := func() string {
		t.Helper()
		var rows string
		if err := app.QueryRow(ctx, `SELECT r.xmin::text || to_jsonb(r)::text || c.xmin::text || to_jsonb(c)::text
			FROM custom_roles AS r JOIN custom_role_capabilities AS c ON c.role_id = r.id
			WHERE r.id = $1 AND c.capability = $2`, role, authz.FleetRead).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	before := readRows()
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if after := readRows(); after != before {
		t.Fatalf("migration changed retained role or capability: before %s, after %s", before, after)
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from fresh target")
	}
	checkCustomRoleIntegrity(t, h, false)
}

// checkCustomRoleIntegrity runs against migration 146's own schema and against
// the current one. derived says the schema derives name_fold from name and
// advances the revision when a capability set changes (the later step).
func checkCustomRoleIntegrity(t *testing.T, h *testdb.Harness, derived bool) {
	ctx := t.Context()
	app := h.ApplicationPool()
	migration := h.MigrationPool()
	var actor uuid.UUID
	if err := migration.QueryRow(ctx, `INSERT INTO users (role, state) VALUES ('admin', 'active') RETURNING id`).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	newRole := func(t *testing.T, name, fold string) uuid.UUID {
		t.Helper()
		insert, args := `INSERT INTO custom_roles
			(id, name, name_fold, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
			VALUES (gen_random_uuid(), $1, $3, 2, $2, now(), $2, now()) RETURNING id, name_fold`, []any{name, actor, fold}
		if derived {
			insert, args = `INSERT INTO custom_roles
			(id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
			VALUES (gen_random_uuid(), $1, 2, $2, now(), $2, now()) RETURNING id, name_fold`, args[:2]
		}
		var id uuid.UUID
		var stored string
		if err := app.QueryRow(ctx, insert, args...).Scan(&id, &stored); err != nil {
			t.Fatal(err)
		}
		if stored != fold {
			t.Fatalf("name_fold of %q = %q; want %q", name, stored, fold)
		}
		return id
	}
	readRole := func(t *testing.T, id uuid.UUID) string {
		t.Helper()
		var row string
		if err := app.QueryRow(ctx, `SELECT to_jsonb(r)::text FROM custom_roles AS r WHERE id = $1`, id).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	const addCapability = `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`
	const retire = `UPDATE custom_roles SET retired_at = $2, retired_by_user_id = $3, revision = revision + 1 WHERE id = $1`
	retiredAt := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	// A capability committed before retirement advances the revision once more.
	addedRevision := int64(3)
	if derived {
		addedRevision = 4
	}
	assertRetirement := func(t *testing.T, id uuid.UUID, wantRevision int64) {
		t.Helper()
		var at time.Time
		var by uuid.UUID
		var revision int64
		if err := app.QueryRow(ctx, `SELECT retired_at, retired_by_user_id, revision FROM custom_roles WHERE id = $1`, id).Scan(&at, &by, &revision); err != nil {
			t.Fatalf("read retirement: %v", err)
		}
		if !at.Equal(retiredAt) || by != actor || revision != wantRevision {
			t.Fatalf("retirement = %v by %v at revision %d; want %v by %v at revision %d", at, by, revision, retiredAt, actor, wantRevision)
		}
	}
	assertCapabilities := func(t *testing.T, id uuid.UUID, want ...authz.Capability) {
		t.Helper()
		var got []string
		if err := app.QueryRow(ctx, `SELECT ARRAY(SELECT capability FROM custom_role_capabilities WHERE role_id = $1 ORDER BY capability)`, id).Scan(&got); err != nil {
			t.Fatalf("read capabilities: %v", err)
		}
		if !slices.EqualFunc(got, want, func(s string, c authz.Capability) bool { return s == string(c) }) {
			t.Fatalf("capabilities = %v; want %v", got, want)
		}
	}
	t.Run("role edits require a newer revision", func(t *testing.T) {
		edit := func(role uuid.UUID, name, fold string, revision int) error {
			sql, args := `UPDATE custom_roles SET name = $2, revision = $3, name_fold = $4 WHERE id = $1`, []any{role, name, revision, fold}
			if derived {
				sql, args = `UPDATE custom_roles SET name = $2, revision = $3 WHERE id = $1`, args[:3]
			}
			_, err := app.Exec(ctx, sql, args...)
			return err
		}
		for _, tc := range []struct {
			label    string
			revision int
		}{
			{"same revision", 2},
			{"lower revision", 1},
		} {
			t.Run(tc.label, func(t *testing.T) {
				role := newRole(t, tc.label, tc.label)
				before := readRole(t, role)
				err := edit(role, "Renamed "+tc.label, "renamed "+tc.label, tc.revision)
				assertCustomRoleCheck(t, err, "custom_roles_revision_advances")
				if after := readRole(t, role); after != before {
					t.Fatalf("refused edit changed role: before %s, after %s", before, after)
				}
			})
		}
		role := newRole(t, "Field Support", "field support")
		if err := edit(role, "Office Support", "office support", 4); err != nil {
			t.Fatalf("edit with newer revision: %v", err)
		}
		var gotName, gotFold string
		var gotRevision int
		if err := app.QueryRow(ctx, `SELECT name, name_fold, revision FROM custom_roles WHERE id = $1`, role).Scan(&gotName, &gotFold, &gotRevision); err != nil {
			t.Fatal(err)
		}
		if gotName != "Office Support" || gotFold != "office support" || gotRevision != 4 {
			t.Fatalf("committed edit = %q, %q, revision %d", gotName, gotFold, gotRevision)
		}
	})
	t.Run("retirement is final", func(t *testing.T) {
		role := newRole(t, "Device Support", "device support")
		if _, err := app.Exec(ctx, addCapability, role, authz.FleetRead); err != nil {
			t.Fatalf("add capability before retirement: %v", err)
		}
		if _, err := app.Exec(ctx, retire, role, retiredAt, actor); err != nil {
			t.Fatalf("retire role: %v", err)
		}
		assertRetirement(t, role, addedRevision)
		assertCapabilities(t, role, authz.FleetRead)
		before := readRole(t, role)
		var otherActor uuid.UUID
		if err := migration.QueryRow(ctx, `INSERT INTO users (role, state) VALUES ('admin', 'active') RETURNING id`).Scan(&otherActor); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			label string
			at    any
			by    any
		}{
			{"reactivate", nil, nil},
			{"change timestamp", retiredAt.Add(time.Hour), actor},
			{"change actor", retiredAt, otherActor},
		} {
			t.Run(tc.label, func(t *testing.T) {
				_, err := app.Exec(ctx, retire, role, tc.at, tc.by)
				assertCustomRoleCheck(t, err, "custom_roles_retirement_immutable")
				if after := readRole(t, role); after != before {
					t.Fatalf("refused edit changed role: before %s, after %s", before, after)
				}
				assertCapabilities(t, role, authz.FleetRead)
			})
		}
	})
	t.Run("retired roles cannot gain capabilities", func(t *testing.T) {
		live := newRole(t, "Live Support", "live support")
		retired := newRole(t, "Former Support", "former support")
		if _, err := app.Exec(ctx, addCapability, live, authz.CommandsRead); err != nil {
			t.Fatalf("add capability to live role: %v", err)
		}
		if _, err := app.Exec(ctx, addCapability, retired, authz.FleetRead); err != nil {
			t.Fatalf("add capability before retirement: %v", err)
		}
		if _, err := app.Exec(ctx, retire, retired, retiredAt, actor); err != nil {
			t.Fatalf("retire role: %v", err)
		}
		before := readRole(t, retired)
		assertUnchanged := func(t *testing.T, err error) {
			t.Helper()
			assertCustomRoleCheck(t, err, "custom_role_capabilities_live_parent")
			assertCapabilities(t, retired, authz.FleetRead)
			assertCapabilities(t, live, authz.CommandsRead)
			if after := readRole(t, retired); after != before {
				t.Fatalf("refused capability edit changed role: before %s, after %s", before, after)
			}
		}
		t.Run("insert", func(t *testing.T) {
			_, err := app.Exec(ctx, addCapability, retired, authz.OperationsRead)
			assertUnchanged(t, err)
		})
		// The app may insert and delete but does not have capability UPDATE.
		t.Run("replace grant", func(t *testing.T) {
			_, err := migration.Exec(ctx, `UPDATE custom_role_capabilities SET capability = $2 WHERE role_id = $1 AND capability = $3`, retired, authz.ReportsRead, authz.FleetRead)
			assertUnchanged(t, err)
		})
		t.Run("move grant", func(t *testing.T) {
			_, err := migration.Exec(ctx, `UPDATE custom_role_capabilities SET role_id = $2 WHERE role_id = $1`, live, retired)
			assertUnchanged(t, err)
		})
		if _, err := app.Exec(ctx, `DELETE FROM custom_role_capabilities WHERE role_id = $1`, retired); err != nil {
			t.Fatalf("remove capability after retirement: %v", err)
		}
		assertCapabilities(t, retired)
		newRole(t, "Former Support", "former support")
	})
	for _, retirementFirst := range []bool{true, false} {
		name := "capability insert first"
		if retirementFirst {
			name = "retirement first"
		}
		t.Run(name, func(t *testing.T) {
			role := newRole(t, name, name)
			firstSQL, firstArgs := retire, []any{role, retiredAt, actor}
			secondSQL, secondArgs := addCapability, []any{role, authz.FleetRead}
			if !retirementFirst {
				firstSQL, secondSQL = secondSQL, firstSQL
				firstArgs, secondArgs = secondArgs, firstArgs
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			tx, err := app.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(t.Context()) }()
			if _, err := tx.Exec(ctx, firstSQL, firstArgs...); err != nil {
				t.Fatalf("first write: %v", err)
			}
			waiter, err := app.Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			holderPID, waiterPID := tx.Conn().PgConn().PID(), waiter.Conn().PgConn().PID()
			result := make(chan error, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer waiter.Release()
				_, err := waiter.Exec(ctx, secondSQL, secondArgs...)
				result <- err
			}()
			defer func() { cancel(); <-done }()

			// Observe the actual lock wait before committing the first transaction.
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for {
				var blocked bool
				if err := migration.QueryRow(ctx, `SELECT $2::int = ANY(pg_blocking_pids($1))`, waiterPID, holderPID).Scan(&blocked); err != nil {
					t.Fatalf("inspect lock wait: %v", err)
				}
				if blocked {
					break
				}
				select {
				case err := <-result:
					t.Fatalf("second write completed before first committed: %v", err)
				case <-ctx.Done():
					t.Fatalf("second write did not wait on the first: %v", ctx.Err())
				case <-tick.C:
				}
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatalf("commit first write: %v", err)
			}
			select {
			case err = <-result:
			case <-ctx.Done():
				t.Fatalf("second write did not complete: %v", ctx.Err())
			}
			if retirementFirst {
				assertRetirement(t, role, 3)
				assertCustomRoleCheck(t, err, "custom_role_capabilities_live_parent")
				assertCapabilities(t, role)
			} else {
				if err != nil {
					t.Fatalf("retire after capability insert: %v", err)
				}
				assertRetirement(t, role, addedRevision)
				assertCapabilities(t, role, authz.FleetRead)
			}
		})
	}
}

func assertCustomRoleCheck(t *testing.T, err error, constraint string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != constraint {
		t.Fatalf("got %v; want SQLSTATE 23514 on %s", err, constraint)
	}
}
