package auth

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// These tests seed custom roles directly instead of through the role service
// (#253, docs/design/custom-rbac-and-sensitive-access-audit.md
// section 3.3). The role value is spelt as a literal so the file also compiles
// against the preset-only resolver and fails there for the right reason.
const customRoleValue = authz.Role("custom")

func startCustomRoleSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

// everyCapability probes each projected capability, server-only enrolment
// approval and the retired authenticator capability as a refusal case.
func everyCapability() []authz.Capability {
	capabilities := []authz.Capability{"manage_authenticators", authz.ApproveDeviceEnrollment}
	for _, name := range authz.SessionCapabilityNames() {
		capabilities = append(capabilities, authz.Capability(name))
	}
	return capabilities
}

type customRoleSeed struct {
	creator, role, user, session, assignment uuid.UUID
}

// seedCustomRoleSession creates a live custom role holding stored, a custom
// user assigned to it and a live general session signed in through the
// provider with a fresh proof, so the fresh helpers can run as well.
func seedCustomRoleSession(ctx context.Context, t *testing.T, h *testdb.Harness, stored ...string) customRoleSeed {
	t.Helper()
	seed := customRoleSeed{creator: uuid.New(), role: uuid.New(), user: uuid.New(), session: uuid.New()}
	app := h.ApplicationPool()
	mustExec(ctx, t, app, seedPresetSQL, seed.creator, "admin")
	name := "Fleet readers " + seed.role.String()[:8]
	// One transaction, so the role and its first set commit at revision 1.
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	mustExec(ctx, t, tx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
VALUES ($1, $2, 1, $3, clock_timestamp(), $3, clock_timestamp())`, seed.role, name, seed.creator)
	for _, capability := range stored {
		mustExec(ctx, t, tx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, seed.role, capability)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	mustExec(ctx, t, app, `INSERT INTO users(id) VALUES($1)`, seed.user)
	mustExec(ctx, t, app, `INSERT INTO access_assignments(user_id,role,custom_role_id,limited) VALUES($1,'custom',$2,false)`, seed.user, seed.role)
	seed.assignment = storedAssignmentID(t, h, seed.user)
	mustExec(ctx, t, app, `INSERT INTO sessions (
    id, user_id, scope, token_digest, csrf_digest, fresh_at,
    created_at, last_seen_at, idle_expires_at, absolute_expires_at
) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(),
    clock_timestamp(), clock_timestamp() + interval '1 hour',
    clock_timestamp() + interval '2 hours')`,
		seed.session, seed.user, sessionTestDigest(seed.session, "token"), sessionTestDigest(seed.session, "csrf"))
	testdb.SignIn(ctx, t, app, seed.session)
	return seed
}

func mustExec(ctx context.Context, t *testing.T, db interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, sql string, args ...any) {
	t.Helper()
	if _, err := db.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

type resolution struct {
	label     string
	principal Principal
	err       error
}

// resolveEveryWay runs both public resolvers in every lock mode they accept,
// each in its own transaction: the lock-free reads in a read-only Repeatable
// Read snapshot (as read handlers run them) and in Read Committed.
func resolveEveryWay(ctx context.Context, t *testing.T, h *testdb.Harness, userID, sessionID uuid.UUID) []resolution {
	t.Helper()
	type attempt struct {
		label   string
		options pgx.TxOptions
		resolve func(pgx.Tx, time.Time) (Principal, error)
	}
	session := func(mode LockMode) func(pgx.Tx, time.Time) (Principal, error) {
		return func(tx pgx.Tx, now time.Time) (Principal, error) {
			return ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, mode)
		}
	}
	active := func(mode LockMode) func(pgx.Tx, time.Time) (Principal, error) {
		return func(tx pgx.Tx, _ time.Time) (Principal, error) {
			return ResolveActiveUserPrincipal(ctx, tx, userID, mode)
		}
	}
	snapshot := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	attempts := []attempt{
		{"session none snapshot", snapshot, session(LockNone)},
		{"session none read committed", pgx.TxOptions{}, session(LockNone)},
		{"session update", pgx.TxOptions{}, session(LockUpdate)},
		{"session share", pgx.TxOptions{}, session(LockShare)},
		{"active user none snapshot", snapshot, active(LockNone)},
		{"active user share", pgx.TxOptions{}, active(LockShare)},
	}
	results := make([]resolution, 0, len(attempts))
	for _, a := range attempts {
		results = append(results, func() resolution {
			tx, err := h.ApplicationPool().BeginTx(ctx, a.options)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			var now time.Time
			if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			principal, err := a.resolve(tx, now)
			return resolution{a.label, principal, err}
		}())
	}
	return results
}

// helperDecisions runs every capability helper that reaches the resolver for
// one capability, each in its own transaction, and returns the helpers that
// allowed it. A refusal must be the unavailable sentinel.
func helperDecisions(ctx context.Context, t *testing.T, h *testdb.Harness, seed customRoleSeed, capability authz.Capability) []string {
	t.Helper()
	helpers := []struct {
		name    string
		options pgx.TxOptions
		require func(pgx.Tx, time.Time) error
	}{
		{"RequireSessionCapabilityRead", pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx, now time.Time) error {
			return RequireSessionCapabilityRead(ctx, tx, seed.user, seed.session, now, capability)
		}},
		{"RequireSessionCapability", pgx.TxOptions{}, func(tx pgx.Tx, now time.Time) error {
			return RequireSessionCapability(ctx, tx, seed.user, seed.session, now, capability)
		}},
		{"RequireFreshSessionCapability", pgx.TxOptions{}, func(tx pgx.Tx, now time.Time) error {
			return RequireFreshSessionCapability(ctx, tx, seed.user, seed.session, now, capability)
		}},
		{"RequireFreshEnrollmentSessionCapability", pgx.TxOptions{}, func(tx pgx.Tx, _ time.Time) error {
			_, err := RequireFreshEnrollmentSessionCapability(ctx, tx, seed.user, seed.session, capability)
			return err
		}},
		{"RequireActiveUserCapability", pgx.TxOptions{}, func(tx pgx.Tx, _ time.Time) error {
			return RequireActiveUserCapability(ctx, tx, seed.user, capability)
		}},
	}
	var allowed []string
	for _, helper := range helpers {
		func() {
			tx, err := h.ApplicationPool().BeginTx(ctx, helper.options)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			var now time.Time
			if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			err = helper.require(tx, now)
			switch {
			case err == nil:
				allowed = append(allowed, helper.name)
			case !errors.Is(err, ErrSessionUnavailable):
				t.Fatalf("%s(%s) failed instead of refusing: %v", helper.name, capability, err)
			}
		}()
	}
	return allowed
}

const helperCount = 5

func requireCustomPrincipal(t *testing.T, r resolution, seed customRoleSeed, revision int64, held ...authz.Capability) {
	t.Helper()
	if r.err != nil {
		t.Fatalf("%s: custom role did not resolve: %v", r.label, r.err)
	}
	p := r.principal
	if p.UserID != seed.user || len(p.Assignments) != 1 || p.Assignments[0].ID != seed.assignment ||
		p.Assignments[0].Role != customRoleValue || p.Assignments[0].CustomRoleID != (uuid.NullUUID{UUID: seed.role, Valid: true}) || p.Assignments[0].RoleRevision != revision {
		t.Fatalf("%s: principal identity = user %s assignments %+v, want user %s role custom id %s revision %d",
			r.label, p.UserID, p.Assignments, seed.user, seed.role, revision)
	}
	for _, capability := range everyCapability() {
		if want := slices.Contains(held, capability); p.Assignments[0].Capabilities.Has(capability) != want {
			t.Errorf("%s: Has(%s) = %t, want %t", r.label, capability, !want, want)
		}
	}
}

// AC1: two stored grantable capabilities pass every helper; every other
// capability in the closed vocabulary is refused by every helper.
func TestCustomRolePrincipalGrantsExactlyItsStoredSet(t *testing.T) {
	t.Parallel()
	h := startCustomRoleSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	held := []authz.Capability{authz.FleetRead, authz.ReportsRead}
	seed := seedCustomRoleSession(ctx, t, h, string(authz.FleetRead), string(authz.ReportsRead))
	for _, r := range resolveEveryWay(ctx, t, h, seed.user, seed.session) {
		requireCustomPrincipal(t, r, seed, 1, held...)
	}
	for _, capability := range everyCapability() {
		allowed := helperDecisions(ctx, t, h, seed, capability)
		if slices.Contains(held, capability) {
			if len(allowed) != helperCount {
				t.Errorf("%s held but only %v allowed it", capability, allowed)
			}
		} else if len(allowed) != 0 {
			t.Errorf("%s not held but %v allowed it", capability, allowed)
		}
	}
}

// AC2: a stored capability outside authz.Grantable() confers nothing. The
// schema refuses such a row, so the test drops that CHECK in its private
// database to plant rows the resolver must still ignore.
func TestCustomRolePrincipalIgnoresNonGrantableStoredCapabilities(t *testing.T) {
	t.Parallel()
	h := startCustomRoleSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	seed := seedCustomRoleSession(ctx, t, h, string(authz.FleetRead))
	_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, seed.role, string(authz.AccessMutate))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "custom_role_capabilities_capability_check" {
		t.Fatalf("schema admitted a preset-only capability row: %v", err)
	}
	mustExec(ctx, t, h.AdminPool(), `ALTER TABLE custom_role_capabilities DROP CONSTRAINT custom_role_capabilities_capability_check`)
	planted := []string{
		string(authz.AccessMutate), string(authz.GovernanceMutate), string(authz.MDMRemoteOperations), string(authz.FleetConfigApply), // preset only
		string(authz.DeviceRevoke), string(authz.EndpointSecretsManage), // Owner reserved
		"manage_authenticators", string(authz.ApproveDeviceEnrollment), // retired and server-only
		"invented.capability", "", "FLEET.READ", "fleet.read ", // not capabilities at all
	}
	for _, capability := range planted {
		mustExec(ctx, t, h.ApplicationPool(), `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, seed.role, capability)
	}
	for _, r := range resolveEveryWay(ctx, t, h, seed.user, seed.session) {
		// Each planted row committed on its own, so each advanced the revision.
		requireCustomPrincipal(t, r, seed, 1+int64(len(planted)), authz.FleetRead)
	}
	for _, capability := range []authz.Capability{authz.AccessMutate, authz.FleetConfigApply, "manage_authenticators", authz.ApproveDeviceEnrollment} {
		if allowed := helperDecisions(ctx, t, h, seed, capability); len(allowed) != 0 {
			t.Errorf("planted %s allowed by %v", capability, allowed)
		}
	}
	if allowed := helperDecisions(ctx, t, h, seed, authz.FleetRead); len(allowed) != helperCount {
		t.Errorf("grantable fleet.read beside planted rows allowed only by %v", allowed)
	}
}

// AC3: a retired role resolves with its identity and new revision but holds
// nothing, even when it retains the capability rows written before retirement.
func TestCustomRolePrincipalRetiredRoleHoldsNothing(t *testing.T) {
	t.Parallel()
	h := startCustomRoleSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	seed := seedCustomRoleSession(ctx, t, h, string(authz.FleetRead), string(authz.ReportsRead), string(authz.CommandsRead))
	mustExec(ctx, t, h.ApplicationPool(), `UPDATE custom_roles SET revision=revision+1, retired_at=clock_timestamp(), retired_by_user_id=$2 WHERE id=$1`, seed.role, seed.creator)
	_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, seed.role, string(authz.PolicyRead))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "custom_role_capabilities_live_parent" {
		t.Fatalf("add capability after retirement: got %v, want live-parent constraint violation", err)
	}
	for _, r := range resolveEveryWay(ctx, t, h, seed.user, seed.session) {
		requireCustomPrincipal(t, r, seed, 2)
	}
	for _, capability := range []authz.Capability{authz.FleetRead, authz.ReportsRead, authz.CommandsRead} {
		if allowed := helperDecisions(ctx, t, h, seed, capability); len(allowed) != 0 {
			t.Errorf("retired role's %s allowed by %v", capability, allowed)
		}
	}
}

// A custom user whose role row is missing is unavailable, never a preset or an
// empty principal. The foreign key forbids this state, so the test removes the
// row with triggers (and so the key check) disabled.
func TestCustomRolePrincipalMissingRoleRowIsUnavailable(t *testing.T) {
	t.Parallel()
	h := startCustomRoleSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	seed := seedCustomRoleSession(ctx, t, h, string(authz.FleetRead))
	func() {
		conn, err := h.AdminPool().Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		mustExec(ctx, t, conn, `SET session_replication_role = replica`)
		defer mustExec(ctx, t, conn, `RESET session_replication_role`)
		mustExec(ctx, t, conn, `DELETE FROM custom_role_capabilities WHERE role_id=$1`, seed.role)
		mustExec(ctx, t, conn, `DELETE FROM custom_roles WHERE id=$1`, seed.role)
	}()
	for _, r := range resolveEveryWay(ctx, t, h, seed.user, seed.session) {
		if !errors.Is(r.err, ErrSessionUnavailable) {
			t.Errorf("%s: missing role row resolved to %+v, %v", r.label, r.principal, r.err)
		}
	}
}

// AC4: a role edit committed while a mutating check waits on the role row is
// the set that check enforces. The editor follows the design's write order:
// FOR NO KEY UPDATE on the role, bump the revision, rewrite the capabilities.
// The waiter must already hold its user (and session) locks while it waits,
// which pins the lock order user, session, custom role.
func TestCustomRolePrincipalEnforcesAnEditCommittedDuringItsLockWait(t *testing.T) {
	t.Parallel()
	h := startCustomRoleSchema(t)
	checkers := []struct {
		name    string
		session bool
		check   func(context.Context, pgx.Tx, customRoleSeed) outcome
	}{
		{"session update", true, func(ctx context.Context, tx pgx.Tx, seed customRoleSeed) outcome {
			p, err := ResolveSessionPrincipal(ctx, tx, seed.user, seed.session, time.Now(), LockUpdate)
			return outcome{p, err}
		}},
		{"session share", true, func(ctx context.Context, tx pgx.Tx, seed customRoleSeed) outcome {
			p, err := ResolveSessionPrincipal(ctx, tx, seed.user, seed.session, time.Now(), LockShare)
			return outcome{p, err}
		}},
		{"active user share", false, func(ctx context.Context, tx pgx.Tx, seed customRoleSeed) outcome {
			p, err := ResolveActiveUserPrincipal(ctx, tx, seed.user, LockShare)
			return outcome{p, err}
		}},
	}
	edits := []struct {
		name  string
		apply func(context.Context, *testing.T, pgx.Tx, customRoleSeed)
		held  []authz.Capability
	}{
		{"capability change", func(ctx context.Context, t *testing.T, tx pgx.Tx, seed customRoleSeed) {
			mustExec(ctx, t, tx, `UPDATE custom_roles SET revision=revision+1, updated_by_user_id=$2, updated_at=clock_timestamp() WHERE id=$1`, seed.role, seed.creator)
			mustExec(ctx, t, tx, `DELETE FROM custom_role_capabilities WHERE role_id=$1`, seed.role)
			mustExec(ctx, t, tx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2), ($1, $3)`, seed.role, string(authz.ReportsRead), string(authz.CommandsRead))
		}, []authz.Capability{authz.ReportsRead, authz.CommandsRead}},
		{"retirement", func(ctx context.Context, t *testing.T, tx pgx.Tx, seed customRoleSeed) {
			mustExec(ctx, t, tx, `UPDATE custom_roles SET revision=revision+1, updated_by_user_id=$2, updated_at=clock_timestamp(), retired_at=clock_timestamp(), retired_by_user_id=$2 WHERE id=$1`, seed.role, seed.creator)
		}, nil},
	}
	for _, checker := range checkers {
		for _, edit := range edits {
			t.Run(checker.name+"/"+edit.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				seed := seedCustomRoleSession(ctx, t, h, string(authz.FleetRead))
				editor, err := h.ApplicationPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = editor.Rollback(ctx) }()
				var editorPID int
				if err := editor.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&editorPID); err != nil {
					t.Fatal(err)
				}
				mustExec(ctx, t, editor, `SELECT id FROM custom_roles WHERE id=$1 FOR NO KEY UPDATE`, seed.role)
				edit.apply(ctx, t, editor, seed)

				waiter, err := h.ApplicationPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = waiter.Rollback(ctx) }()
				var waiterPID int
				if err := waiter.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&waiterPID); err != nil {
					t.Fatal(err)
				}
				done := make(chan outcome, 1)
				go func() { done <- checker.check(ctx, waiter, seed) }()
				waitForPrincipalBlockBy(ctx, t, h, waiterPID, editorPID, done)

				// Lock order: the waiter holds its user and session rows while
				// it waits on the role row.
				requireRowLocked(ctx, t, h, `SELECT id FROM users WHERE id=$1 FOR UPDATE NOWAIT`, seed.user)
				if checker.session {
					requireRowLocked(ctx, t, h, `SELECT id FROM sessions WHERE id=$1 FOR UPDATE NOWAIT`, seed.session)
				}
				if err := editor.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				var got outcome
				select {
				case got = <-done:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				requireCustomPrincipal(t, resolution{checker.name, got.principal, got.err}, seed, 2, edit.held...)
			})
		}
	}
}

type outcome struct {
	principal Principal
	err       error
}

func waitForPrincipalBlockBy(ctx context.Context, t *testing.T, h *testdb.Harness, waiterPID, holderPID int, done <-chan outcome) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := h.MigrationPool().QueryRow(ctx, `SELECT $2::int = ANY(pg_blocking_pids($1))`, waiterPID, holderPID).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case got := <-done:
			t.Fatalf("check returned before waiting on the role edit: %+v, %v", got.principal, got.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}

func requireRowLocked(ctx context.Context, t *testing.T, h *testdb.Harness, sql string, id uuid.UUID) {
	t.Helper()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var observed uuid.UUID
	err = tx.QueryRow(ctx, sql, id).Scan(&observed)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("%s: row not held by the waiting check: %v", sql, err)
	}
}

// A caller at Repeatable Read (or Serializable) whose snapshot predates a
// committed role edit cannot take the role lock: PostgreSQL raises a
// serialisation failure, and the resolver and every locking helper return it
// rather than authority from the stale snapshot. store.WithTx does not retry,
// so the request fails closed through the caller's own error mapping.
func TestCustomRolePrincipalSnapshotCallerFailsClosedOnAConcurrentEdit(t *testing.T) {
	t.Parallel()
	h := startCustomRoleSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// Every transaction below is rolled back by defer, so a failed assertion
	// cannot leave a lock that hangs the harness teardown.
	for _, tc := range []struct {
		name    string
		resolve func(pgx.Tx, customRoleSeed, time.Time) error
	}{
		{"ResolveSessionPrincipal update", func(tx pgx.Tx, seed customRoleSeed, now time.Time) error {
			_, err := ResolveSessionPrincipal(ctx, tx, seed.user, seed.session, now, LockUpdate)
			return err
		}},
		{"ResolveSessionPrincipal share", func(tx pgx.Tx, seed customRoleSeed, now time.Time) error {
			_, err := ResolveSessionPrincipal(ctx, tx, seed.user, seed.session, now, LockShare)
			return err
		}},
		{"ResolveActiveUserPrincipal share", func(tx pgx.Tx, seed customRoleSeed, _ time.Time) error {
			_, err := ResolveActiveUserPrincipal(ctx, tx, seed.user, LockShare)
			return err
		}},
		{"RequireSessionCapability", func(tx pgx.Tx, seed customRoleSeed, now time.Time) error {
			return RequireSessionCapability(ctx, tx, seed.user, seed.session, now, authz.ReportsRead)
		}},
		{"RequireFreshSessionCapability", func(tx pgx.Tx, seed customRoleSeed, now time.Time) error {
			return RequireFreshSessionCapability(ctx, tx, seed.user, seed.session, now, authz.ReportsRead)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, isolation := range []pgx.TxIsoLevel{pgx.RepeatableRead, pgx.Serializable} {
				seed := seedCustomRoleSession(ctx, t, h, string(authz.FleetRead))
				checker, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: isolation})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = checker.Rollback(ctx) }()
				var now time.Time
				if err := checker.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil { // takes the snapshot
					t.Fatal(err)
				}
				editor, err := h.ApplicationPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = editor.Rollback(ctx) }()
				mustExec(ctx, t, editor, `UPDATE custom_roles SET revision=revision+1, updated_by_user_id=$2, updated_at=clock_timestamp() WHERE id=$1`, seed.role, seed.creator)
				mustExec(ctx, t, editor, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, seed.role, string(authz.ReportsRead))
				if err := editor.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				err = tc.resolve(checker, seed, now)
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != "40001" {
					t.Errorf("%s: resolution over a stale snapshot = %v, want a serialisation failure", isolation, err)
				}
				_ = checker.Rollback(ctx)
			}
		})
	}
}

// AC5: in the full schema, each preset resolves to exactly its preset set in
// every mode, with no custom-role identity.
func TestCustomRolePrincipalLeavesPresetsUnchanged(t *testing.T) {
	t.Parallel()
	h := startCustomRoleSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
		userID, sessionID := seedSignedInSession(ctx, t, h, string(role))
		preset := authz.Preset(role)
		for _, r := range resolveEveryWay(ctx, t, h, userID, sessionID) {
			if r.err != nil || r.principal.UserID != userID || len(r.principal.Assignments) != 1 ||
				r.principal.Assignments[0].ID != storedAssignmentID(t, h, userID) || r.principal.Assignments[0].Role != role ||
				r.principal.Assignments[0].CustomRoleID.Valid || r.principal.Assignments[0].RoleRevision != 0 {
				t.Fatalf("%s %s: %+v, %v", role, r.label, r.principal, r.err)
			}
			for _, capability := range everyCapability() {
				if r.principal.Assignments[0].Capabilities.Has(capability) != preset.Has(capability) {
					t.Errorf("%s %s: Has(%s) = %t, preset says %t", role, r.label, capability, r.principal.Assignments[0].Capabilities.Has(capability), preset.Has(capability))
				}
			}
		}
	}
}

// Step-up authority on a provider session is the held capability inside the
// window, for a custom role as for the presets, and device.destructive is no
// exception (#1668). A capability the role does not hold stays refused.
func TestCustomRolePrincipalOIDCSessionCarriesHeldAuthorityWhileFresh(t *testing.T) {
	h := startCustomRoleSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, tc := range []struct {
		name   string
		stored []authz.Capability
	}{
		{"holds device.destructive", []authz.Capability{authz.FleetRead, authz.DeviceDestructive}},
		{"lacks device.destructive", []authz.Capability{authz.FleetRead, authz.ReportsRead}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored := make([]string, 0, len(tc.stored))
			for _, capability := range tc.stored {
				stored = append(stored, string(capability))
			}
			seed := seedCustomRoleSession(ctx, t, h, stored...)
			for _, freshness := range []string{"fresh", "stale"} {
				if freshness == "stale" {
					mustExec(ctx, t, h.MigrationPool(), `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, seed.session)
				}
				for _, capability := range everyCapability() {
					want := freshness == "fresh" && slices.Contains(tc.stored, capability)
					err := requireFreshSessionCapability(ctx, h, seed.user, seed.session, capability)
					if want != (err == nil) || err != nil && !errors.Is(err, ErrSessionUnavailable) {
						t.Errorf("%s OIDC %s: err=%v, want allowed=%t", freshness, capability, err, want)
					}
				}
			}
		})
	}
}
