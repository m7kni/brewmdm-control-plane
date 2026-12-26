package schema_test

import (
	"bytes"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

// The custom-role step (#1094, design slice S4 of #253) is located by content,
// not by its ledger id, so a landing-order renumbering keeps this proof: it is
// the one step that creates custom_roles, applied to its exact predecessor.
const customRoleMigrationMarker = "CREATE TABLE custom_roles ("

// The tables whose role column the step widens, with that column and a key
// that orders their rows.
var customRoleColumns = []struct{ table, column, key string }{
	{"users", "role", "id"},
	{"invitations", "invited_role", "id"},
	{"invitation_creation_receipts", "invited_role", "idempotency_digest"},
	{"invitation_acceptance_receipts", "accepted_role", "idempotency_digest"},
	{"invitation_email_deliveries", "invited_role", "invitation_id"},
}

func TestCustomRoleSchemaMigration(t *testing.T) {
	h := startEmptyParallel(t)
	ctx := t.Context()
	current := currentSchemaCached(t)
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte(customRoleMigrationMarker)) {
			if index >= 0 {
				t.Fatalf("migrations %s and %s both create custom_roles", current.Steps[index].ID, step.ID)
			}
			index = i
		}
	}
	if index < 1 {
		t.Fatal("no migration step creates custom_roles")
	}
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	if bytes.Contains(predecessor.SQL, []byte("custom_roles")) || current.Steps[index].FromDigest != predecessor.HexDigest() || current.Steps[index].ToDigest != target.HexDigest() {
		t.Fatal("the custom-role step does not chain from its exact predecessor")
	}

	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()

	// AC5 fixture: one row in every widened table, written before the step.
	var owner, admin, accepted uuid.UUID
	for _, row := range []struct {
		role string
		id   *uuid.UUID
	}{{"owner", &owner}, {"admin", &admin}, {"operator", &accepted}} {
		if err := migration.QueryRow(ctx, `INSERT INTO users (role, state) VALUES ($1, 'active') RETURNING id`, row.role).Scan(row.id); err != nil {
			t.Fatal(err)
		}
	}
	var invitation uuid.UUID
	if err := app.QueryRow(ctx, invitationInsertSQL+" RETURNING id", "before-custom-roles", "operator", admin).Scan(&invitation); err != nil {
		t.Fatalf("seed invitation: %v", err)
	}
	seed := []string{
		`INSERT INTO invitation_creation_receipts (idempotency_digest, request_fingerprint, invitation_id, created_by_owner_user_id, invited_role, created_at, expires_at)
		 SELECT sha256('\x01'::bytea), sha256('\x02'::bytea), id, created_by_owner_user_id, invited_role, created_at, expires_at FROM invitations WHERE id = $1`,
		`INSERT INTO invitation_acceptance_receipts (idempotency_digest, request_fingerprint, invitation_id, accepted_user_id, accepted_role, accepted_at)
		 SELECT sha256('\x03'::bytea), sha256('\x04'::bytea), id, $2, invited_role, clock_timestamp() FROM invitations WHERE id = $1`,
		`INSERT INTO invitation_email_deliveries (invitation_id, key_version, recipient_nonce, recipient_ciphertext, recipient_tag, presentation_nonce, presentation_ciphertext, presentation_tag, invited_role, expires_at)
		 SELECT id, 1, '\x000000000000000000000000'::bytea, '\x01'::bytea, '\x00000000000000000000000000000000'::bytea, '\x000000000000000000000000'::bytea, '\x01'::bytea, '\x00000000000000000000000000000000'::bytea, invited_role, expires_at FROM invitations WHERE id = $1`,
	}
	for i, statement := range seed {
		args := []any{invitation}
		if i == 1 {
			args = append(args, accepted)
		}
		if _, err := migration.Exec(ctx, statement, args...); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
	// Each row's version (xmin) and its values without the new column.
	rows := func(table, key string) string {
		t.Helper()
		var out string
		query := "SELECT coalesce(string_agg(xmin::text || ' ' || (to_jsonb(t) - 'custom_role_id')::text, ' | ' ORDER BY " + key + "), '') FROM " + table + " AS t"
		if err := migration.QueryRow(ctx, query).Scan(&out); err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		return out
	}
	before := map[string]string{}
	for _, c := range customRoleColumns {
		before[c.table] = rows(c.table, c.key)
		if before[c.table] == "" {
			t.Fatalf("fixture wrote no %s row", c.table)
		}
	}

	// AC1: the walked database and a fresh install reach the same catalog.
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	// AC5: the same row versions (no UPDATE ran) and the same values; the new
	// reference is NULL on every existing row.
	for _, c := range customRoleColumns {
		if after := rows(c.table, c.key); after != before[c.table] {
			t.Errorf("%s rows changed:\nbefore: %s\nafter:  %s", c.table, before[c.table], after)
		}
		var set int
		if err := migration.QueryRow(ctx, "SELECT count(*) FROM "+c.table+" WHERE custom_role_id IS NOT NULL").Scan(&set); err != nil || set != 0 {
			t.Errorf("%s rows with a custom role after the step = %d, %v", c.table, set, err)
		}
	}

	wantCheck := func(t *testing.T, err error, code, constraint string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code || (constraint != "" && pgErr.ConstraintName != constraint) {
			t.Fatalf("got %v; want SQLSTATE %s on %q", err, code, constraint)
		}
	}
	insertRole := func(name, fold string) (uuid.UUID, error) {
		id := uuid.New()
		_, err := app.Exec(ctx, `INSERT INTO custom_roles (id, name, name_fold, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
			VALUES ($1, $2, $3, 1, $4, clock_timestamp(), $4, clock_timestamp())`, id, name, fold, owner)
		return id, err
	}
	role, err := insertRole("Help desk", "help desk")
	if err != nil {
		t.Fatalf("valid custom role refused: %v", err)
	}

	t.Run("capabilities are the closed grantable vocabulary", func(t *testing.T) {
		for _, capability := range []authz.Capability{authz.FleetRead, authz.OperationsCreate} {
			if _, err := app.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, role, string(capability)); err != nil {
				t.Fatalf("grantable %s refused: %v", capability, err)
			}
		}
		refused := []string{"invented.permission", ""}
		for _, capability := range append(authz.PresetOnly().Values(), authz.OwnerReserved().Values()...) {
			refused = append(refused, string(capability))
		}
		for _, capability := range refused {
			_, err := app.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, role, capability)
			wantCheck(t, err, "23514", "custom_role_capabilities_capability_check")
		}
		if _, err := app.Exec(ctx, `DELETE FROM custom_role_capabilities WHERE role_id = $1 AND capability = $2`, role, string(authz.OperationsCreate)); err != nil {
			t.Fatalf("the application cannot rewrite a role's capability rows: %v", err)
		}
	})

	t.Run("users hold a built-in role or exactly one custom role", func(t *testing.T) {
		if _, err := app.Exec(ctx, `INSERT INTO users (role, state, custom_role_id) VALUES ('custom', 'active', $1)`, role); err != nil {
			t.Fatalf("custom user with a role refused: %v", err)
		}
		_, err := app.Exec(ctx, `INSERT INTO users (role, state) VALUES ('custom', 'active')`)
		wantCheck(t, err, "23514", "users_custom_role_check")
		_, err = app.Exec(ctx, `INSERT INTO users (role, state, custom_role_id) VALUES ('operator', 'active', $1)`, role)
		wantCheck(t, err, "23514", "users_custom_role_check")
		_, err = app.Exec(ctx, `UPDATE users SET custom_role_id = $1 WHERE id = $2`, role, admin)
		wantCheck(t, err, "23514", "users_custom_role_check")
		_, err = app.Exec(ctx, `INSERT INTO users (role, state, custom_role_id) VALUES ('custom', 'active', $1)`, uuid.New())
		wantCheck(t, err, "23503", "users_custom_role_id_fkey")
		_, err = app.Exec(ctx, `INSERT INTO users (role, state) VALUES ('guest', 'active')`)
		wantCheck(t, err, "23514", "users_role_check")
	})

	t.Run("live names are unique by fold and retired names are reusable", func(t *testing.T) {
		_, err := insertRole("HELP DESK", "help desk")
		wantCheck(t, err, "23505", "custom_roles_live_name_idx")
		_, err = app.Exec(ctx, `UPDATE custom_roles SET retired_at = clock_timestamp() WHERE id = $1`, role)
		wantCheck(t, err, "23514", "custom_roles_retirement_check")
		if _, err := app.Exec(ctx, `UPDATE custom_roles SET retired_at = clock_timestamp(), retired_by_user_id = $2, revision = revision + 1 WHERE id = $1`, role, owner); err != nil {
			t.Fatalf("retire: %v", err)
		}
		if _, err := insertRole("Help Desk", "help desk"); err != nil {
			t.Fatalf("a retired role's name is not reusable: %v", err)
		}
		_, err = insertRole("Help desk 2", "help desk")
		wantCheck(t, err, "23505", "custom_roles_live_name_idx")
	})

	t.Run("names are bounded, normalised and not reserved", func(t *testing.T) {
		limit := int(accesscontrol.AccessControlV1CustomRoleNameMaximumCodePoints)
		if _, err := insertRole(strings.Repeat("é", limit), "bounded"); err != nil {
			t.Fatalf("a name at the protocol bound (%d code points) is refused: %v", limit, err)
		}
		ligature := string(rune(0xFB01)) + "eld" // NFKC folds the ligature to "fi"
		for _, name := range []string{"", strings.Repeat("é", limit+1), ligature} {
			_, err := insertRole(name, "refused "+uuid.NewString())
			wantCheck(t, err, "23514", "custom_roles_name_check")
		}
		for _, fold := range []string{"owner", "admin", "operator", "auditor", "custom"} {
			_, err := insertRole("Reserved", fold)
			wantCheck(t, err, "23514", "custom_roles_reserved_name_check")
		}
		_, err := insertRole("Empty fold", "")
		wantCheck(t, err, "23514", "custom_roles_name_fold_check")
		_, err = app.Exec(ctx, `INSERT INTO custom_roles (id, name, name_fold, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
			VALUES ($1, 'Zero', 'zero', 0, $2, clock_timestamp(), $2, clock_timestamp())`, uuid.New(), owner)
		wantCheck(t, err, "23514", "custom_roles_revision_check")
	})

	t.Run("roles retire and are never removed", func(t *testing.T) {
		_, err := app.Exec(ctx, `DELETE FROM custom_roles WHERE id = $1`, role)
		wantCheck(t, err, "42501", "")
		_, err = app.Exec(ctx, `UPDATE custom_roles SET created_by_user_id = $2 WHERE id = $1`, role, admin)
		wantCheck(t, err, "42501", "")
		_, err = app.Exec(ctx, `UPDATE custom_roles SET id = $2 WHERE id = $1`, role, uuid.New())
		wantCheck(t, err, "42501", "")
		_, err = app.Exec(ctx, `UPDATE custom_roles SET created_at = clock_timestamp() WHERE id = $1`, role)
		wantCheck(t, err, "42501", "")
		var restrict int
		if err := migration.QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE contype = 'f' AND confrelid = 'custom_roles'::regclass AND confdeltype = 'r'
			AND conrelid IN ('users'::regclass, 'invitations'::regclass, 'invitation_creation_receipts'::regclass, 'invitation_acceptance_receipts'::regclass, 'invitation_email_deliveries'::regclass)`).Scan(&restrict); err != nil || restrict != len(customRoleColumns) {
			t.Fatalf("ON DELETE RESTRICT references to custom_roles = %d, %v; want %d", restrict, err, len(customRoleColumns))
		}
	})

	t.Run("no custom invitation can be written yet", func(t *testing.T) {
		// The creator ceiling admits any non-Owner role for an Admin; the
		// pending check refuses 'custom' for an Admin and an Owner alike.
		for _, creator := range []uuid.UUID{admin, owner} {
			_, err := app.Exec(ctx, `INSERT INTO invitations (
    token_digest, invited_role, custom_role_id, created_by_owner_user_id, email_identity_id,
    email_blind_index_version, email_blind_index, email_nonce, email_ciphertext, email_tag,
    created_at, expires_at
) VALUES (
    sha256(convert_to($1::text, 'UTF8')), 'custom', $2, $3, gen_random_uuid(),
    1, sha256(convert_to($1::text || '-index', 'UTF8')), '\x000000000000000000000000'::bytea, '\x01'::bytea, '\x00000000000000000000000000000000'::bytea,
    clock_timestamp(), clock_timestamp() + interval '1 hour'
)`, "custom-"+creator.String(), role, creator)
			wantCheck(t, err, "23514", "invitations_custom_role_pending_check")
		}
		_, err := app.Exec(ctx, invitationInsertSQL, "custom-without-role", "custom", admin)
		wantCheck(t, err, "23514", "invitations_custom_role_check")
		if _, err := app.Exec(ctx, invitationInsertSQL, "after-custom-roles", "auditor", admin); err != nil {
			t.Fatalf("an Admin-created Auditor invitation is refused after the step: %v", err)
		}
		for _, c := range customRoleColumns[1:] {
			for _, test := range []struct {
				role, constraint string
			}{{"custom", c.table + "_custom_role_pending_check"}, {"operator", c.table + "_custom_role_check"}} {
				// Rewrite the fixture row as the schema owner inside a
				// rolled-back transaction, so only the CHECKs decide.
				tx, err := migration.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, err = tx.Exec(ctx, "UPDATE "+c.table+" SET "+c.column+" = $1, custom_role_id = $2", test.role, role)
				_ = tx.Rollback(ctx)
				wantCheck(t, err, "23514", test.constraint)
			}
		}
	})
}

var quotedConstraintLiteral = regexp.MustCompile(`'([^']*)'::text`)

// customRoleVocabularyDrift reports every capability the database CHECK and
// authz.Grantable() do not share.
func customRoleVocabularyDrift(definition string, grantable []authz.Capability) []string {
	var listed []string
	for _, match := range quotedConstraintLiteral.FindAllStringSubmatch(definition, -1) {
		listed = append(listed, match[1])
	}
	var drift []string
	for _, capability := range grantable {
		if !slices.Contains(listed, string(capability)) {
			drift = append(drift, "missing from the CHECK: "+string(capability))
		}
	}
	for _, value := range listed {
		if !slices.Contains(grantable, authz.Capability(value)) {
			drift = append(drift, "not grantable: "+value)
		}
	}
	if len(listed) != len(grantable) {
		drift = append(drift, "the CHECK repeats or omits a value")
	}
	return drift
}

// Design section 7, item 1 and issue #84 AC5: the database vocabulary is
// exactly the Go grantable set on both fresh and upgraded databases, and
// existing custom roles gain nothing automatically when the CHECK widens.
func TestCustomRoleSchemaCapabilityVocabulary(t *testing.T) {
	grantable := authz.Grantable().Values()
	quoted := make([]string, len(grantable))
	for i, capability := range grantable {
		quoted[i] = "'" + string(capability) + "'::text"
	}
	// The comparison itself reports drift in either direction.
	sample := "CHECK ((capability = ANY (ARRAY[" + strings.Join(quoted, ", ") + "])))"
	if drift := customRoleVocabularyDrift(sample, grantable); len(drift) != 0 {
		t.Fatalf("an equal list reports drift: %v", drift)
	}
	if drift := customRoleVocabularyDrift(sample, grantable[1:]); len(drift) == 0 {
		t.Fatal("an extra CHECK value is not reported")
	}
	if drift := customRoleVocabularyDrift(sample, append(slices.Clone(grantable), authz.AccessMutate)); len(drift) == 0 {
		t.Fatal("a grantable capability missing from the CHECK is not reported")
	}

	h := startEmptyParallel(t)
	ctx := t.Context()
	current := currentSchemaCached(t)

	// Fresh database.
	fingerprinttest.Apply(ctx, t, h, current)
	freshCatalog := fingerprinttest.CatalogFingerprint(ctx, t, h)
	var definition string
	if err := h.MigrationPool().QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = to_regclass('public.custom_role_capabilities') AND conname = 'custom_role_capabilities_capability_check'`).Scan(&definition); err != nil {
		t.Fatalf("read the fresh grantable CHECK: %v", err)
	}
	if drift := customRoleVocabularyDrift(definition, grantable); len(drift) != 0 {
		t.Fatalf("fresh custom_role_capabilities CHECK and authz.Grantable() differ:\n%s\n%s", strings.Join(drift, "\n"), definition)
	}

	// Upgraded database: locate the step widening custom_role_capabilities with
	// the six delegated script, software and device capabilities.
	wideningIndex := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("custom_role_capabilities_capability_check")) && bytes.Contains(step.SQL, []byte("'software.manage'")) {
			wideningIndex = i
		}
	}
	if wideningIndex < 1 {
		t.Fatal("no migration step widens custom_role_capabilities_capability_check with software.manage")
	}
	predecessor := fingerprinttest.SnapshotSource(t, current, wideningIndex)
	target := current
	if wideningIndex+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, wideningIndex+1)
	}

	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()

	var owner uuid.UUID
	if err := migration.QueryRow(ctx, `INSERT INTO users (role, state) VALUES ('owner', 'active') RETURNING id`).Scan(&owner); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	existingRole := uuid.New()
	if _, err := app.Exec(ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
VALUES ($1, 'Existing reader', 1, $2, clock_timestamp(), $2, clock_timestamp())`, existingRole, owner); err != nil {
		t.Fatalf("seed existing custom role: %v", err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, 'fleet.read')`, existingRole); err != nil {
		t.Fatalf("seed existing custom role capability: %v", err)
	}
	newlyDelegated := []authz.Capability{
		authz.ScriptsRun, authz.ScriptsManage, authz.SoftwareManage,
		authz.DeviceSecretsReveal, authz.MDMCommandsCancel, authz.DiagnosticsManage,
	}
	for _, capability := range newlyDelegated {
		var pgErr *pgconn.PgError
		_, err := app.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, existingRole, string(capability))
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "custom_role_capabilities_capability_check" {
			t.Fatalf("predecessor unexpectedly accepted %s: %v", capability, err)
		}
	}

	// Walk forward to target and then current.
	fingerprinttest.Apply(ctx, t, h, target)
	if target.HexDigest() != current.HexDigest() {
		fingerprinttest.Apply(ctx, t, h, current)
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, freshCatalog) {
		t.Fatal("upgraded catalog differs from fresh schema")
	}
	if err := migration.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = to_regclass('public.custom_role_capabilities') AND conname = 'custom_role_capabilities_capability_check'`).Scan(&definition); err != nil {
		t.Fatalf("read upgraded grantable CHECK: %v", err)
	}
	if drift := customRoleVocabularyDrift(definition, grantable); len(drift) != 0 {
		t.Fatalf("upgraded custom_role_capabilities CHECK and authz.Grantable() differ:\n%s\n%s", strings.Join(drift, "\n"), definition)
	}

	// Existing custom roles gain nothing automatically.
	var existingCaps []string
	if err := app.QueryRow(ctx, `SELECT ARRAY(SELECT capability FROM custom_role_capabilities WHERE role_id = $1 ORDER BY capability)`, existingRole).Scan(&existingCaps); err != nil {
		t.Fatalf("read existing role capabilities after upgrade: %v", err)
	}
	if len(existingCaps) != 1 || existingCaps[0] != string(authz.FleetRead) {
		t.Fatalf("existing custom role capabilities after upgrade = %v, want [fleet.read]", existingCaps)
	}

	// All six newly delegated capabilities are accepted after upgrade while
	// remaining preset-only and Owner-reserved capabilities stay refused.
	newRole := uuid.New()
	if _, err := app.Exec(ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
VALUES ($1, 'Delegated operator', 1, $2, clock_timestamp(), $2, clock_timestamp())`, newRole, owner); err != nil {
		t.Fatalf("seed upgraded role: %v", err)
	}
	for _, capability := range newlyDelegated {
		if _, err := app.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, newRole, string(capability)); err != nil {
			t.Fatalf("upgraded CHECK refused newly grantable %s: %v", capability, err)
		}
	}
	for _, capability := range append(authz.PresetOnly().Values(), authz.OwnerReserved().Values()...) {
		var pgErr *pgconn.PgError
		_, err := app.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, newRole, string(capability))
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "custom_role_capabilities_capability_check" {
			t.Fatalf("upgraded CHECK accepted non-grantable %s: %v", capability, err)
		}
	}

	// audit_events_custom_role_check must match the same grantable vocabulary.
	if _, err := app.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data)
VALUES ('access.role.created', $1, $2, clock_timestamp(), '{"schemaVersion":1,"revision":1,"added":["device-secrets.reveal","device.commands.cancel","diagnostics.manage","fleet.read","scripts.manage","scripts.run","software.manage"],"removed":[]}'::jsonb)`, owner, newRole); err != nil {
		t.Fatalf("upgraded audit_events_custom_role_check refused newly grantable capabilities: %v", err)
	}
	var pgErr *pgconn.PgError
	_, err := app.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data)
VALUES ('access.role.created', $1, $2, clock_timestamp(), '{"schemaVersion":1,"revision":1,"added":["access.mutate"],"removed":[]}'::jsonb)`, owner, uuid.New())
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "audit_events_custom_role_check" {
		t.Fatalf("upgraded audit_events_custom_role_check accepted non-grantable access.mutate: %v", err)
	}
}
