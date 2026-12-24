package schema_test

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAppsBooksGroupCredentialRefsMigration277(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "277" })
	target := current
	if index >= 0 && index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	t.Run("fresh", func(t *testing.T) {
		seedGroupCredentialRefs(t, h).verify(t, h)
	})
	if t.Failed() {
		return
	}
	if index < 1 || current.Steps[index-1].ID != "276" || current.Steps[index].ToDigest != target.HexDigest() {
		t.Fatal("missing group credential references transition from 276 to 277")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	if prior.HexDigest() != "67b54a9bd2b8354d0db1a413b6ae412c5d3eba3f6b31a02b0acc9bf10b4847e9" {
		t.Fatal("wrong predecessor for group credential references")
	}
	t.Run("upgrade276", func(t *testing.T) {
		h.Reset(t)
		fingerprinttest.Apply(ctx, t, h, prior)
		f := seedGroupCredentialRefs(t, h)
		fingerprinttest.Apply(ctx, t, h, target)
		assertMigrationState(ctx, t, h, target, index+1)
		if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
			t.Fatal("fresh and upgraded catalogues differ")
		}
		f.verify(t, h)
	})
}

type groupCredentialRefsFixture struct {
	actor, unit, group, required, optional uuid.UUID
	password, identity, certificate        uuid.UUID
}

func seedGroupCredentialRefs(t *testing.T, h *testdb.Harness) groupCredentialRefsFixture {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	f := groupCredentialRefsFixture{
		actor: uuid.New(), unit: uuid.New(), group: uuid.New(), required: uuid.New(), optional: uuid.New(),
		password: uuid.New(), identity: uuid.New(), certificate: uuid.New(),
	}
	mustExec(ctx, t, app, `INSERT INTO users(id,role) VALUES($1,'owner')`, f.actor)
	mustExec(ctx, t, app, `INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture','{}')`, f.unit)
	mustExec(ctx, t, app, `WITH g AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,'Reference fixture',1,$2,now(),now()) RETURNING id
 ) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,'Reference fixture',sha256('fixture'::bytea),$2,now() FROM g`, f.group, f.actor)
	mustExec(ctx, t, app, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES
 ($1,'asset','com.apple.asset.credential.userpassword','test.example.password'),
 ($2,'asset','com.apple.asset.credential.identity','test.example.identity'),
 ($3,'asset','com.apple.asset.credential.certificate','test.example.certificate')`, f.password, f.identity, f.certificate)
	mustExec(ctx, t, app, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at)
 VALUES($1,$2,'123','STDQ',$3,$4,now())`, f.required, f.unit, f.group, f.actor)
	mustExec(ctx, t, app, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode)
 VALUES($1,$2,'456','STDQ',$3,$4,now(),'optional')`, f.optional, f.unit, f.group, f.actor)
	return f
}

func (f groupCredentialRefsFixture) verify(t *testing.T, h *testdb.Harness) {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	read := func(id uuid.UUID, wantMode, wantRefs string, retired bool) {
		t.Helper()
		var matches bool
		err := app.QueryRow(ctx, `SELECT credential_refs=$2::jsonb AND install_mode=$3 AND (removed_at IS NOT NULL)=$4
 FROM mdm_apps_books_group_assignments WHERE id=$1`, id, wantRefs, wantMode, retired).Scan(&matches)
		if err != nil {
			t.Fatalf("read assignment credential references: SQLSTATE %s", auditSQLState(err))
		}
		if !matches {
			t.Fatalf("assignment references or state differ for mode %s (retired=%t)", wantMode, retired)
		}
	}
	exec := func(name, wantCode, query string, args ...any) {
		t.Helper()
		_, err := app.Exec(ctx, query, args...)
		if got := auditSQLState(err); got != wantCode {
			t.Fatalf("%s: SQLSTATE %q, want %q", name, got, wantCode)
		}
	}
	read(f.required, "required", `{}`, false)
	read(f.optional, "optional", `{}`, false)

	const insert = `INSERT INTO mdm_apps_books_group_assignments
 (id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode,credential_refs)
 VALUES($1,$2,'123','STDQ',$3,$4,now(),'required',$5::jsonb)`
	add := func(name, want string, id uuid.UUID, refs any) {
		t.Helper()
		exec(name, want, insert, id, f.unit, f.group, f.actor, refs)
	}
	const retire = `UPDATE mdm_apps_books_group_assignments SET removed_at=now() WHERE id=$1`
	exec("retire default assignment", "", retire, f.required)
	add("SQL null", "23502", uuid.New(), nil)
	for _, invalid := range []struct{ name, refs string }{
		{"top-level null", `null`},
		{"top-level array", `[]`},
		{"top-level string", `"fixture"`},
		{"unknown kind", `{"other":{}}`},
		{"kind is not an object", `{"password":[{}]}`},
		{"blank identifier", fmt.Sprintf(`{"password":{" \t\n":%q}}`, f.password)},
		{"nested credential fields", `{"password":{"account":{"title":"fixture","value":"fixture"}}}`},
		{"non-string reference", `{"identity":{"authentication":123}}`},
		{"null reference", `{"certificate":{"anchor":null}}`},
		{"non-reference text", `{"password":{"account":"fixture"}}`},
		{"noncanonical UUID", `{"certificate":{"anchor":"ABCDEF00-0000-4000-8000-000000000001"}}`},
		{"zero UUID", `{"password":{"account":"00000000-0000-0000-0000-000000000000"}}`},
	} {
		add(invalid.name, "23514", uuid.New(), invalid.refs)
	}
	refs := fmt.Sprintf(`{"password":{"account":%q,"login":%q},"identity":{"authentication":%q},"certificate":{"anchor":%q}}`,
		f.password, f.password, f.identity, f.certificate)
	first, replacement := uuid.New(), uuid.New()
	add("typed references", "", first, refs)
	read(first, "required", refs, false)
	add("second active row", "23505", replacement, `{}`)
	exec("rewrite references", "42501", `UPDATE mdm_apps_books_group_assignments SET credential_refs='{}' WHERE id=$1`, first)
	exec("rewrite install mode", "42501", `UPDATE mdm_apps_books_group_assignments SET install_mode='optional' WHERE id=$1`, first)
	exec("delete assignment history", "42501", `DELETE FROM mdm_apps_books_group_assignments WHERE id=$1`, first)
	exec("retire typed assignment", "", retire, first)
	add("replace retired assignment", "", replacement, `{}`)
	read(f.required, "required", `{}`, true)
	read(first, "required", refs, true)
	read(replacement, "required", `{}`, false)

	var listenerCannotRead bool
	if err := app.QueryRow(ctx, `SELECT NOT has_column_privilege('brewmdm_mdm_assets',
 'mdm_apps_books_group_assignments','credential_refs','SELECT')`).Scan(&listenerCannotRead); err != nil || !listenerCannotRead {
		t.Fatal("the device asset listener must not read group credential references")
	}
}
