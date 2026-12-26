package audit_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestSCIMConstructorsRefuseInvalidIdentitiesAndRoles(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	for name, build := range map[string]func() (audit.Entry, error){
		"rotated nil actor":      func() (audit.Entry, error) { return audit.NewSCIMCredentialRotated(uuid.Nil, id) },
		"rotated nil credential": func() (audit.Entry, error) { return audit.NewSCIMCredentialRotated(id, uuid.Nil) },
		"mapping nil actor":      func() (audit.Entry, error) { return audit.NewSCIMGroupMappingSet(uuid.Nil, "admin") },
		"mapping empty role":     func() (audit.Entry, error) { return audit.NewSCIMGroupMappingSet(id, "") },
		"role nil subject":       func() (audit.Entry, error) { return audit.NewSCIMUserRoleChanged(uuid.Nil, id, "admin") },
		"role nil credential":    func() (audit.Entry, error) { return audit.NewSCIMUserRoleChanged(id, uuid.Nil, "admin") },
		"deactivated nil":        func() (audit.Entry, error) { return audit.NewSCIMUserDeactivated(uuid.Nil, id) },
		"deactivated credential": func() (audit.Entry, error) { return audit.NewSCIMUserDeactivated(id, uuid.Nil) },
		"reactivated nil":        func() (audit.Entry, error) { return audit.NewSCIMUserReactivated(uuid.Nil, id) },
		"reactivated credential": func() (audit.Entry, error) { return audit.NewSCIMUserReactivated(id, uuid.Nil) },
	} {
		if entry, err := build(); err == nil || entry != nil {
			t.Errorf("%s: entry=%v err=%v, want refusal", name, entry, err)
		}
	}
}

func TestSCIMAuditRowsAreClosedByTheDatabase(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	pool := harness.ApplicationPool()
	owner, subject, credential, device := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{owner, subject} {
		if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, id); err != nil {
			t.Fatal(err)
		}
	}

	// SCIM mappings belong to the active connection namespace (#1667).
	testdb.SeedActiveOIDCIdentity(ctx, t, harness, owner)
	if _, err := pool.Exec(ctx, `INSERT INTO scim_group_role_mappings (connection_id,external_group_id,role,configured_by_user_id,created_at,updated_at) SELECT id,'fixture-group','auditor',$1,clock_timestamp(),clock_timestamp() FROM oidc_connections WHERE state='active'`, owner); err != nil {
		t.Fatal(err)
	}
	// The typed constructors and the appender admit every shape.
	appender := audit.NewPostgresAppender()
	for name, build := range map[string]func() (audit.Entry, error){
		"rotated":      func() (audit.Entry, error) { return audit.NewSCIMCredentialRotated(owner, credential) },
		"mapping":      func() (audit.Entry, error) { return audit.NewSCIMGroupMappingSet(owner, "auditor") },
		"role-changed": func() (audit.Entry, error) { return audit.NewSCIMUserRoleChanged(subject, credential, "operator") },
		"deactivated":  func() (audit.Entry, error) { return audit.NewSCIMUserDeactivated(subject, credential) },
		"reactivated":  func() (audit.Entry, error) { return audit.NewSCIMUserReactivated(subject, credential) },
	} {
		entry, err := build()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := appender.Append(ctx, tx, entry); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("%s: append: %v", name, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("%s: commit: %v", name, err)
		}
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type LIKE 'scim.%' AND actor_device_id IS NULL`).Scan(&count); err != nil || count != 5 {
		t.Fatalf("scim rows=%d err=%v, want 5", count, err)
	}

	insert := func(eventType string, actor, actorDevice, subjectID any, data string) error {
		_, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,actor_device_id,subject_id,data,occurred_at) VALUES ($1,$2,$3,$4,$5::jsonb,clock_timestamp())`, eventType, actor, actorDevice, subjectID, data)
		return err
	}
	good := `{"scimCredentialId":"` + credential.String() + `"}`
	goodRole := `{"role":"operator","scimCredentialId":"` + credential.String() + `"}`
	// Sanity: the well-formed forms the refusals below vary are admitted.
	if err := insert("scim.user.deactivated", nil, nil, subject, good); err != nil {
		t.Fatalf("well-formed deactivation refused: %v", err)
	}
	if err := insert("scim.user.role-changed", nil, nil, subject, goodRole); err != nil {
		t.Fatalf("well-formed role change refused: %v", err)
	}
	refusals := []struct {
		name        string
		eventType   string
		actor       any
		actorDevice any
		subject     any
		data        string
	}{
		{"device actor", "scim.user.deactivated", nil, device, subject, good},
		{"device actor on rotation", "scim.credential.rotated", owner, device, credential, `{}`},
		{"unknown data key", "scim.user.deactivated", nil, nil, subject, `{"scimCredentialId":"` + credential.String() + `","note":"x"}`},
		{"unknown data key on role change", "scim.user.role-changed", nil, nil, subject, `{"role":"admin","scimCredentialId":"` + credential.String() + `","externalGroupId":"g"}`},
		{"rotation with data", "scim.credential.rotated", owner, nil, credential, `{"x":1}`},
		{"role the subject does not hold", "scim.user.role-changed", nil, nil, subject, `{"role":"admin","scimCredentialId":"` + credential.String() + `"}`},
		{"unknown role", "scim.user.role-changed", nil, nil, subject, `{"role":"root","scimCredentialId":"` + credential.String() + `"}`},
		{"owner role", "scim.user.role-changed", nil, nil, subject, `{"role":"owner","scimCredentialId":"` + credential.String() + `"}`},
		{"unmapped mapping role", "scim.group-mapping.set", owner, nil, nil, `{"role":"owner"}`},
		{"unknown mapping role", "scim.group-mapping.set", owner, nil, nil, `{"role":"root"}`},
		{"non-string role", "scim.group-mapping.set", owner, nil, nil, `{"role":1}`},
		{"malformed credential id", "scim.user.deactivated", nil, nil, subject, `{"scimCredentialId":"not-a-uuid"}`},
		{"upper-case credential id", "scim.user.reactivated", nil, nil, subject, `{"scimCredentialId":"` + upper(credential.String()) + `"}`},
		{"braced credential id", "scim.user.reactivated", nil, nil, subject, `{"scimCredentialId":"{` + credential.String() + `}"}`},
		{"numeric credential id", "scim.user.role-changed", nil, nil, subject, `{"role":"admin","scimCredentialId":7}`},
		{"missing credential id", "scim.user.deactivated", nil, nil, subject, `{}`},
		{"user actor on a SCIM-credential event", "scim.user.deactivated", owner, nil, subject, good},
		{"missing subject", "scim.user.reactivated", nil, nil, nil, good},
		{"mapping with subject", "scim.group-mapping.set", owner, nil, subject, `{"role":"auditor"}`},
		{"mapping without actor", "scim.group-mapping.set", nil, nil, nil, `{"role":"auditor"}`},
		{"rotation without actor", "scim.credential.rotated", nil, nil, credential, `{}`},
		{"non-object data", "scim.user.deactivated", nil, nil, subject, `[]`},
	}
	for _, refusal := range refusals {
		err := insert(refusal.eventType, refusal.actor, refusal.actorDevice, refusal.subject, refusal.data)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Errorf("%s: err=%v, want a CHECK violation", refusal.name, err)
			continue
		}
		switch pgErr.ConstraintName {
		case "audit_events_scim_provisioning_check", "audit_events_scim_role":
		default:
			t.Errorf("%s: refused by %q, want an audit_events CHECK", refusal.name, pgErr.ConstraintName)
		}
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type LIKE 'scim.%'`).Scan(&count); err != nil || count != 7 {
		t.Fatalf("scim rows after refusals=%d err=%v, want 7", count, err)
	}
}

func upper(value string) string {
	out := []byte(value)
	for i, c := range out {
		if c >= 'a' && c <= 'f' {
			out[i] = c - 'a' + 'A'
		}
	}
	return string(out)
}
