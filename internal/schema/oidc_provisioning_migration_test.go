package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The OIDC provisioning step (#1667) is migration 172, applied to the exact
// schema its predecessor produced. Renumbering the step at landing updates
// these two constants with it.
const (
	oidcProvisioningMigrationID         = "172"
	oidcProvisioningSnapshotPredecessor = "c06d7962e9e93e9e0e2aa7902e159e87d900620b411fe87765cb9406d8264808"
)

type provisioningUpgrade struct {
	t       *testing.T
	h       *testdb.Harness
	target  appschema.Source
	applied int
	fresh   []byte
}

func newProvisioningUpgrade(t *testing.T) *provisioningUpgrade {
	t.Helper()
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == oidcProvisioningMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", oidcProvisioningMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != oidcProvisioningSnapshotPredecessor {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, oidcProvisioningSnapshotPredecessor)
	}
	u := &provisioningUpgrade{t: t, h: h, target: current, applied: index + 1}
	if index+1 < len(current.Steps) {
		u.target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(t.Context(), t, u.h, u.target)
	u.fresh = fingerprinttest.CatalogFingerprint(t.Context(), t, u.h)
	u.h.Reset(t)
	fingerprinttest.Apply(t.Context(), t, u.h, fingerprinttest.SnapshotSource(t, current, index))
	return u
}

func (u *provisioningUpgrade) exec(query string, args ...any) {
	u.t.Helper()
	if _, err := u.h.MigrationPool().Exec(u.t.Context(), query, args...); err != nil {
		u.t.Fatalf("%v: %s", err, query)
	}
}

func (u *provisioningUpgrade) count(query string, args ...any) int {
	u.t.Helper()
	var n int
	if err := u.h.MigrationPool().QueryRow(u.t.Context(), query, args...).Scan(&n); err != nil {
		u.t.Fatalf("%v: %s", err, query)
	}
	return n
}

func (u *provisioningUpgrade) upgrade() {
	u.t.Helper()
	fingerprinttest.Apply(u.t.Context(), u.t, u.h, u.target)
	assertMigrationState(u.t.Context(), u.t, u.h, u.target, u.applied)
	if got := fingerprinttest.CatalogFingerprint(u.t.Context(), u.t, u.h); !bytes.Equal(got, u.fresh) {
		u.t.Fatal("upgraded catalog differs from a fresh schema")
	}
}

func (u *provisioningUpgrade) owner() uuid.UUID {
	u.t.Helper()
	owner := uuid.New()
	u.exec("INSERT INTO users(id,role,state) VALUES ($1,'owner','active')", owner)
	return owner
}

func (u *provisioningUpgrade) connection(state string) uuid.UUID {
	u.t.Helper()
	id := uuid.New()
	u.exec("INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest,state,disabled_at) VALUES ($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'),$2,CASE WHEN $2='disabled' THEN clock_timestamp() END)", id, state)
	return id
}

// Before this step an Owner could issue a SCIM bearer and map a group with no
// OIDC connection at all. Those rows belong to no namespace: the bearer is
// retired and kept for attribution, and the mappings and empty groups, which
// never reached a user, are deleted. The upgrade neither fails nor leaves an
// active row outside a namespace.
func TestOIDCProvisioningMigrationRetiresSCIMConfiguredWithoutAConnection(t *testing.T) {
	u := newProvisioningUpgrade(t)
	owner := u.owner()
	active, retired, token := uuid.New(), uuid.New(), uuid.New()
	u.exec("INSERT INTO scim_bearer_credentials(id,token_digest,state,created_at,retired_at) VALUES ($1,sha256('a'),'active',clock_timestamp(),NULL),($2,sha256('r'),'retired','2026-01-01Z','2026-01-02Z')", active, retired)
	// A retired bearer may already attribute a revocation, so it must survive.
	u.exec("INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at,revoked_at,revoked_by_scim_credential_id) VALUES ($1,'token',sha256('t'),$2,'2026-01-01Z','2026-02-01Z','2026-01-01T12:00Z',$3)", token, owner, retired)
	u.exec("INSERT INTO scim_group_role_mappings(external_group_id,role,configured_by_user_id,created_at,updated_at) VALUES ('mapped','admin',$1,clock_timestamp(),clock_timestamp()),('grouped','auditor',$1,clock_timestamp(),clock_timestamp())", owner)
	u.exec("INSERT INTO scim_groups(external_group_id,display_name,created_at,updated_at) VALUES ('grouped','Grouped',clock_timestamp(),clock_timestamp())")

	u.upgrade()

	if u.count("SELECT count(*) FROM scim_bearer_credentials WHERE id=$1 AND state='retired' AND retired_at IS NOT NULL AND connection_id IS NULL", active) != 1 {
		t.Fatal("the active bearer without a namespace was not retired and kept")
	}
	if u.count("SELECT count(*) FROM scim_bearer_credentials WHERE id=$1 AND state='retired' AND retired_at='2026-01-02Z'", retired) != 1 || u.count("SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_by_scim_credential_id=$2", token, retired) != 1 {
		t.Fatal("a retired bearer lost its history")
	}
	if u.count("SELECT (SELECT count(*) FROM scim_group_role_mappings)+(SELECT count(*) FROM scim_groups)") != 0 {
		t.Fatal("a mapping or group without a namespace survived")
	}
	// Nothing active may lack a namespace, from here on.
	wantCheck := func(err error, constraint string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != constraint {
			t.Fatalf("error = %v, want %s", err, constraint)
		}
	}
	_, err := u.h.ApplicationPool().Exec(t.Context(), "INSERT INTO scim_bearer_credentials(id,token_digest,state,created_at) VALUES ($1,sha256('n'),'active',clock_timestamp())", uuid.New())
	wantCheck(err, "scim_bearer_credentials_connection_check")
	_, err = u.h.ApplicationPool().Exec(t.Context(), "UPDATE scim_bearer_credentials SET state='active',retired_at=NULL WHERE id=$1", active)
	wantCheck(err, "scim_bearer_credentials_connection_check")
}

// With a connection, every directory row is bound to its namespace and kept.
// Rows of an installation whose only connection is retired bind to it.
func TestOIDCProvisioningMigrationBindsDirectoryRowsToTheirConnection(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"active", "disabled"} {
		t.Run(state, func(t *testing.T) {
			u := newProvisioningUpgrade(t)
			owner, member := u.owner(), uuid.New()
			connection := u.connection(state)
			bearer, identity, directory := uuid.New(), uuid.New(), uuid.New()
			u.exec("INSERT INTO users(id,role,state) VALUES ($1,'operator','active')", member)
			u.exec("INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test','subject',$3)", identity, connection, member)
			u.exec("INSERT INTO scim_bearer_credentials(id,token_digest,state,created_at) VALUES ($1,sha256('a'),'active',clock_timestamp())", bearer)
			u.exec("INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES ($1,'subject','member',$2,$3,'https://issuer.example.test','subject',true,clock_timestamp(),clock_timestamp())", directory, member, identity)
			u.exec("INSERT INTO scim_group_role_mappings(external_group_id,role,configured_by_user_id,created_at,updated_at) VALUES ('operators','operator',$1,clock_timestamp(),clock_timestamp())", owner)
			u.exec("INSERT INTO scim_groups(external_group_id,display_name,created_at,updated_at) VALUES ('operators','Operators',clock_timestamp(),clock_timestamp())")
			u.exec("INSERT INTO scim_group_memberships(external_group_id,scim_identity_id,created_at) VALUES ('operators',$1,clock_timestamp())", directory)

			u.upgrade()

			for table, want := range map[string]int{"scim_bearer_credentials": 1, "scim_identities": 1, "scim_group_role_mappings": 1, "scim_groups": 1, "scim_group_memberships": 1} {
				if got := u.count("SELECT count(*) FROM "+table+" WHERE connection_id=$1", connection); got != want {
					t.Fatalf("%s rows bound to the connection = %d, want %d", table, got, want)
				}
			}
			if u.count("SELECT count(*) FROM users WHERE id=$1 AND role='operator' AND role_source IS NULL AND removed_at IS NULL", member) != 1 {
				t.Fatal("the upgrade inferred a role source or changed a directory user")
			}
		})
	}
}

// A user removed before the tombstone existed keeps it from its last
// user.removed audit event. A later reinstatement, Disable or SCIM reactivation, leaves none: a tombstone is terminal, so it is never guessed.
func TestOIDCProvisioningMigrationBackfillsTombstonesFromAuditEvents(t *testing.T) {
	u := newProvisioningUpgrade(t)
	owner := u.owner()
	u.connection("active")
	bearer := uuid.New()
	u.exec("INSERT INTO scim_bearer_credentials(id,token_digest,state,created_at) VALUES ($1,sha256('a'),'active',clock_timestamp())", bearer)
	base := time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC)
	user := func(state string, events ...string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		u.exec("INSERT INTO users(id,role,state,disabled_at) VALUES ($1,'operator',$2,CASE WHEN $2='disabled' THEN clock_timestamp() END)", id, state)
		for i, event := range events {
			at := base.Add(time.Duration(i) * time.Hour)
			if event == "scim.user.reactivated" {
				u.exec("INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES ($1,$2,$3,jsonb_build_object('scimCredentialId',$4::uuid::text))", event, id, at, bearer)
				continue
			}
			u.exec("INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES ($1,$2,$3,$4,'{}')", event, owner, id, at)
		}
		return id
	}
	const removed, reinstated, disabled, reactivated = "user.removed", "user.reinstated", "user.disabled", "scim.user.reactivated"
	want := map[uuid.UUID]*time.Time{}
	at := func(hours int) *time.Time { value := base.Add(time.Duration(hours) * time.Hour); return &value }
	want[user("disabled", removed)] = at(0)
	want[user("disabled", removed, reinstated, removed)] = at(2)
	want[user("disabled", removed, reinstated, disabled)] = nil
	want[user("disabled", removed, reactivated, disabled)] = nil
	want[user("active", removed, reinstated)] = nil
	want[user("active", removed)] = nil
	want[user("disabled", disabled)] = nil
	// A Disable after the Remove leaves none, whether or not the user was then re-enabled.
	want[user("disabled", removed, disabled)] = nil
	want[user("active", removed, disabled, reinstated)] = nil
	want[user("disabled")] = nil

	u.upgrade()

	for id, tombstone := range want {
		var got *time.Time
		if err := u.h.MigrationPool().QueryRow(t.Context(), "SELECT removed_at FROM users WHERE id=$1", id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if (got == nil) != (tombstone == nil) || got != nil && !got.Equal(*tombstone) {
			t.Errorf("tombstone of %s = %v, want %v", id, got, tombstone)
		}
	}
}

// The step rebuilds the audit vocabulary constraints on top of every earlier
// fact. An audit stream fact (#1572) is still accepted after the fold, and its
// own closed shape still refuses a subject.
func TestOIDCProvisioningMigrationKeepsAuditStreamVocabulary(t *testing.T) {
	u := newProvisioningUpgrade(t)
	owner := u.owner()
	u.upgrade()

	const shape = `{"schemaVersion":1,"kind":"https","host":"sink.example.test","created":false,"secretReplaced":false}`
	for _, event := range []string{"audit.stream.paused", "audit.stream.resumed", "audit.stream.removed"} {
		if _, err := u.h.ApplicationPool().Exec(t.Context(), "INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES ($1,$2,clock_timestamp(),$3::jsonb)", event, owner, shape); err != nil {
			t.Fatalf("%s refused after the fold: %v", event, err)
		}
	}
	_, err := u.h.ApplicationPool().Exec(t.Context(), "INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES ('audit.stream.paused',$1,$1,clock_timestamp(),$2::jsonb)", owner, shape)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "audit_events_audit_stream_check" {
		t.Fatalf("subject-bearing stream fact error = %v, want audit_events_audit_stream_check", err)
	}
}

// A contact change is a closed audit fact about the signing-in user: what
// happened to the contact, and never an address.
func TestOIDCProvisioningContactAuditShapeIsClosed(t *testing.T) {
	u := newProvisioningUpgrade(t)
	user, other := u.owner(), u.owner()
	u.upgrade()
	insert := func(actor, subject any, data string) error {
		_, err := u.h.ApplicationPool().Exec(t.Context(), "INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES ('user.contact.changed',$1,$2,clock_timestamp(),$3::jsonb)", actor, subject, data)
		return err
	}
	for _, change := range []string{"verified", "retired"} {
		if err := insert(user, user, `{"change":"`+change+`"}`); err != nil {
			t.Fatalf("contact %s: %v", change, err)
		}
	}
	for name, refused := range map[string]error{
		"another subject": insert(user, other, `{"change":"verified"}`),
		"no actor":        insert(nil, user, `{"change":"verified"}`),
		"no data":         insert(user, user, `{}`),
		"unknown change":  insert(user, user, `{"change":"address@example.test"}`),
		"extra field":     insert(user, user, `{"change":"verified","email":"address@example.test"}`),
		"non-string":      insert(user, user, `{"change":true}`),
	} {
		var pgErr *pgconn.PgError
		if !errors.As(refused, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "audit_events_user_contact_check" {
			t.Errorf("%s = %v, want the closed contact check", name, refused)
		}
	}
}
