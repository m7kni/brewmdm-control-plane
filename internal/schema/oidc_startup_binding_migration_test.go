package schema_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The OIDC startup binding step (#1666) is migration 164, applied to the exact
// schema its predecessor produced. Renumbering the step updates these two
// constants with it.
const (
	oidcStartupBindingMigrationID         = "164"
	oidcStartupBindingSnapshotPredecessor = "8c380733bf27e5b391ca02ebc7b1c1fd351b54491338bc38e470da879824d7aa"
)

// Upgrading a populated predecessor keeps every row, equals a fresh install,
// and installs the binding model: the connection row id is the key, one row
// may be active, the emergency audit shape is closed, and only the emergency
// writer's own transaction may touch the reserved identity.
func TestOIDCStartupBindingMigrationPreservesRowsAndInstallsTheBindingModel(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == oidcStartupBindingMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", oidcStartupBindingMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != oidcStartupBindingSnapshotPredecessor {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, oidcStartupBindingSnapshotPredecessor)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := migration.Exec(ctx, query, args...); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
	}

	owner, backupOwner, admin := uuid.New(), uuid.New(), uuid.New()
	connection, identity, session, attempt, token := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec("INSERT INTO users(id,role,state) VALUES ($1,'owner','active'),($2,'owner','active'),($3,'admin','active')", owner, backupOwner, admin)
	exec(`INSERT INTO oidc_connections (singleton,id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest,state,created_at,updated_at) VALUES (true,$1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',false,1,sha256('c'),'active',clock_timestamp(),clock_timestamp())`, connection)
	exec("INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id,state,created_at) VALUES ($1,$2,'https://issuer.example.test','synthetic-subject',$3,'active',clock_timestamp())", identity, connection, owner)
	exec("INSERT INTO sessions(id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,'general',$3,sha256('s'),sha256('c'),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')", session, owner, identity)
	exec("INSERT INTO oidc_authorization_attempts (id,connection_id,connection_config_revision,connection_config_digest,state_digest,browser_correlation_digest,nonce_nonce,nonce_ciphertext,nonce_tag,code_verifier_nonce,code_verifier_ciphertext,code_verifier_tag,expires_at) VALUES ($1,$2,1,sha256('c'),sha256('state'),sha256('browser'),decode(repeat('01',12),'hex'),decode('02','hex'),decode(repeat('03',16),'hex'),decode(repeat('04',12),'hex'),decode('05','hex'),decode(repeat('06',16),'hex'),clock_timestamp()+interval '10 minutes')", attempt, connection)
	exec("INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES ($1,'token',sha256('t'),$2,clock_timestamp(),clock_timestamp()+interval '1 day')", token, admin)

	// dump renders every seeded table as ordered JSON, minus the columns the
	// step adds, so equality before and after proves rows survive unchanged.
	dump := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for table, drop := range map[string]string{"users": "", "oidc_connections": "trust_digest", "oidc_identities": "", "sessions": "", "oidc_authorization_attempts": "emergency_generation", "api_tokens": ""} {
			var rendered string
			query := "SELECT COALESCE(jsonb_agg(to_jsonb(t) - $1::text ORDER BY id)::text,'') FROM " + table + " AS t"
			if err := migration.QueryRow(ctx, query, drop).Scan(&rendered); err != nil {
				t.Fatalf("dump %s: %v", table, err)
			}
			out[table] = rendered
		}
		return out
	}
	before := dump()
	for table, rendered := range before {
		if rendered == "" {
			t.Fatalf("seeded table %s is empty", table)
		}
	}
	var issuerUnique bool
	if err := migration.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='oidc_connections'::regclass AND conname='oidc_connections_issuer_key')").Scan(&issuerUnique); err != nil || !issuerUnique {
		t.Fatalf("predecessor lacks the global issuer uniqueness this step removes: %v %t", err, issuerUnique)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	after := dump()
	for table, rendered := range before {
		if after[table] != rendered {
			t.Fatalf("seeded rows of %s changed: before %s, after %s", table, rendered, after[table])
		}
	}

	var keyColumns []string
	if err := migration.QueryRow(ctx, "SELECT array_agg(a.attname::text ORDER BY a.attnum) FROM pg_constraint c JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=ANY(c.conkey) WHERE c.conrelid='oidc_connections'::regclass AND c.contype='p'").Scan(&keyColumns); err != nil || !slices.Equal(keyColumns, []string{"id"}) {
		t.Fatalf("oidc_connections primary key = %v (%v), want (id)", keyColumns, err)
	}
	var singletonNullable string
	var connectionState string
	var trustDigest []byte
	if err := migration.QueryRow(ctx, "SELECT (SELECT is_nullable FROM information_schema.columns WHERE table_name='oidc_connections' AND column_name='singleton'), state, trust_digest FROM oidc_connections WHERE id=$1", connection).Scan(&singletonNullable, &connectionState, &trustDigest); err != nil {
		t.Fatal(err)
	}
	if singletonNullable != "NO" || connectionState != "active" || trustDigest != nil {
		t.Fatalf("connection singleton nullable=%s state=%s trust_digest=%v, want NO active NULL", singletonNullable, connectionState, trustDigest)
	}
	var generation *int64
	if err := migration.QueryRow(ctx, "SELECT emergency_generation FROM oidc_authorization_attempts WHERE id=$1", attempt).Scan(&generation); err != nil || generation != nil {
		t.Fatalf("seeded attempt emergency_generation = %v (%v), want NULL", generation, err)
	}

	wantViolation := func(t *testing.T, err error, code, constraint string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code || (constraint != "" && pgErr.ConstraintName != constraint) {
			t.Fatalf("error = %v; want %s %s", err, code, constraint)
		}
	}
	insertConnection := func(id uuid.UUID, state string) error {
		_, err := migration.Exec(ctx, "INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest,state,disabled_at) VALUES ($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'),$2,CASE WHEN $2='disabled' THEN clock_timestamp() END)", id, state)
		return err
	}
	wantViolation(t, insertConnection(uuid.New(), "active"), "23505", "oidc_connections_one_active_idx")
	if err := insertConnection(uuid.New(), "disabled"); err != nil {
		t.Fatalf("a retired connection with the same issuer was refused: %v", err)
	}

	// Closed emergency audit shape.
	insertAudit := func(event string, actor, subject uuid.UUID, data string) error {
		_, err := app.Exec(ctx, "INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES ($1,$2,$3,clock_timestamp(),$4::jsonb)", event, actor, subject, data)
		return err
	}
	if err := insertAudit("oidc.emergency.signed-in", owner, owner, `{"generation": 1}`); err != nil {
		t.Fatalf("well-formed emergency sign-in refused: %v", err)
	}
	wantViolation(t, insertAudit("oidc.emergency.signed-in", owner, backupOwner, `{"generation": 1}`), "23514", "audit_events_oidc_emergency_check")
	wantViolation(t, insertAudit("oidc.emergency.signed-in", owner, owner, `{"generation": 1, "extra": "x"}`), "23514", "audit_events_oidc_emergency_check")

	// The reserved identity: a selector protecting the seeded Owner and its
	// identity, and a reserved subject no ordinary writer may claim.
	exec("INSERT INTO oidc_emergency_selectors (connection_id,subject,claim_name,generation,protected_user_id,protected_identity_id,updated_at) VALUES ($1,'synthetic-reserved-subject','brewmdm_emergency',1,$2,$3,clock_timestamp())", connection, owner, identity)
	newUser := func() uuid.UUID {
		id := uuid.New()
		if _, err := migration.Exec(ctx, "INSERT INTO users(id,role,state) VALUES ($1,'operator','active')", id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	insertReserved := func(ctx context.Context, db interface {
		Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	}, user uuid.UUID) error {
		_, err := db.Exec(ctx, "INSERT INTO oidc_identities (connection_id,issuer,subject,user_id) VALUES ($1,'https://issuer.example.test','synthetic-reserved-subject',$2)", connection, user)
		return err
	}
	ordinary := newUser()
	wantViolation(t, insertReserved(ctx, app, ordinary), "23514", "oidc_emergency_identity_protected")
	// A different subject on the same connection is still ordinary.
	if _, err := app.Exec(ctx, "INSERT INTO oidc_identities (connection_id,issuer,subject,user_id) VALUES ($1,'https://issuer.example.test','synthetic-ordinary-subject',$2)", connection, ordinary); err != nil {
		t.Fatalf("an ordinary identity was refused: %v", err)
	}
	reservedUser := newUser()
	_, err = app.Exec(ctx, "UPDATE users SET role='admin' WHERE id=$1", owner)
	wantViolation(t, err, "23514", "oidc_emergency_identity_protected")
	var role string
	if err := migration.QueryRow(ctx, "SELECT role FROM users WHERE id=$1", owner).Scan(&role); err != nil || role != "owner" {
		t.Fatalf("protected Owner role = %q (%v) after a refused change", role, err)
	}

	asEmergencyWriter := func(statement func(pgx.Tx) error) error {
		tx, err := app.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "SELECT set_config('brewmdm.oidc_emergency_writer','on',true)"); err != nil {
			return err
		}
		if err := statement(tx); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if err := asEmergencyWriter(func(tx pgx.Tx) error { return insertReserved(ctx, tx, reservedUser) }); err != nil {
		t.Fatalf("the emergency writer could not create the reserved identity: %v", err)
	}
	if err := asEmergencyWriter(func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE users SET role='admin' WHERE id=$1", owner)
		return err
	}); err != nil {
		t.Fatalf("the emergency writer could not change the protected Owner: %v", err)
	}
	if err := migration.QueryRow(ctx, "SELECT role FROM users WHERE id=$1", owner).Scan(&role); err != nil || role != "admin" {
		t.Fatalf("protected Owner role = %q (%v) after the emergency writer's change", role, err)
	}
	// The marker is transaction-local: it does not leak to the next statement.
	_, err = app.Exec(ctx, "UPDATE users SET role='operator' WHERE id=$1", owner)
	wantViolation(t, err, "23514", "oidc_emergency_identity_protected")
}
