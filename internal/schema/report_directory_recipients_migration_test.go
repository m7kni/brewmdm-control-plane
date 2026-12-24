package schema_test

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestReportDirectoryRecipientsMigration240PreservesCustody(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "240" })
	if index < 1 || current.Steps[index-1].ID != "239" || current.Steps[index-1].ToDigest != current.Steps[index].FromDigest {
		t.Fatal("directory recipient migration must follow the landed group-rule reference schema")
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, predecessor)
	assertMigrationState(ctx, t, h, predecessor, index)
	pool := h.MigrationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatalf("seed predecessor: %v", err)
		}
	}
	user, connection, identity := uuid.New(), uuid.New(), uuid.New()
	local, verified, retired := uuid.New(), uuid.New(), uuid.New()
	schedule, digest := uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,role,state) VALUES ($1,'operator','active')`, user)
	exec(`INSERT INTO oidc_connections(id,issuer,client_id,client_secret_reference,client_secret_version_locator,
 token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,
 token_endpoint,jwks_uri,config_revision,config_digest,trust_digest)
 VALUES ($1,'https://issuer.example.test','fixture','secret://oidc/fixture','version/1','client_secret_basic',
 'https://console.example.test/callback','https://issuer.example.test/discovery',sha256('discovery'),
 'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',
 1,sha256('config'),sha256('trust'))`, connection)
	exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id)
 VALUES ($1,$2,'https://issuer.example.test','fixture-subject',$3)`, identity, connection, user)
	// Distinct synthetic sealed bytes and keys make any remap or rewrite visible.
	exec(`INSERT INTO user_email_identities(id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,source,oidc_identity_id,disabled_at)
 VALUES ($1,$4,1,sha256('local'),decode(repeat('11',12),'hex'),decode('a1','hex'),decode(repeat('a1',16),'hex'),'active','local',NULL,NULL),
 ($2,$4,1,sha256('verified'),decode(repeat('22',12),'hex'),decode('a2','hex'),decode(repeat('a2',16),'hex'),'verified','oidc',$5,NULL),
 ($3,$4,1,sha256('retired'),decode(repeat('33',12),'hex'),decode('a3','hex'),decode(repeat('a3',16),'hex'),'disabled','oidc',$5,clock_timestamp())`, local, verified, retired, user, identity)
	exec(`INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at,lease_generation,lease_until)
 VALUES ($1,$2,3600,3600,now()+interval '1 hour',now(),now(),1,now()+interval '1 minute')`, schedule, user)
	exec(`INSERT INTO report_schedule_types(schedule_id,report_type) VALUES ($1,'compliance-posture')`, schedule)
	exec(`INSERT INTO report_schedule_recipients(schedule_id,email_identity_id) VALUES ($1,$2),($1,$3),($1,$4)`, schedule, local, verified, retired)
	exec(`INSERT INTO report_schedule_mutation_receipts(idempotency_digest,request_fingerprint,schedule_id,actor_user_id,action,recorded_at)
 VALUES (sha256('request-key'),sha256('request-body'),$1,$2,'create',now())`, schedule, user)
	exec(`INSERT INTO report_digests(id,schedule_id,due_at,generated_at,documents,created_at)
 VALUES ($1,$2,now(),now(),'[{"type":"compliance-posture"}]',now())`, digest, schedule)
	exec(`INSERT INTO report_digest_recipients(report_digest_id,email_identity_id,state,suppressed_at)
 VALUES ($1,$2,'queued',NULL),($1,$3,'queued',NULL),($1,$4,'suppressed',now())`, digest, local, verified, retired)
	exec(`INSERT INTO report_digest_outbox_receipts(report_digest_id,recorded_at) VALUES ($1,now())`, digest)
	exec(`INSERT INTO outbox_events(topic,payload,created_at,available_at)
 VALUES ('report.digest-ready',jsonb_build_object('reportDigestId',$1::uuid),now(),now())`, digest)
	exec(`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
 VALUES ('user.contact.changed',$1,$1,now(),'{"change":"verified"}'),('user.contact.changed',$1,$1,now(),'{"change":"retired"}')`, user)

	type witness struct {
		table string
		count int
	}
	tables := []witness{
		{"oidc_connections", 1}, {"oidc_identities", 1}, {"user_email_identities", 3},
		{"report_schedules", 1}, {"report_schedule_types", 1}, {"report_schedule_recipients", 3},
		{"report_schedule_mutation_receipts", 1}, {"report_digests", 1}, {"report_digest_recipients", 3},
		{"report_digest_outbox_receipts", 1}, {"outbox_events", 1}, {"audit_events", 2},
	}
	capture := func(w witness) string {
		t.Helper()
		var count int
		var rows string
		// The table names above are fixed; aggregate full rows in a stable order.
		err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text), '[]'::jsonb)::text FROM `+w.table+` r`).Scan(&count, &rows)
		if err != nil || count != w.count {
			t.Fatalf("read %s: %d rows, want %d: %v", w.table, count, w.count, err)
		}
		return rows
	}
	before := make([]string, len(tables))
	for i, w := range tables {
		before[i] = capture(w)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	for i, w := range tables {
		if capture(w) != before[i] {
			t.Errorf("migration 240 changed retained rows in %s", w.table)
		}
	}
}
