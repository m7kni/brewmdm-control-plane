package schema_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestPostureGraceNoticeMigrationPreservesAccountNoticesAndGrants(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "260" })
	if index < 1 || current.Steps[index-1].ID != "259" {
		t.Fatal("grace notice migration 260 does not follow 259")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	ctx := t.Context()
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)

	app, migration := h.ApplicationPool(), h.MigrationPool()
	actor, device, legacy := uuid.New(), uuid.New(), uuid.New()
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,state) VALUES ($1,'active')`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,platform,homebrew_prefix,created_at)
	 VALUES ($1,'Fixture Mac','test','active',$2,'macos','/opt/homebrew',now())`, device, actor); err != nil {
		t.Fatal(err)
	}
	const originalNotice = `INSERT INTO device_messages(id,target_kind,target_id,target_name,title,body,recipient_count,members_without_agent,created_by_user_id,
	 created_at,expires_at,idempotency_digest,request_fingerprint) VALUES ($1,'device',$2,'Fixture Mac','Fixture notice','Fixture text',1,0,$3,
	 now(),now()+interval '1 hour',sha256(convert_to($1::uuid::text,'UTF8')),sha256('fixture'))`
	if _, err := app.Exec(ctx, originalNotice, legacy, device, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO device_message_recipients(message_id,device_id) VALUES($1,$2)`, legacy, device); err != nil {
		t.Fatal(err)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("forward and clean grace notice catalogue fingerprints differ")
	}
	var author, body string
	var scoped bool
	if err := app.QueryRow(ctx, `SELECT message.author_kind,message.body,recipient.grace_episode_id IS NOT NULL
	 FROM device_messages message JOIN device_message_recipients recipient ON recipient.message_id=message.id
	 WHERE message.id=$1 AND recipient.device_id=$2`, legacy, device).Scan(&author, &body, &scoped); err != nil || author != "account" || body != "Fixture text" || scoped {
		t.Fatalf("legacy app read = %q %q scoped=%v: %v", author, body, scoped, err)
	}
	if _, err := app.Exec(ctx, originalNotice, uuid.New(), device, actor); err != nil {
		t.Fatalf("existing app insert after migration: %v", err)
	}
	if _, err := app.Exec(ctx, originalNotice, uuid.New(), device, nil); auditSQLState(err) != "23514" {
		t.Fatalf("unattributed account notice = %v, want check violation", err)
	}
	if _, err := app.Exec(ctx, `UPDATE device_message_recipients SET grace_policy_revision=2 WHERE message_id=$1 AND device_id=$2`, legacy, device); auditSQLState(err) != "42501" {
		t.Fatalf("app can rewrite recipient scope: %v", err)
	}
	if _, err := app.Exec(ctx, `UPDATE device_messages SET author_kind='posture-grace' WHERE id=$1`, legacy); auditSQLState(err) != "42501" {
		t.Fatalf("app can rewrite notice authorship: %v", err)
	}
}
