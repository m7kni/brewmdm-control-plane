package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	waitingFeaturesStep        = "303"
	waitingFeaturesPredecessor = "d149e4ba168474615094e91536dbb36e65b137080e31fc4a638ac709261e2c05"
)

// upgradeToWaitingFeatures seeds the schema before step 303, applies the step
// and checks that the upgraded catalogue matches a fresh one.
func upgradeToWaitingFeatures(t *testing.T, seed func(*testdb.Harness)) *testdb.Harness {
	t.Helper()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == waitingFeaturesStep })
	if index < 1 || current.Steps[index].FromDigest != waitingFeaturesPredecessor {
		t.Fatalf("missing transition %s", waitingFeaturesStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	seed(h)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	return h
}

func sqlState(t *testing.T, err error) string {
	t.Helper()
	var failure *pgconn.PgError
	if errors.As(err, &failure) {
		return failure.Code
	}
	if err != nil {
		t.Fatal(err)
	}
	return ""
}

// The step keeps old apply receipts, admits a person's receipt and the two
// console audit shapes (#4668), the new portable kinds (#4672, #4673), and lets
// one credential use save several settings (#4672).
func TestWaitingFeaturesFleetApplyMigration(t *testing.T) {
	const (
		receipt = `INSERT INTO fleet_config_apply_receipts(id,idempotency_digest,request_digest,token_id,token_scope,session_id,minted_by_user_id,instance_id,source_revision,plan_digest,bundle_digest,observed_state_digest,applied_at,receipt)
 SELECT $1,sha256(convert_to($1::uuid::text,'UTF8')),sha256('a'),$2,$3,$4,$5,instance_id,repeat('a',40),sha256('a'),sha256('a'),sha256('a'),now(),'{}'::bytea FROM brewmdm_instance_identity WHERE singleton`
		setting = `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at,agent_use_id) VALUES($1,'1',1,$2,NULL,now(),$3)`
		audit   = `INSERT INTO audit_events(event_type,actor_user_id,subject_id,data,occurred_at) VALUES($1,$2,gen_random_uuid(),$3::jsonb,clock_timestamp())`
		bind    = `INSERT INTO fleet_config_resource_keys(resource_key,resource_class,resource_id,receipt_id) VALUES($1,$2,gen_random_uuid(),$3)`
		record  = `INSERT INTO fleet_config_apply_mutations(receipt_id,ordinal,resource_key,kind,action,resource_id,resulting_revision,after_sha256) VALUES($1,$2,'fixture',$3,'create',gen_random_uuid(),1,sha256('after'))`
	)
	actor, token, before, use := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	// Stands in for the parents of a receipt and a credential use.
	replica := func(h *testdb.Harness, statement string, args ...any) error {
		return pgx.BeginFunc(t.Context(), h.AdminPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `SET LOCAL session_replication_role = replica`); err != nil {
				return err
			}
			_, err := tx.Exec(t.Context(), statement, args...)
			return err
		})
	}
	h := upgradeToWaitingFeatures(t, func(h *testdb.Harness) {
		ctx := t.Context()
		mustExec(ctx, t, h.MigrationPool(), `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
		mustExec(ctx, t, h.MigrationPool(), `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'fixture',sha256('fixture'),$2,now(),now()+interval '1 hour')`, token, actor)
		mustExec(ctx, t, h.MigrationPool(), `INSERT INTO fleet_config_apply_receipts(id,idempotency_digest,request_digest,token_id,token_scope,minted_by_user_id,instance_id,source_revision,plan_digest,bundle_digest,observed_state_digest,applied_at,receipt)
 SELECT $1,sha256('old'),sha256('a'),$2,'fleet-config:apply',$3,instance_id,repeat('a',40),sha256('a'),sha256('a'),sha256('a'),now(),'{}'::bytea FROM brewmdm_instance_identity WHERE singleton`, before, token, actor)
		if err := replica(h, setting, "fixture.one", actor, use); err != nil {
			t.Fatal(err)
		}
		if got := sqlState(t, replica(h, setting, "fixture.two", actor, use)); got != "23505" {
			t.Fatalf("a second setting for one use before the step: %q", got)
		}
	})
	ctx := t.Context()
	app := h.ApplicationPool()
	code := func(name, want, sql string, args ...any) {
		t.Helper()
		_, err := app.Exec(ctx, sql, args...)
		if got := sqlState(t, err); got != want {
			t.Fatalf("%s: code %q, want %q: %v", name, got, want, err)
		}
	}
	var kept int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM fleet_config_apply_receipts WHERE id=$1 AND token_id=$2 AND session_id IS NULL`, before, token).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("old receipt kept=%d: %v", kept, err)
	}
	if err := replica(h, setting, "fixture.two", actor, use); err != nil {
		t.Fatalf("a second setting for one use: %v", err)
	}

	person := uuid.New()
	code("a person's receipt", "", receipt, person, nil, nil, uuid.New(), actor)
	code("a token receipt, as the code before the step writes it", "", receipt, uuid.New(), token, "fleet-config:apply", nil, actor)
	code("an agent receipt", "", receipt, uuid.New(), token, "agent:operations", nil, actor)
	code("a receipt with no actor", "23514", receipt, uuid.New(), nil, nil, nil, actor)
	code("a receipt with two actors", "23514", receipt, uuid.New(), token, "fleet-config:apply", uuid.New(), actor)
	code("a token with no scope", "23514", receipt, uuid.New(), token, nil, nil, actor)
	code("an unknown scope", "23514", receipt, uuid.New(), token, "other", nil, actor)

	var digestCheck int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='public.fleet_config_git_refresh'::regclass AND pg_get_constraintdef(oid) LIKE '%octet_length(bundle_digest) = 32%'`).Scan(&digestCheck); err != nil || digestCheck != 1 {
		t.Fatalf("bundle digest check=%d: %v", digestCheck, err)
	}

	for _, class := range []string{"setting", "platform_default", "package_assignment", "app_store_assignment", "group"} {
		code("key of class "+class, "", bind, "fixture-"+strings.ReplaceAll(class, "_", "-"), class, person)
	}
	code("unknown class", "23514", bind, "fixture-other", "other", person)
	for n, kind := range []string{"Setting", "PlatformDefault", "PackageAssignment", "AppStoreAssignment", "StaticGroup"} {
		code("change of kind "+kind, "", record, person, n+1, kind)
	}
	code("unknown kind", "23514", record, person, 9, "Other")

	const id = "00000009-0000-4000-8000-000000000009"
	data := func(kind, actorFields string) string {
		return `{"schemaVersion":1,"receiptId":"` + id + `","kind":"` + kind + `","key":"example","action":"update",` + actorFields + `}`
	}
	reviewed := `,"sourceRevision":"` + strings.Repeat("b", 40) + `","planDigest":"` + strings.Repeat("a", 64) + `"`
	user := `"actorKind":"user","sessionId":"` + id + `"`
	agent := `"actorKind":"api-token","tokenId":"` + id + `","tokenScope":"agent:operations"`
	applyToken := `"actorKind":"api-token","tokenId":"` + id + `","tokenScope":"fleet-config:apply"`
	const applied = "fleet-config.resource.applied"
	for _, kind := range []string{"DynamicGroup", "Setting", "PlatformDefault", "PackageAssignment", "AppStoreAssignment"} {
		code("a person, "+kind, "", audit, applied, actor, data(kind, user+reviewed))
		code("an apply token, "+kind, "", audit, applied, actor, data(kind, applyToken))
	}
	code("an agent credential", "", audit, applied, actor, data("DynamicGroup", agent+reviewed))
	code("a person without a session", "23514", audit, applied, actor, data("DynamicGroup", `"actorKind":"user"`+reviewed))
	code("a person without the reviewed plan", "23514", audit, applied, actor, data("DynamicGroup", user))
	code("a person and a token", "23514", audit, applied, actor, data("DynamicGroup", user+`,"tokenId":"`+id+`"`+reviewed))
	code("an agent without the reviewed plan", "23514", audit, applied, actor, data("DynamicGroup", agent))
	code("an apply token with a plan", "23514", audit, applied, actor, data("DynamicGroup", applyToken+reviewed))
	code("no person", "23514", audit, applied, nil, data("DynamicGroup", user+reviewed))
	code("unknown audit kind", "23514", audit, applied, actor, data("Other", user+reviewed))
	code("a policy activation by a person", "", audit, "policy.activated", actor, `{}`)
	code("a policy activation by nobody", "23514", audit, "policy.activated", nil, `{}`)
}

// The step admits the refusal of an enrolment key that an active endpoint holds
// (m7kni/brewmdm-linux-agent#61) and keeps the other anomaly classes.
func TestWaitingFeaturesEnrolmentKeyHeldMigration(t *testing.T) {
	const record = `INSERT INTO audit_events(event_type,subject_id,data,occurred_at) VALUES('device.authentication.anomaly',$1,$2::jsonb,clock_timestamp())`
	device := uuid.New()
	data := func(class, ceremony, expected, observed, disposition string) string {
		id := uuid.NewString()
		return `{"schemaVersion":1,"anomalyClass":"` + class + `","ceremony":"` + ceremony + `","expected":"` + expected + `","observed":"` + observed +
			`","disposition":"` + disposition + `","deviceId":"` + device.String() + `","keyId":"` + id + `","challengeId":"` + id + `","operationId":null}`
	}
	held := func(disposition string) string {
		return data("enrolment-key-held-by-active-endpoint", "device-enrolment", "key-not-held-by-active-endpoint", "key-held-by-active-endpoint", disposition)
	}
	old := data("session-proof-verification-failed", "device-session", "proof-valid", "proof-invalid", "refused")
	h := upgradeToWaitingFeatures(t, func(h *testdb.Harness) {
		mustExec(t.Context(), t, h.ApplicationPool(), record, device, old)
		_, err := h.ApplicationPool().Exec(t.Context(), record, device, held("refused"))
		if got := sqlState(t, err); got != "23514" {
			t.Fatalf("a held key before the step: %q %v", got, err)
		}
	})
	code := func(name, want, payload string) {
		t.Helper()
		_, err := h.ApplicationPool().Exec(t.Context(), record, device, payload)
		if got := sqlState(t, err); got != want {
			t.Fatalf("%s: code %q, want %q: %v", name, got, want, err)
		}
	}
	code("held key", "", held("refused"))
	code("held key tolerated", "23514", held("tolerated"))
	code("another anomaly in the enrolment ceremony", "23514", data("session-proof-verification-failed", "device-enrolment", "proof-valid", "proof-invalid", "refused"))
	code("an anomaly the old check admits", "", old)
	var kept, index int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT (SELECT count(*) FROM audit_events WHERE event_type='device.authentication.anomaly'),
 (SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname='device_keys_fingerprint_idx')`).Scan(&kept, &index); err != nil || kept != 3 || index != 1 {
		t.Fatalf("rows=%d index=%d: %v", kept, index, err)
	}
}

// A retired package catalogue entry no longer holds its identifiers; two live
// entries still cannot share one.
func TestWaitingFeaturesCatalogueIdentifiersMigration(t *testing.T) {
	const insert = `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,delivery_route,created_by_user_id,created_at,retired_at)
 VALUES(gen_random_uuid(),'Editor',$1,'EXAMPLE001',$2,'CFBundleShortVersionString','command',$3,now(),$4)`
	actor, retired := uuid.New(), time.Now()
	h := upgradeToWaitingFeatures(t, func(h *testdb.Harness) {
		mustExec(t.Context(), t, h.MigrationPool(), `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
		mustExec(t.Context(), t, h.MigrationPool(), insert, "com.example.editor", "com.example.editor", actor, retired)
		_, err := h.MigrationPool().Exec(t.Context(), insert, "com.example.editor", "com.example.other", actor, nil)
		if got := sqlState(t, err); got != "23505" {
			t.Fatalf("a retired identifier before the step: %q %v", got, err)
		}
	})
	code := func(name, want, installer, bundle string, retiredAt any) {
		t.Helper()
		_, err := h.MigrationPool().Exec(t.Context(), insert, installer, bundle, actor, retiredAt)
		if got := sqlState(t, err); got != want {
			t.Fatalf("%s: code %q, want %q: %v", name, got, want, err)
		}
	}
	code("a new entry over a retired one", "", "com.example.editor", "com.example.editor", nil)
	code("a second live installer identifier", "23505", "com.example.editor", "com.example.new", nil)
	code("a second live bundle identifier", "23505", "com.example.new", "com.example.editor", nil)
	code("another retired entry", "", "com.example.editor", "com.example.editor", retired)
}
