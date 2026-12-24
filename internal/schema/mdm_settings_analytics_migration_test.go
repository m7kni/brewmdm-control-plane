package schema_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestMDMSettingsAnalyticsMigration271(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "271" })
	target := current
	if index >= 0 && index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	actor, enrolment := uuid.New(), uuid.New()
	seed := func() {
		mustExec(ctx, t, h.MigrationPool(), `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	}
	writes := []struct{ name, sql string }{
		{"receipt", `INSERT INTO mdm_settings_command_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at)
 VALUES(sha256(uuid_send(gen_random_uuid())),$1,sha256(uuid_send(gen_random_uuid())),
 convert_to((jsonb_build_object('enrolmentId',$2::uuid,'commandUuid',gen_random_uuid(),'command','Settings',
 'item',$3::text,'state','queued','requestedAt',now()) || $4::jsonb)::text,'UTF8'),now())`},
		{"audit", `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
 VALUES('mdm.settings-command.requested',$1,$2,now(),jsonb_build_object('schemaVersion',1,'commandUuid',gen_random_uuid(),
 'command','Settings','item',$3::text) || $4::jsonb)`},
	}
	write := func(item, extra string, admit bool) {
		t.Helper()
		for _, w := range writes {
			_, err := h.ApplicationPool().Exec(ctx, w.sql, actor, enrolment, item, extra)
			if !admit {
				requireCheckViolation(t, err)
			} else if err != nil {
				t.Fatalf("Settings %s %s refused: %v", item, w.name, err)
			}
		}
	}
	items := []string{"AppAnalytics", "DiagnosticSubmission"}
	verify := func() {
		t.Helper()
		for _, item := range items {
			write(item, `{}`, true)
			write(item, `{"enabled":true}`, false)
		}
		write("appanalytics", `{}`, false)
		write("SharedDeviceConfiguration", `{}`, true)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	seed()
	verify()
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	if index < 1 || current.Steps[index-1].ID != "270" {
		t.Fatal("missing transition from 270")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	if prior.HexDigest() != "12e6a1d8a0b552e315d311ca4cb43207c0a1a85cfd32d794f991ac895ea3b15f" {
		t.Fatal("wrong Settings predecessor")
	}
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	seed()
	write("Bluetooth", `{}`, true)
	for _, item := range items {
		write(item, `{}`, false)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	var preserved bool
	if err := h.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_settings_command_receipts
 WHERE actor_user_id=$1 AND convert_from(response_json,'UTF8')::jsonb->>'item'='Bluetooth')
 AND EXISTS(SELECT FROM audit_events WHERE actor_user_id=$1 AND data->>'item'='Bluetooth')`, actor).Scan(&preserved); err != nil || !preserved {
		t.Fatalf("existing Settings records not preserved: %v", err)
	}
	verify()
}
