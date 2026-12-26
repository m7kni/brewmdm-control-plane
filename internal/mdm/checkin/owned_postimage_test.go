package checkin

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

func TestOwnedRTSPostimagesRejectSchemaValidRewrite(t *testing.T) {
	for _, which := range []string{"audit-data", "consumed-body"} {
		t.Run(which, func(t *testing.T) {
			f := newPolicyFixture(t)
			transport, cert, id := f.device(t, "postimage")
			f.eligible(t, "postimage")
			plan := f.plan(t, id, "postimage", cert, true)
			sql := `CREATE FUNCTION owned_rewrite() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.return-to-service.answered' THEN NEW.data=jsonb_set(NEW.data,'{bootstrapIncluded}','false'); END IF; RETURN NEW; END $$; CREATE TRIGGER owned_rewrite BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION owned_rewrite()`
			if which == "consumed-body" {
				sql = `CREATE FUNCTION owned_rewrite() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.state='consumed' THEN NEW.consumed_body_sha256=sha256('schema-valid-wrong-body'::bytea); END IF; RETURN NEW; END $$; CREATE TRIGGER owned_rewrite BEFORE UPDATE ON mdm_return_to_service_plans FOR EACH ROW EXECUTE FUNCTION owned_rewrite()`
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, sql); err != nil {
				t.Fatal(err)
			}
			// Actual application-role storage-shape control: native producers plus
			// immediate constraint validation accept this rewritten non-default field.
			// This transaction is ALWAYS rolled back; no raw-tx output grant is claimed.
			tx, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			if which == "audit-data" {
				data, _ := json.Marshal(map[string]any{"schemaVersion": 1, "actorKind": "mdm-enrolment", "planId": plan.String(), "enabled": true, "reason": "consumed", "bootstrapIncluded": true, "fullEraseFallback": false})
				row, e := mdmdb.New(tx).InsertMDMReturnToServiceAudit(f.ctx, mdmdb.InsertMDMReturnToServiceAuditParams{EventType: "mdm.return-to-service.answered", EnrolmentID: pgconv.UUID(id), Data: data})
				if e != nil {
					_ = tx.Rollback(f.ctx)
					t.Fatal(e)
				}
				var rewritten bool
				if e = tx.QueryRow(f.ctx, `SELECT data->'bootstrapIncluded'='false'::jsonb FROM audit_events WHERE id=$1`, row.ID).Scan(&rewritten); e != nil || !rewritten {
					_ = tx.Rollback(f.ctx)
					t.Fatal("audit adversary did not rewrite actual producer", e)
				}
			} else {
				signer := sha256.Sum256(cert.Raw)
				body := sha256.Sum256([]byte("declared-native-body"))
				if _, e := mdmdb.New(tx).ConsumeMDMReturnToServicePlan(f.ctx, mdmdb.ConsumeMDMReturnToServicePlanParams{PlanID: pgconv.UUID(plan), EnrolmentID: pgconv.UUID(id), DeviceChannelID: "postimage", CertificateSha256: signer[:], CertificateDer: cert.Raw, BodySha256: body[:]}); e != nil {
					_ = tx.Rollback(f.ctx)
					t.Fatal(e)
				}
				var rewritten bool
				if e := tx.QueryRow(f.ctx, `SELECT consumed_body_sha256<>$2 FROM mdm_return_to_service_plans WHERE id=$1`, plan, body[:]).Scan(&rewritten); e != nil || !rewritten {
					_ = tx.Rollback(f.ctx)
					t.Fatal("plan adversary did not rewrite actual producer", e)
				}
			}
			if _, err = tx.Exec(f.ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
				_ = tx.Rollback(f.ctx)
				t.Fatalf("adversary failed schema shape, not owner postimage: %v", err)
			}
			if err = tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			before := f.snapshot(t, plan)
			requirePolicyEmpty(t, runSignedCheckin(f.ctx, transport, rtsRequest("postimage")), 400)
			if !bytes.Equal(before, f.snapshot(t, plan)) {
				t.Fatal("rejected non-default rewrite left consume/delete/audit state")
			}
			table := "audit_events"
			if which == "consumed-body" {
				table = "mdm_return_to_service_plans"
			}
			if _, err = f.h.MigrationPool().Exec(f.ctx, "DROP TRIGGER owned_rewrite ON "+table); err != nil {
				t.Fatal(err)
			}
			requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("postimage")), true)
		})
	}
}

func TestOwnedAuthenticateVoidManyUsesPerIDOutcomes(t *testing.T) {
	f := newPolicyFixture(t)
	transport, cert, device := f.device(t, "void-many")
	token := raceToken(t, "void-many", "user-before-void")
	token.UserID = "void-user"
	token.UserShortName = "void-user"
	requireSignedStatus(f.ctx, t, transport, token, 200)
	var user uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id='void-many:void-user'`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	first := f.plan(t, device, "void-many", cert, true)
	second := f.plan(t, user, "void-many", cert, true)
	replacement, _ := issuedSuccessorTransport(t, f.h, f.server, cert)
	requireSignedStatus(f.ctx, t, replacement, raceAuthenticate("void-many"), 200)
	var plans, audits int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_return_to_service_plans WHERE id=ANY($1::uuid[]) AND state='voided' AND terminal_at IS NOT NULL AND isfinite(terminal_at) AND NOT EXISTS(SELECT 1 FROM mdm_return_to_service_wifi WHERE plan_id=mdm_return_to_service_plans.id)),(SELECT count(*) FROM audit_events a JOIN mdm_return_to_service_plans p ON p.id=(a.data->>'planId')::uuid WHERE p.id=ANY($1::uuid[]) AND a.event_type='mdm.return-to-service.voided' AND a.subject_id=p.enrolment_id AND a.actor_user_id IS NULL AND a.actor_device_id IS NULL)`, []uuid.UUID{first, second}).Scan(&plans, &audits); err != nil || plans != 2 || audits != 2 {
		t.Fatalf("many producer ID/stamp/audit bindings: plans=%d audits=%d err=%v", plans, audits, err)
	}
}

func TestOwnedRTSKnownOwnDemotionSelectsRetainedRivalWithoutFallback(t *testing.T) {
	f := newPolicyFixture(t)
	transport, cert, id := f.device(t, "demotion")
	f.eligible(t, "demotion")
	own := f.plan(t, id, "demotion", cert, true)
	rival := uuid.New()
	// Exact native ordering initially prefers approved. After own consumption,
	// this later terminal approval wins; it has NO secrets/options to fall back to.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET approved_at=clock_timestamp()-interval '10 seconds' WHERE id=$1`, own); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_return_to_service_plans(id,enrolment_id,device_channel_id,approved_certificate_sha256,approved_by,approved_session_id,approved_at,expires_at,state,terminal_at) SELECT $2,enrolment_id,device_channel_id,approved_certificate_sha256,approved_by,approved_session_id,clock_timestamp()-interval '1 second',expires_at,'voided',clock_timestamp() FROM mdm_return_to_service_plans WHERE id=$1`, own, rival); err != nil {
		t.Fatal(err)
	}
	var before []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT to_jsonb(p) FROM mdm_return_to_service_plans p WHERE id=$1`, rival).Scan(&before); err != nil {
		t.Fatal(err)
	}
	response := requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("demotion")), true)
	fields := response["ReturnToService"].(map[string]any)
	if !bytes.Equal(fields["WiFiProfileData"].([]byte), wifiCanary) || !bytes.Equal(fields["BootstrapToken"].([]byte), bootstrapCanary) {
		t.Fatal("response fell back to retained rival instead of own approval")
	}
	var selected uuid.UUID
	var actual []byte
	var consumed, deleted bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT id FROM mdm_return_to_service_plans WHERE enrolment_id=$1 ORDER BY (state='approved') DESC,approved_at DESC,id DESC LIMIT 1),(SELECT to_jsonb(p) FROM mdm_return_to_service_plans p WHERE id=$2),(SELECT state='consumed' FROM mdm_return_to_service_plans WHERE id=$3),NOT EXISTS(SELECT 1 FROM mdm_return_to_service_wifi WHERE plan_id=$3)`, id, rival, own).Scan(&selected, &actual, &consumed, &deleted); err != nil {
		t.Fatal(err)
	}
	if selected != rival || !bytes.Equal(actual, before) || !consumed || !deleted {
		t.Fatal("known own postimage/whole-choice projection was not committed exactly")
	}
	f.scanPolicyOutputs(t)
}
