//go:build !no_testdb

package command_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// A committed new failure must invalidate an earlier real no-op examination,
// even when the queue's application clock is behind the database clock. This
// crosses the actual queue, ingestion, custody observer and alarm outbox paths.
func TestScheduledAlarmOrderingAcrossApplicationAndDatabaseClocks(t *testing.T) {
	t.Parallel()
	for _, outcome := range []string{"error", "unknown_ingestion", "unknown_observer", "confirmation"} {
		t.Run(outcome, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			source, err := dbschema.Source()
			if err != nil {
				t.Fatal(err)
			}
			h := testdb.StartWithSchema(t, source)
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
					t.Fatal(err)
				}
			}
			var instance string
			if err = h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
				t.Fatal(err)
			}
			wrapping, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, 32)})
			if err != nil {
				t.Fatal(err)
			}
			manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), wrapping, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if err = manager.Prepare(ctx); err != nil {
				t.Fatal(err)
			}
			keys, err := filevault.NewEscrowKeyService(manager)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			// Use the production audited first-epoch path with a freshly signed-in Owner.
			owner, session := uuid.New(), uuid.New()
			if _, err = rolefixture.Create(ctx, tx, rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, owner); err != nil {
				t.Fatal(err)
			}
			testdb.SignIn(ctx, t, tx, session)
			prepared, err := keys.PrepareFirst(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if installed, err := keys.InstallFirst(ctx, tx, prepared, owner, session); err != nil || !installed {
				t.Fatalf("audited first epoch installed=%t err=%v", installed, err)
			}
			key := prepared.Certificate()
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(key.DER)
			if err != nil {
				t.Fatal(err)
			}
			ingestor, err := filevault.NewIngestService(manager, true)
			if err != nil {
				t.Fatal(err)
			}
			materialiser, err := rotation.NewMaterialiser(manager, true)
			if err != nil {
				t.Fatal(err)
			}
			queue := mdmcommand.NewPostgresQueue(h.ApplicationPool()).WithFileVaultIngestor(ingestor).WithSecretMaterialiser(mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{rotation.RequestType: materialiser}})
			enrolment := uuid.New()
			device := "alarm-clock-" + enrolment.String()
			exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,apple_silicon,serial_number,authentication_generation) VALUES($1,'macos','Mac','macOS','27.0',true,'SERIAL',$2)`, device, uuid.New())
			exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, enrolment, device)
			exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment)
			policy := func(identifier string) uuid.UUID {
				t.Helper()
				profile, assignment, document, revision := uuid.New(), uuid.New(), uuid.New(), uuid.New()
				raw := []byte("synthetic FileVault profile " + profile.String())
				digest := sha256.Sum256(raw)
				exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$3,'FileVault',$4,$5,ARRAY['com.apple.security.FDERecoveryKeyEscrow'],'editor_filevault')`, profile, identifier, uuid.New(), raw, digest[:])
				exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,$3,$4,$4,true,'imperative','imperative','imperative_below_product_floor',$5,1,'effective')`, assignment, enrolment, identifier, profile, make([]byte, 32))
				exec(`INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,$4,$5,$6,'filevault')`, document, enrolment, assignment, identifier, uuid.New(), uuid.New())
				exec(`INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload,editor_kind) VALUES($1,$2,$3,'{"mode":"escrow_only","location":"IT"}','filevault')`, revision, document, profile)
				exec(`UPDATE mdm_profile_documents SET current_revision_id=$2 WHERE id=$1`, document, revision)
				return document
			}
			document := policy("com.example.filevault.current")
			answer := func(command, status string, values map[string]any) {
				t.Helper()
				body := map[string]any{"CommandUUID": command, "Status": status, "UDID": device}
				for k, v := range values {
					body[k] = v
				}
				raw, err := plist.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{CommandUUID: command, Status: status, Raw: raw}); err != nil {
					t.Fatal(err)
				}
			}
			securityInfo := func(prk string) {
				t.Helper()
				id := uuid.NewString()
				raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": "SecurityInfo"}})
				if err != nil {
					t.Fatal(err)
				}
				if err = queue.Enqueue(ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: enrolment, UUID: id, RequestType: "SecurityInfo", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
				if reply, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != id {
					t.Fatalf("SecurityInfo delivery=%+v err=%v", reply, err)
				}
				answer(id, "Acknowledged", map[string]any{"SecurityInfo": map[string]any{"FDE_Enabled": true, "FDE_HasPersonalRecoveryKey": true, "FDE_PersonalRecoveryKeyDeviceKey": "SERIAL", "FDE_PersonalRecoveryKeyCMS": mdmcommand.SyntheticFileVaultCMSForTest(t, cert, []byte(prk))}})
			}
			const oldPRK = "QX7K-M2PD-9VTR-L4WC-H8NB-J3FS"
			securityInfo(oldPRK)
			securityInfo(oldPRK)
			exec(`UPDATE mdm_filevault_prk_escrow SET accepted_at=accepted_at-interval '2 months' WHERE device_channel_id=$1 AND state='current'`, device)
			exec(`INSERT INTO mdm_filevault_rotation_schedules(document_id,interval_months,set_by_user_id,set_at) VALUES($1,1,$2,clock_timestamp())`, document, owner)
			if result, err := rotation.SweepSchedule(ctx, h.ApplicationPool(), true); err != nil || result != (rotation.SweepResult{Scheduled: 1}) {
				t.Fatalf("initial sweep=%+v err=%v", result, err)
			}
			var rotationID uuid.UUID
			var command string
			if err = h.ApplicationPool().QueryRow(ctx, `SELECT r.id,c.command_uuid FROM mdm_filevault_rotations r JOIN mdm_commands c ON c.id=r.command_id WHERE r.device_channel_id=$1`, device).Scan(&rotationID, &command); err != nil {
				t.Fatal(err)
			}
			if reply, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != command {
				t.Fatalf("rotation delivery=%+v err=%v", reply, err)
			}
			var appTime time.Time
			if err = h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()-interval '1 minute'`).Scan(&appTime); err != nil {
				t.Fatal(err)
			}
			mdmcommand.SetQueueClockForTest(queue, func() time.Time { return appTime })
			if outcome == "confirmation" {
				answer(command, "Acknowledged", map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": mdmcommand.SyntheticFileVaultCMSForTest(t, cert, []byte("Z5RG-T1YH-6KQM-W9DA-P2XE-C7LU"))}})
				var state string
				if err = h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_filevault_rotations WHERE id=$1`, rotationID).Scan(&state); err != nil || state != "awaiting_confirmation" {
					t.Fatalf("before confirmation state=%s err=%v", state, err)
				}
			}
			// A retained withdrawn document is overdue in the cheap join but
			// owes no authoritative alarm. Obtain a real no-op examination.
			exec(`UPDATE mdm_profile_assignments SET desired_present=false,desired_profile_id=NULL WHERE enrolment_id=$1`, enrolment)
			exec(`UPDATE mdm_filevault_rotation_schedules SET set_at=clock_timestamp()-interval '2 months' WHERE document_id=$1`, document)
			if result, err := rotation.SweepSchedule(ctx, h.ApplicationPool(), true); err != nil || result != (rotation.SweepResult{}) {
				t.Fatalf("no-op examination=%+v err=%v", result, err)
			}
			var examined time.Time
			if err = h.ApplicationPool().QueryRow(ctx, `SELECT examined_at FROM mdm_filevault_rotation_sweep_marks WHERE device_channel_id=$1 AND sweep='alarm'`, device).Scan(&examined); err != nil {
				t.Fatal(err)
			}
			// Restore the effective schedule with a fresh grace period before
			// the new outcome. Only its failure, not overdue age, owes an alarm.
			exec(`UPDATE mdm_profile_assignments SET desired_present=true,desired_profile_id=effective_profile_id WHERE enrolment_id=$1`, enrolment)
			exec(`UPDATE mdm_filevault_rotation_schedules SET set_at=clock_timestamp() WHERE document_id=$1`, document)
			verdict, err := filevault.ReadVerdict(ctx, h.ApplicationPool(), device, time.Now().UTC())
			if err != nil || verdict.RotationIntervalMonths == nil || verdict.RotationOverdue {
				t.Fatalf("restored schedule verdict=%+v err=%v", verdict, err)
			}
			switch outcome {
			case "error":
				answer(command, "Error", map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain"}}})
			case "unknown_ingestion":
				answer(command, "Acknowledged", map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": []byte{0x30, 0x80, 0, 0}}})
			case "unknown_observer":
				disabled, err := filevault.NewIngestService(manager, false)
				if err != nil {
					t.Fatal(err)
				}
				queue.WithFileVaultIngestor(disabled)
				answer(command, "Acknowledged", nil)
			case "confirmation":
				securityInfo(oldPRK)
			}
			var state string
			var latestOutcome time.Time
			var current bool
			if err = h.ApplicationPool().QueryRow(ctx, `SELECT r.state,GREATEST(r.completed_at,r.acknowledged_at,r.requested_at),p.state='current' FROM mdm_filevault_rotations r JOIN mdm_filevault_prk_escrow p ON p.id=r.from_escrow_id WHERE r.id=$1`, rotationID).Scan(&state, &latestOutcome, &current); err != nil {
				t.Fatal(err)
			}
			want := "failed"
			if outcome == "unknown_ingestion" || outcome == "unknown_observer" {
				want = "unknown_outcome"
			}
			if state != want || !current || !latestOutcome.Before(examined) {
				t.Fatalf("failure fixture state=%s current=%t latest=%s prior mark=%s", state, current, latestOutcome, examined)
			}
			if result, err := rotation.SweepSchedule(ctx, h.ApplicationPool(), true); err != nil || result != (rotation.SweepResult{Alarms: 1}) {
				t.Fatalf("first sweep after new %s with application outcome behind DB mark=%+v err=%v; want one alarm", outcome, result, err)
			}
			var facts, outboxed int
			if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE EXISTS(SELECT 1 FROM outbox_events o WHERE o.topic='audit.event-recorded' AND o.payload->>'auditEventId'=a.id::text)) FROM audit_events a WHERE a.event_type='mdm.filevault.rotation-alarm' AND a.subject_id=$1 AND a.data->>'reason'='failed'`, filevault.AuditSubject(device)).Scan(&facts, &outboxed); err != nil || facts != 1 || outboxed != 1 {
				t.Fatalf("alarm facts=%d outboxed=%d err=%v", facts, outboxed, err)
			}
			if result, err := rotation.SweepSchedule(ctx, h.ApplicationPool(), true); err != nil || result != (rotation.SweepResult{}) {
				t.Fatalf("repeat sweep=%+v err=%v", result, err)
			}
		})
	}
}
