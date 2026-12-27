package filevault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

// FV r2.1 §5.3: a rejected acknowledgement cannot leave its bound rotation open.
func TestRejectedBoundRotationNeedsPostAckConfirmationBeforeReissue(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	var instance string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), escrowTestCustody{bytes.Repeat([]byte{0x42}, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	keys, err := NewEscrowKeyService(manager)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := keys.EnsureActive(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(cert.DER)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewIngestService(manager, true)
	if err != nil {
		t.Fatal(err)
	}
	device, enrolment, owner := "rejected-bound-rotation", uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,platform,model_family,os_version) VALUES($1,'SERIAL','macos','Mac','27.0')`, device); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','00',1)`, enrolment, device); err != nil {
		t.Fatal(err)
	}
	if _, err := rolefixture.Create(ctx, h.ApplicationPool(), rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	addCommand := func(requestType string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		raw := []byte("issued")
		if requestType == "RotateFileVaultKey" {
			raw = []byte(`<?xml version="1.0"?><dict><key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict></dict>`)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,$4,clock_timestamp()+interval '1 hour')`, id, id.String(), requestType, raw); err != nil {
			t.Fatal(err)
		}
		return id
	}
	ingest := func(id uuid.UUID, requestType string, cms []byte) {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		input := IngestInput{DeviceChannelID: device, EnrolmentID: enrolment, CommandID: id, RequestType: requestType, Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: cms, CMSPresent: true, DeviceKey: "SERIAL"}, ReceivedAt: time.Now().UTC()}
		if err := service.Ingest(ctx, tx, input); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	prk := "ABCD-EFGH-IJKL-MNOP-QRST-UVWX"
	ingest(addCommand("SecurityInfo"), "SecurityInfo", syntheticCMS(t, parsed, []byte(prk)))
	var current uuid.UUID
	var generation int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id,prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, device).Scan(&current, &generation); err != nil {
		t.Fatal(err)
	}
	preAckInfo := addCommand("SecurityInfo")
	rotateCommand, rotation := addCommand("RotateFileVaultKey"), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by) VALUES($1,$2,$3,$4,$5,$6,$7,'in_flight',$8)`, rotation, device, enrolment, current, generation, cert.ID, rotateCommand, owner); err != nil {
		t.Fatal(err)
	}
	ingest(rotateCommand, "RotateFileVaultKey", []byte{0x30, 0x80, 0, 0})
	var rotationState, statusState, reason string
	var ackAt *time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT r.state,r.acknowledged_at,s.state,s.last_rejection_reason FROM mdm_filevault_rotations r JOIN mdm_filevault_status s ON s.device_channel_id=r.device_channel_id WHERE r.id=$1`, rotation).Scan(&rotationState, &ackAt, &statusState, &reason); err != nil {
		t.Fatal(err)
	}
	var rejected, failed, escrowRows int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER(WHERE event_type='mdm.filevault.prk-escrow-rejected' AND data->>'reason'='malformed_cms'), count(*) FILTER(WHERE event_type='mdm.filevault.rotation-failed' AND data->>'rotationId'=$2 AND data->>'failure'='unknown_outcome') FROM audit_events WHERE subject_id=$1`, fileVaultDeviceSubject(device), rotation.String()).Scan(&rejected, &failed); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, device).Scan(&escrowRows); err != nil {
		t.Fatal(err)
	}
	if rotationState != "unknown_outcome" || ackAt == nil || statusState != "rotation_unknown_outcome" || reason != "malformed_cms" || rejected != 1 || failed != 1 || escrowRows != 1 {
		t.Fatalf("rejected bound rotation state=%s acknowledged=%t status=%s reason=%s reject_audit=%d failure_audit=%d escrow=%d", rotationState, ackAt != nil, statusState, reason, rejected, failed, escrowRows)
	}
	ingest(preAckInfo, "SecurityInfo", syntheticCMS(t, parsed, []byte(prk)))
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT r.state,s.state FROM mdm_filevault_rotations r JOIN mdm_filevault_status s ON s.device_channel_id=r.device_channel_id WHERE r.id=$1`, rotation).Scan(&rotationState, &statusState); err != nil {
		t.Fatal(err)
	}
	if rotationState != "unknown_outcome" || statusState != "rotation_unknown_outcome" {
		t.Fatalf("pre-ack confirmation resurrected rejected rotation: rotation=%s status=%s", rotationState, statusState)
	}
	// A later command created after the failed acknowledgement confirms the
	// still-current key, closes uncertainty, and frees the one-open-rotation slot.
	ingest(addCommand("SecurityInfo"), "SecurityInfo", syntheticCMS(t, parsed, []byte(prk)))
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_filevault_rotations WHERE id=$1`, rotation).Scan(&rotationState); err != nil {
		t.Fatal(err)
	}
	if rotationState != "failed" {
		t.Fatalf("post-ack confirmation left rejected rotation %s", rotationState)
	}
	nextCommand, nextRotation := addCommand("RotateFileVaultKey"), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by) VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8)`, nextRotation, device, enrolment, current, generation, cert.ID, nextCommand, owner); err != nil {
		t.Fatalf("new rotation not issuable after post-ack confirmation: %v", err)
	}
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Ingest(ctx, tx, IngestInput{DeviceChannelID: device, EnrolmentID: enrolment, CommandID: nextCommand, RequestType: "RotateFileVaultKey", Status: "Acknowledged", InFlight: true, ReceivedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_filevault_rotations WHERE id=$1`, nextRotation).Scan(&rotationState); err != nil {
		t.Fatal(err)
	}
	if rotationState != "unknown_outcome" {
		t.Fatalf("acknowledged reply without CMS left bound rotation %s", rotationState)
	}
}
