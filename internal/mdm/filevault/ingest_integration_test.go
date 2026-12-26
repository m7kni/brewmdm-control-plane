package filevault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func TestIngestStoresSealedPRKAndCommitsContentRejection(t *testing.T) {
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
	// Overlap identical CMS submissions for different devices while the first
	// transaction remains uncommitted. The second must see the first after its
	// commit and reject a cross-device replay.
	pair := []string{"synthetic-filevault-race-a", "synthetic-filevault-race-b"}
	pairEnrolments := []uuid.UUID{uuid.New(), uuid.New()}
	pairCommands := []uuid.UUID{uuid.New(), uuid.New()}
	for i, name := range pair {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,platform,model_family,os_version) VALUES($1,'RACE','macos','Mac','27.0')`, name); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','00',1)`, pairEnrolments[i], name); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 hour')`, pairCommands[i], pairCommands[i].String(), []byte("issued")); err != nil {
			t.Fatal(err)
		}
	}
	sharedCMS := syntheticCMS(t, parsed, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX"))
	pairInput := func(i int) IngestInput {
		return IngestInput{DeviceChannelID: pair[i], EnrolmentID: pairEnrolments[i], CommandID: pairCommands[i], RequestType: "SecurityInfo", Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: sharedCMS, DeviceKey: "RACE"}, ReceivedAt: time.Now().UTC()}
	}
	firstTx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Ingest(ctx, firstTx, pairInput(0)); err != nil {
		t.Fatal(err)
	}
	secondDone := make(chan error, 1)
	go func() {
		secondTx, beginErr := h.ApplicationPool().Begin(ctx)
		if beginErr != nil {
			secondDone <- beginErr
			return
		}
		defer func() { _ = secondTx.Rollback(ctx) }()
		if ingestErr := service.Ingest(ctx, secondTx, pairInput(1)); ingestErr != nil {
			secondDone <- ingestErr
			return
		}
		secondDone <- secondTx.Commit(ctx)
	}()
	select {
	case secondErr := <-secondDone:
		t.Fatalf("cross-device submission completed before first commit: %v", secondErr)
	case <-time.After(200 * time.Millisecond):
	}
	if err := firstTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
	var raceAccepted, raceRejected int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=ANY($1)`, pair).Scan(&raceAccepted); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.prk-escrow-rejected' AND data->>'reason'='cross_device_replay'`, fileVaultDeviceSubject(pair[1])).Scan(&raceRejected); err != nil {
		t.Fatal(err)
	}
	if raceAccepted != 1 || raceRejected != 1 {
		t.Fatalf("cross-device overlap accepted=%d rejected=%d", raceAccepted, raceRejected)
	}
	device := "synthetic-filevault-device"
	enrolment := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,platform,model_family,os_version) VALUES($1,'SERIAL','macos','Mac','27.0')`, device); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','00',1)`, enrolment, device); err != nil {
		t.Fatal(err)
	}
	acceptOn := func(device string, enrolment uuid.UUID, serial, prk string) []byte {
		t.Helper()
		command := uuid.New()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 hour')`, command, command.String(), []byte("issued")); err != nil {
			t.Fatal(err)
		}
		cmsBytes := syntheticCMS(t, parsed, []byte(prk))
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		input := IngestInput{DeviceChannelID: device, EnrolmentID: enrolment, CommandID: command, RequestType: "SecurityInfo", Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: cmsBytes, DeviceKey: serial}, ReceivedAt: time.Now().UTC()}
		if err := service.Ingest(ctx, tx, input); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return cmsBytes
	}
	accept := func(prk string) { acceptOn(device, enrolment, "SERIAL", prk) }
	accept("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
	var firstConfirmation *uuid.UUID
	var firstStatus string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT p.last_confirmed_command_id,s.state FROM mdm_filevault_prk_escrow p JOIN mdm_filevault_status s ON s.current_escrow_id=p.id WHERE p.device_channel_id=$1 AND p.state='current'`, device).Scan(&firstConfirmation, &firstStatus); err != nil {
		t.Fatal(err)
	}
	if firstConfirmation != nil || firstStatus == "escrowed_verified" {
		t.Fatalf("accepting command counted as later confirmation: command=%v state=%s", firstConfirmation, firstStatus)
	}
	accept("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF")
	var current, previous int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER(WHERE state='current'),count(*) FILTER(WHERE state='previous') FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, device).Scan(&current, &previous); err != nil {
		t.Fatal(err)
	}
	if current != 1 || previous != 1 {
		t.Fatalf("rows current=%d previous=%d", current, previous)
	}
	// A fresh CMS envelope for the same current PRK takes the plaintext-match
	// confirmation path and retires the older generation when no anomaly is open.
	accept("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF")
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='previous'`, device).Scan(&previous); err != nil {
		t.Fatal(err)
	}
	if previous != 0 {
		t.Fatalf("rewrapped current confirmation retained %d previous rows", previous)
	}
	currentCMS := acceptOn(device, enrolment, "SERIAL", "ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
	command := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 hour')`, command, command.String(), []byte("issued")); err != nil {
		t.Fatal(err)
	}
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Ingest(ctx, tx, IngestInput{DeviceChannelID: device, EnrolmentID: enrolment, CommandID: command, RequestType: "SecurityInfo", Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: []byte{0x30, 0x80, 0, 0}}, ReceivedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var rejected int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.prk-escrow-rejected' AND subject_id=$1`, fileVaultDeviceSubject(device)).Scan(&rejected); err != nil {
		t.Fatal(err)
	}
	if rejected != 1 {
		t.Fatalf("committed rejections=%d", rejected)
	}
	var rawMatches int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE ciphertext=$1`, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")).Scan(&rawMatches); err != nil {
		t.Fatal(err)
	}
	if rawMatches != 0 {
		t.Fatal("plaintext PRK stored")
	}
	accept("ZZZZ-YYYY-XXXX-WWWW-VVVV-UUUU")
	var held, shredded, thirdAlarms int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held'`, device).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.prk-shredded'`, fileVaultDeviceSubject(device)).Scan(&shredded); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.escrow-anomaly' AND data->>'reason'='third_prk'`, fileVaultDeviceSubject(device)).Scan(&thirdAlarms); err != nil {
		t.Fatal(err)
	}
	if held != 1 || shredded != 1 || thirdAlarms != 1 {
		t.Fatalf("third PRK: held=%d shredded=%d alarms=%d", held, shredded, thirdAlarms)
	}
	ownerID, rotationID, rotateCommand := uuid.New(), uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, h.ApplicationPool(), rolefixture.RoleSpec{UserID: ownerID, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	sealedRotate := []byte(`<?xml version="1.0"?><dict><key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict></dict>`)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'RotateFileVaultKey',$3,clock_timestamp()+interval '1 hour')`, rotateCommand, rotateCommand.String(), sealedRotate); err != nil {
		t.Fatal(err)
	}
	var fromID uuid.UUID
	var fromGeneration int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id,prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, device).Scan(&fromID, &fromGeneration); err != nil {
		t.Fatal(err)
	}
	var olderPreviousID uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='previous'`, device).Scan(&olderPreviousID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by) VALUES($1,$2,$3,$4,$5,$6,$7,'in_flight',$8)`, rotationID, device, enrolment, fromID, fromGeneration, cert.ID, rotateCommand, ownerID); err != nil {
		t.Fatal(err)
	}
	rotateCMS := syntheticCMS(t, parsed, []byte("1111-2222-3333-4444-5555-6666"))
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Ingest(ctx, tx, IngestInput{DeviceChannelID: device, EnrolmentID: enrolment, CommandID: rotateCommand, RequestType: "RotateFileVaultKey", Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: rotateCMS, Rotate: true}, ReceivedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var candidateID uuid.UUID
	var candidateGeneration int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id,prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='rotation_candidate'`, device).Scan(&candidateID, &candidateGeneration); err != nil {
		t.Fatal(err)
	}
	accept("7777-8888-9999-AAAA-BBBB-CCCC")
	var rotationState string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_filevault_rotations WHERE id=$1`, rotationID).Scan(&rotationState); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held'`, device).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if rotationState != "failed" || held != 3 {
		t.Fatalf("rotation third PRK: rotation=%q held=%d", rotationState, held)
	}
	var oldCurrentState, candidateState, oldPreviousState, newCurrentState string
	var newCurrentGeneration int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_filevault_prk_escrow WHERE id=$1`, fromID).Scan(&oldCurrentState); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_filevault_prk_escrow WHERE id=$1`, candidateID).Scan(&candidateState); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_filevault_prk_escrow WHERE id=$1`, olderPreviousID).Scan(&oldPreviousState); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state,prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, device).Scan(&newCurrentState, &newCurrentGeneration); err != nil {
		t.Fatal(err)
	}
	if oldCurrentState != "previous" || candidateState != "held" || oldPreviousState != "held" || newCurrentState != "current" || newCurrentGeneration != candidateGeneration+1 {
		t.Fatalf("rotation third PRK states: current=%q/%d previous=%q held candidate=%q older=%q (from generation %d)", newCurrentState, newCurrentGeneration, oldCurrentState, candidateState, oldPreviousState, fromGeneration)
	}
	for i := 0; i < 5; i++ {
		if i%2 == 0 {
			accept("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
		} else {
			accept("7777-8888-9999-AAAA-BBBB-CCCC")
		}
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held'`, device).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if held != 8 {
		t.Fatalf("at-bound held rows=%d", held)
	}
	// The current PRK was accepted before the one-day-old confirmation. Move
	// the synthetic reports' timestamps together so the service still drives
	// the confirmation and the at-bound rejection in their natural order.
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_filevault_prk_escrow SET accepted_at=accepted_at - interval '2 days' WHERE device_channel_id=$1`, device); err != nil {
		t.Fatal(err)
	}
	confirmCurrent := func(receivedAt time.Time, cmsBytes []byte) {
		t.Helper()
		command := uuid.New()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 hour')`, command, command.String(), []byte("issued")); err != nil {
			t.Fatal(err)
		}
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := service.Ingest(ctx, tx, IngestInput{DeviceChannelID: device, EnrolmentID: enrolment, CommandID: command, RequestType: "SecurityInfo", Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: cmsBytes, DeviceKey: "SERIAL"}, ReceivedAt: receivedAt}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	confirmedAt := time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Microsecond) // PostgreSQL timestamptz keeps microseconds; Linux time.Now carries nanoseconds
	confirmCurrent(confirmedAt, syntheticCMS(t, parsed, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")))
	var preBoundState string
	var storedConfirmation time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT s.state,p.last_confirmed_at FROM mdm_filevault_status s JOIN mdm_filevault_prk_escrow p ON p.id=s.current_escrow_id WHERE s.device_channel_id=$1`, device).Scan(&preBoundState, &storedConfirmation); err != nil {
		t.Fatal(err)
	}
	if preBoundState != "escrowed_verified" || !storedConfirmation.Equal(confirmedAt) {
		t.Fatalf("pre-bound current confirmation state=%q ageMatches=%t", preBoundState, storedConfirmation.Equal(confirmedAt))
	}
	var beforeRows string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT md5(string_agg(
		id::text || ':' || state || ':' || prk_generation::text || ':' || encode(cms_digest,'hex') || ':' ||
		encode(nonce,'hex') || ':' || encode(ciphertext,'hex') || ':' || encode(tag,'hex') || ':' ||
		coalesce(last_confirmed_at::text,'') || ':' || coalesce(last_confirmed_command_id::text,''),
		'|' ORDER BY prk_generation)) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, device).Scan(&beforeRows); err != nil {
		t.Fatal(err)
	}
	accept("9999-8888-7777-6666-5555-4444")
	var reason, state string
	var capacityAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT last_rejection_reason,state,last_capacity_rejection_at FROM mdm_filevault_status WHERE device_channel_id=$1`, device).Scan(&reason, &state, &capacityAt); err != nil {
		t.Fatal(err)
	}
	if reason != "escrow_capacity_exceeded" || state != "escrow_unusable" || capacityAt.IsZero() {
		t.Fatalf("at-bound verdict=%q reason=%q", state, reason)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held'`, device).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if held != 8 {
		t.Fatalf("rejection changed held rows to %d", held)
	}
	var afterRows string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT md5(string_agg(
		id::text || ':' || state || ':' || prk_generation::text || ':' || encode(cms_digest,'hex') || ':' ||
		encode(nonce,'hex') || ':' || encode(ciphertext,'hex') || ':' || encode(tag,'hex') || ':' ||
		coalesce(last_confirmed_at::text,'') || ':' || coalesce(last_confirmed_command_id::text,''),
		'|' ORDER BY prk_generation)) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, device).Scan(&afterRows); err != nil {
		t.Fatal(err)
	}
	if beforeRows != afterRows {
		t.Fatal("at-bound rejection changed a stored escrow row")
	}
	var capacityAudits int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.prk-escrow-rejected' AND data->>'reason'='escrow_capacity_exceeded'`, fileVaultDeviceSubject(device)).Scan(&capacityAudits); err != nil {
		t.Fatal(err)
	}
	if capacityAudits != 1 {
		t.Fatalf("committed capacity rejection audits=%d", capacityAudits)
	}
	// A later content rejection must update the latest reason without clearing
	// the outstanding capacity condition.
	malformedCommand := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 hour')`, malformedCommand, malformedCommand.String(), []byte("issued")); err != nil {
		t.Fatal(err)
	}
	malformedTx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Ingest(ctx, malformedTx, IngestInput{DeviceChannelID: device, EnrolmentID: enrolment, CommandID: malformedCommand, RequestType: "SecurityInfo", Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: []byte{0x30, 0x80, 0, 0}}, ReceivedAt: time.Now().UTC()}); err != nil {
		_ = malformedTx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := malformedTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cms  []byte
	}{
		{"equivalent_prk", syntheticCMS(t, parsed, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX"))},
		{"current_digest", currentCMS},
	} {
		t.Run("capacity_latch/"+tc.name, func(t *testing.T) {
			confirmCurrent(time.Now().UTC().Add(time.Minute), tc.cms)
			var latchedAt time.Time
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT state,last_rejection_reason,last_capacity_rejection_at FROM mdm_filevault_status WHERE device_channel_id=$1`, device).Scan(&state, &reason, &latchedAt); err != nil {
				t.Fatal(err)
			}
			if state != "escrow_unusable" || reason != "malformed_cms" || !latchedAt.Equal(capacityAt) {
				t.Fatalf("post-bound confirmation restored verdict=%q latest reason=%q latch persisted=%t", state, reason, latchedAt.Equal(capacityAt))
			}
		})
	}
	// Simulate retirement freeing one held slot, then accept a genuinely new
	// generation. A later confirmation may verify that newer stored key.
	if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_filevault_prk_escrow WHERE id=(SELECT id FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held' ORDER BY accepted_at LIMIT 1)`, device); err != nil {
		t.Fatal(err)
	}
	acceptOn(device, enrolment, "SERIAL", "FFFF-EEEE-DDDD-CCCC-BBBB-AAAA")
	acceptOn(device, enrolment, "SERIAL", "FFFF-EEEE-DDDD-CCCC-BBBB-AAAA")
	var newerThanCapacity bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT s.state,s.last_rejection_reason,p.accepted_at>s.last_capacity_rejection_at FROM mdm_filevault_status s JOIN mdm_filevault_prk_escrow p ON p.id=s.current_escrow_id WHERE s.device_channel_id=$1`, device).Scan(&state, &reason, &newerThanCapacity); err != nil {
		t.Fatal(err)
	}
	if state != "escrowed_verified" || reason != "malformed_cms" || !newerThanCapacity {
		t.Fatalf("newer accepted key did not clear capacity condition: state=%q latest reason=%q newer=%t", state, reason, newerThanCapacity)
	}

	// A separate device proves the first three distinct reports preserve the
	// original key without a shred, and a held CMS cannot confirm any row.
	thirdDevice := "synthetic-filevault-third-prk"
	thirdEnrolment := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,platform,model_family,os_version) VALUES($1,'SERIAL2','macos','Mac','27.0')`, thirdDevice); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','00',1)`, thirdEnrolment, thirdDevice); err != nil {
		t.Fatal(err)
	}
	firstCMS := acceptOn(thirdDevice, thirdEnrolment, "SERIAL2", "AAAA-0000-0000-0000-0000-0000")
	secondCMS := acceptOn(thirdDevice, thirdEnrolment, "SERIAL2", "BBBB-0000-0000-0000-0000-0000")
	thirdCMS := acceptOn(thirdDevice, thirdEnrolment, "SERIAL2", "CCCC-0000-0000-0000-0000-0000")
	for _, expected := range []struct {
		cms        []byte
		state      string
		generation int64
	}{{firstCMS, "held", 1}, {secondCMS, "previous", 2}, {thirdCMS, "current", 3}} {
		digest := sha256.Sum256(expected.cms)
		var actualState string
		var actualGeneration int64
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT state,prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND cms_digest=$2`, thirdDevice, digest[:]).Scan(&actualState, &actualGeneration); err != nil {
			t.Fatal(err)
		}
		if actualState != expected.state || actualGeneration != expected.generation {
			t.Fatalf("three PRK transition: state=%q generation=%d, want %q/%d", actualState, actualGeneration, expected.state, expected.generation)
		}
	}
	var thirdShreds, thirdAnomalies int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.prk-shredded'`, fileVaultDeviceSubject(thirdDevice)).Scan(&thirdShreds); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.escrow-anomaly' AND data->>'reason'='third_prk'`, fileVaultDeviceSubject(thirdDevice)).Scan(&thirdAnomalies); err != nil {
		t.Fatal(err)
	}
	if thirdShreds != 0 || thirdAnomalies != 1 {
		t.Fatalf("three PRK transition: shreds=%d anomalies=%d", thirdShreds, thirdAnomalies)
	}
	// A repeated held CMS may be rejected or treated as a new report, but it
	// must never update the confirmation fields on the held generation.
	var beforeConfirmation string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT coalesce(last_confirmed_at::text,'') || ':' || coalesce(last_confirmed_command_id::text,'') || ':' || coalesce(last_confirmed_enrolment_id::text,'') FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND prk_generation=1 AND state='held'`, thirdDevice).Scan(&beforeConfirmation); err != nil {
		t.Fatal(err)
	}
	replayCommand := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 hour')`, replayCommand, replayCommand.String(), []byte("issued")); err != nil {
		t.Fatal(err)
	}
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Ingest(ctx, tx, IngestInput{DeviceChannelID: thirdDevice, EnrolmentID: thirdEnrolment, CommandID: replayCommand, RequestType: "SecurityInfo", Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: firstCMS, DeviceKey: "SERIAL2"}, ReceivedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var afterConfirmation string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT coalesce(last_confirmed_at::text,'') || ':' || coalesce(last_confirmed_command_id::text,'') || ':' || coalesce(last_confirmed_enrolment_id::text,'') FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND prk_generation=1 AND state='held'`, thirdDevice).Scan(&afterConfirmation); err != nil {
		t.Fatal(err)
	}
	if beforeConfirmation != afterConfirmation {
		t.Fatal("held CMS replay changed held generation confirmation")
	}
}

func syntheticCMS(t *testing.T, cert *x509.Certificate, plaintext []byte) []byte {
	t.Helper()
	key := make([]byte, 16)
	iv := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	pad := 16 - len(plaintext)%16
	padded := append(append([]byte(nil), plaintext...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("certificate has no RSA key")
	}
	//nolint:staticcheck // SA1019: synthetic fixture matches Apple's PKCS #1 v1.5 CMS transport.
	encryptedKey, err := rsa.EncryptPKCS1v15(rand.Reader, public, key)
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(tag byte, body []byte) []byte {
		if len(body) < 128 {
			return append([]byte{tag, byte(len(body))}, body...) // #nosec G115 -- this branch is limited to lengths below 128.
		}
		return append([]byte{tag, 0x82, byte(len(body) >> 8), byte(len(body))}, body...) // #nosec G115 -- synthetic CMS is bounded below 64 KiB.
	}
	encoded := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	issuerSerial := wrap(0x30, append(append([]byte{}, cert.RawIssuer...), encoded(cert.SerialNumber)...))
	transport := wrap(0x30, append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}), 0x05, 0x00))
	recipient := wrap(0x30, append(append(append(encoded(0), issuerSerial...), transport...), encoded(encryptedKey)...))
	contentAlg := wrap(0x30, append(encoded(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}), encoded(iv)...))
	content := wrap(0x30, append(append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}), contentAlg...), wrap(0x80, ciphertext)...))
	enveloped := wrap(0x30, append(append(encoded(0), wrap(0x31, recipient)...), content...))
	return wrap(0x30, append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}), wrap(0xa0, enveloped)...))
}
