//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

type fileVaultFixtureVerifier struct{ certificate *x509.Certificate }

func (v fileVaultFixtureVerifier) VerifyRequest(*http.Request, []byte) (*x509.Certificate, error) {
	return v.certificate, nil
}

func TestFileVaultAcceptAndRejectHaveIdenticalDeviceReply(t *testing.T) {
	t.Parallel()
	h := startCommandSchemaWithLedger(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var instance string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	wrapping, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x31}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), wrapping, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Prepare(ctx); err != nil {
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
	// Construct a freshly signed-in Owner for the production audited first-epoch path.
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
	if _, err = keys.InstallFirst(ctx, tx, prepared, owner, session); err != nil {
		t.Fatal(err)
	}
	cert := prepared.Certificate()
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(cert.DER)
	if err != nil {
		t.Fatal(err)
	}
	ingestor, err := filevault.NewIngestService(manager, true)
	if err != nil {
		t.Fatal(err)
	}
	seedMac := func(device string) uuid.UUID {
		t.Helper()
		id := seedQueueEnrolment(ctx, t, h, device)
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET serial_number='SERIAL',platform='macos',model_family='Mac',os_version='27.0' WHERE device_channel_id=$1`, device); err != nil {
			t.Fatal(err)
		}
		return id
	}
	device := "uniform-filevault-device"
	enrolment := seedMac(device)
	queue := NewPostgresQueue(h.ApplicationPool()).WithFileVaultIngestor(ingestor)
	fixtureServer := httptest.NewServer(nil)
	defer fixtureServer.Close()
	_, signer := commandSimulatorTransportWithIdentity(t, fixtureServer)
	associated := map[string]bool{}
	resultFor := func(target string, bound uuid.UUID, requestType string, cms []byte, beforeAck func(uuid.UUID), mutate ...func(map[string]any)) (*httptest.ResponseRecorder, uuid.UUID) {
		t.Helper()
		if !associated[target] {
			seedCertificateAssociation(ctx, t, h, target, signer)
			associated[target] = true
		}
		commandUUID := uuid.NewString()
		raw := []byte("issued")
		if requestType == "RotateFileVaultKey" {
			raw = []byte(`<?xml version="1.0"?><dict><key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict></dict>`)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: bound, UUID: commandUUID, RequestType: requestType, Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		var commandID uuid.UUID
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_commands WHERE command_uuid=$1`, commandUUID).Scan(&commandID); err != nil {
			t.Fatal(err)
		}
		if reply, err := queue.ReportAndNext(ctx, bound, Result{Status: "Idle"}); err != nil || reply.Command == nil {
			t.Fatalf("dispatch=%#v err=%v", reply, err)
		}
		if beforeAck != nil {
			beforeAck(commandID)
		}
		payload := map[string]any{"UDID": target, "Status": "Acknowledged", "CommandUUID": commandUUID}
		if requestType == "RotateFileVaultKey" {
			payload["RotateResult"] = map[string]any{"EncryptedNewRecoveryKey": cms}
		} else {
			payload["SecurityInfo"] = map[string]any{"FDE_PersonalRecoveryKeyCMS": cms, "FDE_Enabled": true, "FDE_HasPersonalRecoveryKey": true, "FDE_PersonalRecoveryKeyDeviceKey": "SERIAL"}
		}
		for _, change := range mutate {
			if change != nil {
				change(payload)
			}
		}
		body, err := plist.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPut, "/mdm/v1/connect", bytes.NewReader(body))
		response := httptest.NewRecorder()
		handler := NewHandler(HandlerConfig{Verifier: fileVaultFixtureVerifier{signer}, Service: queue})
		handler.ServeHTTP(response, request)
		return response, commandID
	}
	result := func(cms []byte) *httptest.ResponseRecorder {
		response, _ := resultFor(device, enrolment, "SecurityInfo", cms, nil)
		return response
	}
	acceptedCMS := commandSyntheticCMS(t, parsed, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX"))
	accepted, acceptingCommand := resultFor(device, enrolment, "SecurityInfo", acceptedCMS, nil)
	var firstEscrow uuid.UUID
	assertCurrent := func(wantState string, confirmingCommand *uuid.UUID) {
		t.Helper()
		var escrow, sourceCommand uuid.UUID
		var confirmedCommand, confirmedEnrolment *uuid.UUID
		var generation int64
		var state, queueState, resultStatus string
		var anomaly bool
		var confirmedAt *time.Time
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT p.id,p.prk_generation,p.source_command_id,p.last_confirmed_command_id,p.last_confirmed_enrolment_id,p.last_confirmed_at,s.state,s.anomaly_open FROM mdm_filevault_status s JOIN mdm_filevault_prk_escrow p ON p.id=s.current_escrow_id AND p.state='current' WHERE s.device_channel_id=$1`, device).Scan(&escrow, &generation, &sourceCommand, &confirmedCommand, &confirmedEnrolment, &confirmedAt, &state, &anomaly); err != nil {
			t.Fatal(err)
		}
		command := acceptingCommand
		if confirmingCommand != nil {
			command = *confirmingCommand
		}
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT q.state,r.status FROM mdm_enrolment_queue q JOIN mdm_command_results r ON r.queue_id=q.id WHERE q.command_id=$1`, command).Scan(&queueState, &resultStatus); err != nil {
			t.Fatal(err)
		}
		if state != wantState || anomaly || generation != 1 || sourceCommand != acceptingCommand || queueState != "acknowledged" || resultStatus != "Acknowledged" {
			t.Fatalf("current escrow: state=%s anomaly=%t generation=%d sourceMatches=%t queue=%s result=%s", state, anomaly, generation, sourceCommand == acceptingCommand, queueState, resultStatus)
		}
		if confirmingCommand == nil {
			firstEscrow = escrow
			if confirmedCommand != nil || confirmedEnrolment != nil || confirmedAt != nil {
				t.Fatal("accepting SecurityInfo counted as a confirmation")
			}
		} else if escrow != firstEscrow || confirmedCommand == nil || *confirmedCommand != *confirmingCommand || confirmedEnrolment == nil || *confirmedEnrolment != enrolment || confirmedAt == nil {
			t.Fatal("confirming SecurityInfo did not verify the same current escrow on its enrolment")
		}
	}
	assertCurrent("stale", nil)
	// A fresh envelope for the same PRK must confirm generation 1, not accept
	// another generation or count the accepting command as its own confirmation.
	confirmed, confirmingCommand := resultFor(device, enrolment, "SecurityInfo", commandSyntheticCMS(t, parsed, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")), nil)
	if confirmed.Code != http.StatusOK {
		t.Fatalf("confirmation reply=%d", confirmed.Code)
	}
	assertCurrent("escrowed_verified", &confirmingCommand)
	rejected := result([]byte{0x30, 0x80, 0, 0})
	if accepted.Code != http.StatusOK || rejected.Code != accepted.Code || !bytes.Equal(accepted.Body.Bytes(), rejected.Body.Bytes()) || !reflect.DeepEqual(accepted.Result().Header, rejected.Result().Header) {
		t.Fatalf("device replies differ: accepted=%d %v %q rejected=%d %v %q", accepted.Code, accepted.Result().Header, accepted.Body.Bytes(), rejected.Code, rejected.Result().Header, rejected.Body.Bytes())
	}
	var escrowed, rejections int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, device).Scan(&escrowed); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.prk-escrow-rejected'`).Scan(&rejections); err != nil {
		t.Fatal(err)
	}
	if escrowed != 1 || rejections != 1 {
		t.Fatalf("committed escrow=%d rejections=%d", escrowed, rejections)
	}
	missingKeyDevice := "uniform-filevault-missing-key"
	missingKeyEnrolment := seedMac(missingKeyDevice)
	missingKeyReply, _ := resultFor(missingKeyDevice, missingKeyEnrolment, "SecurityInfo", commandSyntheticCMS(t, parsed, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")), nil, func(payload map[string]any) {
		delete(payload["SecurityInfo"].(map[string]any), "FDE_PersonalRecoveryKeyDeviceKey")
	})
	if missingKeyReply.Code != accepted.Code || !bytes.Equal(missingKeyReply.Body.Bytes(), accepted.Body.Bytes()) || !reflect.DeepEqual(missingKeyReply.Result().Header, accepted.Result().Header) {
		t.Fatal("missing optional DeviceKey changed device reply")
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, missingKeyDevice).Scan(&escrowed); err != nil {
		t.Fatal(err)
	}
	if escrowed != 1 {
		t.Fatalf("missing optional DeviceKey escrowed=%d", escrowed)
	}
	// F3: each content-derived refusal takes the same Connect response path
	// as an accepted PRK and commits the command result, status and audit row.
	refusedAlgorithm := append([]byte(nil), acceptedCMS...)
	aes128OID, err := asn1.Marshal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2})
	if err != nil || bytes.Count(refusedAlgorithm, aes128OID) != 1 {
		t.Fatalf("synthetic CMS algorithm marker count=%d err=%v", bytes.Count(refusedAlgorithm, aes128OID), err)
	}
	refusedAlgorithm[bytes.Index(refusedAlgorithm, aes128OID)+len(aes128OID)-1] = 3
	unknownCert := *parsed
	unknownCert.SerialNumber = new(big.Int).Add(parsed.SerialNumber, big.NewInt(1))
	changeDeviceKey := func(payload map[string]any) {
		payload["SecurityInfo"].(map[string]any)["FDE_PersonalRecoveryKeyDeviceKey"] = "OTHER-SERIAL"
	}
	emptyDeviceKey := func(payload map[string]any) {
		payload["SecurityInfo"].(map[string]any)["FDE_PersonalRecoveryKeyDeviceKey"] = ""
	}
	invalidDeviceKey := func(payload map[string]any) {
		payload["SecurityInfo"].(map[string]any)["FDE_PersonalRecoveryKeyDeviceKey"] = true
	}
	wrongSecretLocation := func(payload map[string]any) {
		delete(payload, "SecurityInfo")
		payload["Other"] = map[string]any{"FDE_PersonalRecoveryKeyCMS": []byte("unexpected")}
	}
	// A property list that carries a valid key is not the shape Apple documents
	// (#340). The padding keeps the synthetic CMS lengths in two octets.
	propertyListKey := []byte("<plist><dict>" + strings.Repeat("\n", 256) + "<key>RecoveryKey</key><string>ABCD-EFGH-IJKL-MNOP-QRST-UVWX</string></dict></plist>")
	for _, tc := range []struct {
		reason      string
		requestType string
		cms         []byte
		mutate      func(map[string]any)
	}{
		{"malformed_cms", "SecurityInfo", []byte{0x30, 0x80, 0, 0}, nil},
		{"algorithm_refused", "SecurityInfo", refusedAlgorithm, nil},
		{"unknown_recipient", "SecurityInfo", commandSyntheticCMS(t, &unknownCert, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")), nil},
		{"decrypt_failed", "SecurityInfo", commandSyntheticCMS(t, parsed, []byte("wrong plaintext shape")), nil},
		{"decrypt_failed_property_list", "SecurityInfo", commandSyntheticCMS(t, parsed, propertyListKey), nil},
		{"device_mismatch", "SecurityInfo", commandSyntheticCMS(t, parsed, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")), changeDeviceKey},
		{"device_mismatch_empty", "SecurityInfo", commandSyntheticCMS(t, parsed, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")), emptyDeviceKey},
		{"device_mismatch_invalid", "SecurityInfo", commandSyntheticCMS(t, parsed, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")), invalidDeviceKey},
		{"cross_device_replay", "SecurityInfo", acceptedCMS, nil},
		{"oversize", "SecurityInfo", bytes.Repeat([]byte{0x30}, 16385), nil},
		{"oversize_empty", "SecurityInfo", []byte{}, nil},
		{"unbound_rotate_result", "RotateFileVaultKey", commandSyntheticCMS(t, parsed, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")), nil},
		{"unexpected_secret_key", "SecurityInfo", nil, wrongSecretLocation},
	} {
		t.Run("F3/"+tc.reason, func(t *testing.T) {
			deviceID := "uniform-f3-" + tc.reason
			bound := seedMac(deviceID)
			response, commandID := resultFor(deviceID, bound, tc.requestType, tc.cms, nil, tc.mutate)
			if response.Code != accepted.Code || !bytes.Equal(response.Body.Bytes(), accepted.Body.Bytes()) || !reflect.DeepEqual(response.Result().Header, accepted.Result().Header) {
				t.Fatalf("reason=%s reply differs: accepted=%d %v %q rejected=%d %v %q", tc.reason, accepted.Code, accepted.Result().Header, accepted.Body.Bytes(), response.Code, response.Result().Header, response.Body.Bytes())
			}
			var commandState, resultStatus, statusState, statusReason string
			var committedAt time.Time
			var anomalyOpen bool
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT q.state,r.status FROM mdm_enrolment_queue q JOIN mdm_command_results r ON r.queue_id=q.id WHERE q.command_id=$1`, commandID).Scan(&commandState, &resultStatus); err != nil {
				t.Fatal(err)
			}
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT state,last_rejection_reason,last_rejection_at,anomaly_open FROM mdm_filevault_status WHERE device_channel_id=$1`, deviceID).Scan(&statusState, &statusReason, &committedAt, &anomalyOpen); err != nil {
				t.Fatal(err)
			}
			var auditRows, escrowRows int
			subject := uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+deviceID))
			expectedReason := tc.reason
			if expectedReason == "oversize_empty" {
				expectedReason = "oversize"
			}
			if expectedReason == "decrypt_failed_property_list" {
				expectedReason = "decrypt_failed"
			}
			if expectedReason == "device_mismatch_empty" || expectedReason == "device_mismatch_invalid" {
				expectedReason = "device_mismatch"
			}
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.prk-escrow-rejected' AND data->>'reason'=$2`, subject, expectedReason).Scan(&auditRows); err != nil {
				t.Fatal(err)
			}
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, deviceID).Scan(&escrowRows); err != nil {
				t.Fatal(err)
			}
			if commandState != "acknowledged" || resultStatus != "Acknowledged" || statusState != "escrow_unusable" || statusReason != expectedReason || committedAt.IsZero() || auditRows != 1 || escrowRows != 0 {
				t.Fatalf("reason=%s committed command=%s/%s status=%s/%s at=%s audit=%d escrow=%d", tc.reason, commandState, resultStatus, statusState, statusReason, committedAt, auditRows, escrowRows)
			}
			if tc.reason == "oversize_empty" {
				var anomalyRows int
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.escrow-anomaly'`, subject).Scan(&anomalyRows); err != nil {
					t.Fatal(err)
				}
				if anomalyOpen || anomalyRows != 0 {
					t.Fatalf("ordinary empty CMS opened anomaly: open=%t audit=%d", anomalyOpen, anomalyRows)
				}
			}
		})
	}
	mixedSecret := []byte("wrong-path-secret")
	mixedDevice := "uniform-f3-mixed-empty-wrong-path"
	mixedEnrolment := seedMac(mixedDevice)
	mixedResponse, mixedCommandID := resultFor(mixedDevice, mixedEnrolment, "SecurityInfo", []byte{}, nil, func(payload map[string]any) {
		payload["Other"] = map[string]any{"FDE_PersonalRecoveryKeyCMS": mixedSecret}
	})
	if mixedResponse.Code != accepted.Code || !bytes.Equal(mixedResponse.Body.Bytes(), accepted.Body.Bytes()) || !reflect.DeepEqual(mixedResponse.Result().Header, accepted.Result().Header) {
		t.Fatal("mixed empty and wrong-path secret changed device reply")
	}
	var mixedCommandState, mixedResultStatus, mixedStatusState, mixedReason string
	var mixedAnomalyOpen bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT q.state,r.status FROM mdm_enrolment_queue q JOIN mdm_command_results r ON r.queue_id=q.id WHERE q.command_id=$1`, mixedCommandID).Scan(&mixedCommandState, &mixedResultStatus); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state,last_rejection_reason,anomaly_open FROM mdm_filevault_status WHERE device_channel_id=$1`, mixedDevice).Scan(&mixedStatusState, &mixedReason, &mixedAnomalyOpen); err != nil {
		t.Fatal(err)
	}
	mixedSubject := uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+mixedDevice))
	var mixedRejections, mixedAnomalies, mixedEscrows int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER(WHERE event_type='mdm.filevault.prk-escrow-rejected' AND data->>'reason'='unexpected_secret_key'), count(*) FILTER(WHERE event_type='mdm.filevault.escrow-anomaly' AND data->>'reason'='unexpected_secret_key') FROM audit_events WHERE subject_id=$1`, mixedSubject).Scan(&mixedRejections, &mixedAnomalies); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, mixedDevice).Scan(&mixedEscrows); err != nil {
		t.Fatal(err)
	}
	var mixedRedacted []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT r.raw_payload FROM mdm_command_results r JOIN mdm_enrolment_queue q ON q.id=r.queue_id WHERE q.command_id=$1`, mixedCommandID).Scan(&mixedRedacted); err != nil {
		t.Fatal(err)
	}
	if mixedCommandState != "acknowledged" || mixedResultStatus != "Acknowledged" || mixedStatusState != "escrow_unusable" || mixedReason != "unexpected_secret_key" || !mixedAnomalyOpen || mixedRejections != 1 || mixedAnomalies != 1 || mixedEscrows != 0 {
		t.Fatalf("mixed empty and wrong-path result lost anomaly precedence: command=%s/%s status=%s/%s open=%t rejected=%d anomalies=%d escrow=%d", mixedCommandState, mixedResultStatus, mixedStatusState, mixedReason, mixedAnomalyOpen, mixedRejections, mixedAnomalies, mixedEscrows)
	}
	mixedBase64 := []byte("d3JvbmctcGF0aC1zZWNyZXQ=")
	if bytes.Contains(mixedRedacted, []byte("FDE_PersonalRecoveryKeyCMS")) || bytes.Contains(mixedRedacted, mixedBase64) || bytes.Contains(mixedRedacted, mixedSecret) {
		t.Fatal("mixed secret persisted in the redacted command result")
	}
	// Drive the held-row capacity boundary through Connect, rather than only
	// through the ingestor. The bound refusal must commit without changing the
	// device reply shape or any stored key row.
	for i := 0; i < 9; i++ {
		key := "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF"
		if i%2 != 0 {
			key = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX"
		}
		response := result(commandSyntheticCMS(t, parsed, []byte(key)))
		if response.Code != accepted.Code || !bytes.Equal(response.Body.Bytes(), accepted.Body.Bytes()) || !reflect.DeepEqual(response.Result().Header, accepted.Result().Header) {
			t.Fatalf("accepted transition %d changed device response", i)
		}
	}
	var beforeBound int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, device).Scan(&beforeBound); err != nil {
		t.Fatal(err)
	}
	atBound, boundCommandID := resultFor(device, enrolment, "SecurityInfo", commandSyntheticCMS(t, parsed, []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")), nil)
	if atBound.Code != accepted.Code || !bytes.Equal(atBound.Body.Bytes(), accepted.Body.Bytes()) || !reflect.DeepEqual(atBound.Result().Header, accepted.Result().Header) {
		t.Fatal("at-bound rejection differs from committed acceptance reply")
	}
	var afterBound, held int
	var boundReason, boundState string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE state='held') FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, device).Scan(&afterBound, &held); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT last_rejection_reason,state FROM mdm_filevault_status WHERE device_channel_id=$1`, device).Scan(&boundReason, &boundState); err != nil {
		t.Fatal(err)
	}
	var boundAudits int
	boundSubject := uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+device))
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.prk-escrow-rejected' AND data->>'reason'='escrow_capacity_exceeded'`, boundSubject).Scan(&boundAudits); err != nil {
		t.Fatal(err)
	}
	var boundCommandState, boundResultStatus string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT q.state,r.status FROM mdm_enrolment_queue q JOIN mdm_command_results r ON r.queue_id=q.id WHERE q.command_id=$1`, boundCommandID).Scan(&boundCommandState, &boundResultStatus); err != nil {
		t.Fatal(err)
	}
	if beforeBound != afterBound || held != 8 || boundReason != "escrow_capacity_exceeded" || boundState != "escrow_unusable" || boundAudits != 1 || boundCommandState != "acknowledged" || boundResultStatus != "Acknowledged" {
		t.Fatalf("capacity boundary did not commit uniformly: rows=%d/%d held=%d reason=%q state=%q audits=%d command=%s/%s", beforeBound, afterBound, held, boundReason, boundState, boundAudits, boundCommandState, boundResultStatus)
	}
	// The rotation third-PRK transition must commit behind the same Connect
	// response boundary as ordinary acceptance and device-content rejection.
	rotationDevice := "uniform-filevault-rotation-device"
	rotationEnrolment := seedMac(rotationDevice)
	for _, prk := range []string{"AAAA-BBBB-CCCC-DDDD-EEEE-FFFF", "1111-2222-3333-4444-5555-6666"} {
		response, _ := resultFor(rotationDevice, rotationEnrolment, "SecurityInfo", commandSyntheticCMS(t, parsed, []byte(prk)), nil)
		if response.Code != accepted.Code {
			t.Fatalf("rotation setup Connect status=%d", response.Code)
		}
	}
	var fromID, olderPreviousID uuid.UUID
	var fromGeneration int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id,prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, rotationDevice).Scan(&fromID, &fromGeneration); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='previous'`, rotationDevice).Scan(&olderPreviousID); err != nil {
		t.Fatal(err)
	}
	ownerID, rotationID := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, h.ApplicationPool(), rolefixture.RoleSpec{UserID: ownerID, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	rotateResponse, _ := resultFor(rotationDevice, rotationEnrolment, "RotateFileVaultKey", commandSyntheticCMS(t, parsed, []byte("7777-8888-9999-AAAA-BBBB-CCCC")), func(commandID uuid.UUID) {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by) VALUES($1,$2,$3,$4,$5,$6,$7,'in_flight',$8)`, rotationID, rotationDevice, rotationEnrolment, fromID, fromGeneration, cert.ID, commandID, ownerID); err != nil {
			t.Fatal(err)
		}
	})
	if rotateResponse.Code != accepted.Code {
		t.Fatalf("rotate Connect status=%d", rotateResponse.Code)
	}
	var candidateID uuid.UUID
	var candidateGeneration int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id,prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='rotation_candidate'`, rotationDevice).Scan(&candidateID, &candidateGeneration); err != nil {
		t.Fatal(err)
	}
	thirdResponse, _ := resultFor(rotationDevice, rotationEnrolment, "SecurityInfo", commandSyntheticCMS(t, parsed, []byte("9999-8888-7777-6666-5555-4444")), nil)
	if thirdResponse.Code != accepted.Code || !bytes.Equal(thirdResponse.Body.Bytes(), accepted.Body.Bytes()) || !reflect.DeepEqual(thirdResponse.Result().Header, accepted.Result().Header) {
		t.Fatal("rotation third PRK changed the 2xx device reply")
	}
	var rotationState, oldCurrentState, candidateState, oldPreviousState, newCurrentState, statusState string
	var newCurrentGeneration int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_filevault_rotations WHERE id=$1`, rotationID).Scan(&rotationState); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		id    uuid.UUID
		state *string
	}{{fromID, &oldCurrentState}, {candidateID, &candidateState}, {olderPreviousID, &oldPreviousState}} {
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_filevault_prk_escrow WHERE id=$1`, row.id).Scan(row.state); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state,prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, rotationDevice).Scan(&newCurrentState, &newCurrentGeneration); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_filevault_status WHERE device_channel_id=$1`, rotationDevice).Scan(&statusState); err != nil {
		t.Fatal(err)
	}
	var thirdAlarms, shreds int
	rotationSubject := uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+rotationDevice))
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER(WHERE event_type='mdm.filevault.escrow-anomaly' AND data->>'reason'='third_prk'), count(*) FILTER(WHERE event_type='mdm.filevault.prk-shredded') FROM audit_events WHERE subject_id=$1`, rotationSubject).Scan(&thirdAlarms, &shreds); err != nil {
		t.Fatal(err)
	}
	if rotationState != "failed" || oldCurrentState != "previous" || candidateState != "held" || oldPreviousState != "held" || newCurrentState != "current" || newCurrentGeneration != candidateGeneration+1 || statusState != "escrow_unusable" || thirdAlarms != 1 || shreds != 0 {
		t.Fatalf("committed rotation third PRK: rotation=%q old=%q candidate=%q older=%q new=%q/%d status=%q alarms=%d shreds=%d", rotationState, oldCurrentState, candidateState, oldPreviousState, newCurrentState, newCurrentGeneration, statusState, thirdAlarms, shreds)
	}
	if err := assertNoResultSinkMarker(ctx, h, "FDE_PersonalRecoveryKeyCMS"); err != nil {
		t.Fatal(err)
	}
}
