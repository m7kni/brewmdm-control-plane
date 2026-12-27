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
)

type repairFixture struct {
	t         *testing.T
	ctx       context.Context
	h         *testdb.Harness
	service   *IngestService
	keys      *EscrowKeyService
	cert      *x509.Certificate
	keyID     uuid.UUID
	device    string
	enrolment uuid.UUID
	owner     uuid.UUID
}

func newRepairFixture(t *testing.T) *repairFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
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
	key, err := keys.EnsureActive(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(key.DER)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewIngestService(manager, true)
	if err != nil {
		t.Fatal(err)
	}
	f := &repairFixture{t: t, ctx: ctx, h: h, service: service, keys: keys, cert: cert, keyID: key.ID, device: "repair-" + uuid.NewString(), enrolment: uuid.New(), owner: uuid.New()}
	f.addDevice(f.device, f.enrolment)
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, f.owner); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *repairFixture) addDevice(device string, enrolment uuid.UUID) {
	f.t.Helper()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,platform,model_family,os_version) VALUES($1,'SERIAL','macos','Mac','27.0')`, device); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','00',1)`, enrolment, device); err != nil {
		f.t.Fatal(err)
	}
}

func (f *repairFixture) command(kind string) uuid.UUID {
	f.t.Helper()
	id := uuid.New()
	raw := []byte("issued")
	if kind == "RotateFileVaultKey" {
		raw = []byte(`<?xml version="1.0"?><dict><key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict></dict>`)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,$4,clock_timestamp()+interval '1 hour')`, id, id.String(), kind, raw); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *repairFixture) ingest(device string, enrolment, command uuid.UUID, kind string, cmsBytes []byte) {
	f.t.Helper()
	f.ingestSecret(device, enrolment, command, kind, SecretResult{CMS: cmsBytes, CMSPresent: true, DeviceKey: "SERIAL"})
}

func (f *repairFixture) ingestSecret(device string, enrolment, command uuid.UUID, kind string, secret SecretResult) {
	f.t.Helper()
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err := f.service.Ingest(f.ctx, tx, IngestInput{DeviceChannelID: device, EnrolmentID: enrolment, CommandID: command, RequestType: kind, Status: "Acknowledged", InFlight: true, Secret: secret, ReceivedAt: time.Now().UTC()}); err != nil {
		f.t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		f.t.Fatal(err)
	}
}

func (f *repairFixture) cms(prk string) []byte { return syntheticCMS(f.t, f.cert, []byte(prk)) }
func (f *repairFixture) current() (uuid.UUID, int64) {
	f.t.Helper()
	var id uuid.UUID
	var generation int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT id,prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, f.device).Scan(&id, &generation); err != nil {
		f.t.Fatal(err)
	}
	return id, generation
}
func (f *repairFixture) rotate(prk string) (uuid.UUID, uuid.UUID) {
	f.t.Helper()
	current, generation := f.current()
	command, rotation := f.command("RotateFileVaultKey"), uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by) VALUES($1,$2,$3,$4,$5,$6,$7,'in_flight',$8)`, rotation, f.device, f.enrolment, current, generation, f.keyID, command, f.owner); err != nil {
		f.t.Fatal(err)
	}
	f.ingest(f.device, f.enrolment, command, "RotateFileVaultKey", f.cms(prk))
	return command, rotation
}
func (f *repairFixture) first(prk string) {
	f.ingest(f.device, f.enrolment, f.command("SecurityInfo"), "SecurityInfo", f.cms(prk))
}
func (f *repairFixture) state(rotation uuid.UUID) (string, string) {
	f.t.Helper()
	var r, s string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT r.state,s.state FROM mdm_filevault_rotations r JOIN mdm_filevault_status s ON s.device_channel_id=r.device_channel_id WHERE r.id=$1`, rotation).Scan(&r, &s); err != nil {
		f.t.Fatal(err)
	}
	return r, s
}
func (f *repairFixture) count(query string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, query, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

const oldPRK = "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF"
const newPRK = "1111-2222-3333-4444-5555-6666"
const thirdPRK = "7777-8888-9999-AAAA-BBBB-CCCC"

func TestPreAckThirdPRKDoesNotSettleRotation(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	f.first(oldPRK)
	pre := f.command("SecurityInfo")
	_, rotation := f.rotate(newPRK)
	f.ingest(f.device, f.enrolment, pre, "SecurityInfo", f.cms(thirdPRK))
	r, s := f.state(rotation)
	if r != "awaiting_confirmation" || s != "rotation_awaiting_confirmation" {
		t.Fatalf("pre-ack third key settled rotation: %s/%s", r, s)
	}
	if n := f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='rotation_candidate'`, f.device); n != 1 {
		t.Fatalf("candidate rows=%d", n)
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND (event_type='mdm.filevault.rotation-failed' OR data->>'reason' IN ('third_prk','escrow_capacity_exceeded'))`, fileVaultDeviceSubject(f.device)); n != 0 {
		t.Fatalf("stale decision audits=%d", n)
	}
	f.ingest(f.device, f.enrolment, f.command("SecurityInfo"), "SecurityInfo", f.cms(thirdPRK))
	r, _ = f.state(rotation)
	if r != "failed" {
		t.Fatalf("post-ack third key rotation=%s", r)
	}
	t.Run("unknown_outcome", func(t *testing.T) {
		f := newRepairFixture(t)
		f.first(oldPRK)
		pre := f.command("SecurityInfo")
		current, generation := f.current()
		command, rotation := f.command("RotateFileVaultKey"), uuid.New()
		if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by) VALUES($1,$2,$3,$4,$5,$6,$7,'in_flight',$8)`, rotation, f.device, f.enrolment, current, generation, f.keyID, command, f.owner); err != nil {
			t.Fatal(err)
		}
		f.ingest(f.device, f.enrolment, command, "RotateFileVaultKey", []byte{0x30, 0x80, 0, 0})
		f.ingest(f.device, f.enrolment, pre, "SecurityInfo", f.cms(thirdPRK))
		r, s := f.state(rotation)
		if r != "unknown_outcome" || s != "rotation_unknown_outcome" || f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, f.device) != 1 {
			t.Fatalf("pre-ack unknown-outcome report changed custody: %s/%s", r, s)
		}
		f.first(thirdPRK)
		r, _ = f.state(rotation)
		if r != "failed" {
			t.Fatalf("post-ack unknown-outcome rotation=%s", r)
		}
	})
}

func TestRotateRecipientMustMatchReplyKey(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	f.first(oldPRK)
	oldCert := f.cert
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := f.keys.Rotate(f.ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.keyID = newKey.ID
	f.cert, err = x509.ParseCertificate(newKey.DER)
	if err != nil {
		t.Fatal(err)
	}
	current, generation := f.current()
	command, rotation := f.command("RotateFileVaultKey"), uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by) VALUES($1,$2,$3,$4,$5,$6,$7,'in_flight',$8)`, rotation, f.device, f.enrolment, current, generation, newKey.ID, command, f.owner); err != nil {
		t.Fatal(err)
	}
	f.ingest(f.device, f.enrolment, command, "RotateFileVaultKey", syntheticCMS(t, oldCert, []byte(newPRK)))
	r, s := f.state(rotation)
	if r != "unknown_outcome" || s != "rotation_unknown_outcome" {
		t.Fatalf("wrong epoch rotate=%s/%s", r, s)
	}
	if n := f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='rotation_candidate'`, f.device); n != 0 {
		t.Fatalf("wrong epoch created %d candidates", n)
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.prk-escrow-rejected'`, fileVaultDeviceSubject(f.device)); n != 1 {
		t.Fatalf("wrong epoch rejection audits=%d", n)
	}
	// A retained decrypt-only epoch remains valid for an ordinary SecurityInfo.
	f.ingest(f.device, f.enrolment, f.command("SecurityInfo"), "SecurityInfo", syntheticCMS(t, oldCert, []byte(oldPRK)))
	r, _ = f.state(rotation)
	if r != "failed" {
		t.Fatalf("ordinary old-epoch read did not resolve uncertainty: %s", r)
	}
	_, validRotation := f.rotate(newPRK)
	r, s = f.state(validRotation)
	if r != "awaiting_confirmation" || s != "rotation_awaiting_confirmation" {
		t.Fatalf("bound new-epoch reply=%s/%s", r, s)
	}
}

func TestRotationFallbackRequiresPostCompletionCommand(t *testing.T) {
	t.Parallel()
	for _, sameDigest := range []bool{false, true} {
		t.Run(map[bool]string{false: "fresh_cms", true: "same_cms"}[sameDigest], func(t *testing.T) {
			f := newRepairFixture(t)
			f.first(oldPRK)
			_, rotation := f.rotate(newPRK)
			between := f.command("SecurityInfo")
			completionCMS := f.cms(newPRK)
			f.ingest(f.device, f.enrolment, f.command("SecurityInfo"), "SecurityInfo", completionCMS)
			r, _ := f.state(rotation)
			if r != "completed" {
				t.Fatalf("rotation=%s", r)
			}
			// Use database timestamps for this queued interleaving; the test
			// process clock can differ from PostgreSQL by a millisecond.
			if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE mdm_commands SET created_at=(SELECT acknowledged_at + interval '1 microsecond' FROM mdm_filevault_rotations WHERE id=$2) WHERE id=$1`, between, rotation); err != nil {
				t.Fatal(err)
			}
			cmsBytes := f.cms(newPRK)
			if sameDigest {
				cmsBytes = completionCMS
			}
			f.ingest(f.device, f.enrolment, between, "SecurityInfo", cmsBytes)
			if n := f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='previous'`, f.device); n != 1 {
				var created, completed time.Time
				var source uuid.UUID
				if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT c.created_at,r.completed_at,p.source_command_id FROM mdm_commands c CROSS JOIN mdm_filevault_rotations r CROSS JOIN mdm_filevault_prk_escrow p WHERE c.id=$1 AND r.id=$2 AND p.device_channel_id=$3 AND p.state='current'`, between, rotation, f.device).Scan(&created, &completed, &source); err != nil {
					t.Fatal(err)
				}
				t.Fatalf("pre-completion command shredded fallback; previous=%d created=%s completed=%s source=%s", n, created, completed, source)
			}
			f.ingest(f.device, f.enrolment, f.command("SecurityInfo"), "SecurityInfo", f.cms(newPRK))
			if n := f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='previous'`, f.device); n != 0 {
				t.Fatalf("post-completion command retained fallback; previous=%d", n)
			}
		})
	}
}

func TestRotationCompletionCreatesRequiredThirdPRKAnomaly(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	f.first(thirdPRK)
	f.first(oldPRK)
	f.ingestSecret(f.device, f.enrolment, f.command("SecurityInfo"), "SecurityInfo", SecretResult{UnexpectedSecretKey: true})
	_, rotation := f.rotate(newPRK)
	f.first(newPRK)
	r, _ := f.state(rotation)
	if r != "completed" {
		t.Fatalf("rotation=%s", r)
	}
	if n := f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held'`, f.device); n != 1 {
		t.Fatalf("held=%d", n)
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.escrow-anomaly' AND data->>'reason'='third_prk'`, fileVaultDeviceSubject(f.device)); n != 1 {
		t.Fatalf("third_prk audits=%d", n)
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.prk-shredded'`, fileVaultDeviceSubject(f.device)); n != 0 {
		t.Fatalf("shreds=%d", n)
	}
	f.first(newPRK)
	if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.escrow-anomaly' AND data->>'reason'='third_prk'`, fileVaultDeviceSubject(f.device)); n != 1 {
		t.Fatalf("duplicate third_prk audits=%d", n)
	}
	t.Run("capacity_precedes_transition", func(t *testing.T) {
		f := newRepairFixture(t)
		for i := 0; i < 10; i++ {
			if i%2 == 0 {
				f.first(oldPRK)
			} else {
				f.first(thirdPRK)
			}
		}
		if n := f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held'`, f.device); n != 8 {
			t.Fatalf("held prestate=%d", n)
		}
		_, rotation := f.rotate(newPRK)
		f.first(newPRK)
		r, _ := f.state(rotation)
		if r != "awaiting_confirmation" {
			t.Fatalf("at-capacity rotation=%s", r)
		}
		if n := f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='rotation_candidate'`, f.device); n != 1 {
			t.Fatalf("at-capacity candidate=%d", n)
		}
		if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.rotation-completed'`, fileVaultDeviceSubject(f.device)); n != 0 {
			t.Fatalf("partial completion audits=%d", n)
		}
	})
}

func TestConfirmedCMSCannotReplayAcrossDevices(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	firstCMS := f.cms(oldPRK)
	f.ingest(f.device, f.enrolment, f.command("SecurityInfo"), "SecurityInfo", firstCMS)
	secondCMS := f.cms(oldPRK)
	f.ingest(f.device, f.enrolment, f.command("SecurityInfo"), "SecurityInfo", secondCMS)
	other, otherEnrolment := "replay-"+uuid.NewString(), uuid.New()
	f.addDevice(other, otherEnrolment)
	f.ingest(other, otherEnrolment, f.command("SecurityInfo"), "SecurityInfo", secondCMS)
	if n := f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, other); n != 0 {
		t.Fatalf("confirmed CMS replay escrowed on another device: %d", n)
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.prk-escrow-rejected' AND data->>'reason'='cross_device_replay'`, fileVaultDeviceSubject(other)); n != 1 {
		t.Fatalf("replay audits=%d", n)
	}
	third, thirdEnrolment := "original-replay-"+uuid.NewString(), uuid.New()
	f.addDevice(third, thirdEnrolment)
	f.ingest(third, thirdEnrolment, f.command("SecurityInfo"), "SecurityInfo", firstCMS)
	if n := f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, third); n != 0 {
		t.Fatalf("original CMS replay escrowed=%d", n)
	}
	t.Run("rotation_confirmation", func(t *testing.T) {
		f := newRepairFixture(t)
		f.first(oldPRK)
		f.rotate(newPRK)
		confirmation := f.cms(newPRK)
		f.ingest(f.device, f.enrolment, f.command("SecurityInfo"), "SecurityInfo", confirmation)
		other, enrolment := "rotation-replay-"+uuid.NewString(), uuid.New()
		f.addDevice(other, enrolment)
		f.ingest(other, enrolment, f.command("SecurityInfo"), "SecurityInfo", confirmation)
		if n := f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, other); n != 0 {
			t.Fatalf("rotation confirmation replay escrowed=%d", n)
		}
	})
	t.Run("overlapping_transactions", func(t *testing.T) {
		f := newRepairFixture(t)
		f.first(oldPRK)
		confirmation := f.cms(oldPRK)
		firstCommand := f.command("SecurityInfo")
		firstTx, err := f.h.ApplicationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.service.Ingest(f.ctx, firstTx, IngestInput{DeviceChannelID: f.device, EnrolmentID: f.enrolment, CommandID: firstCommand, RequestType: "SecurityInfo", Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: confirmation, CMSPresent: true}, ReceivedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		other, enrolment := "overlap-"+uuid.NewString(), uuid.New()
		f.addDevice(other, enrolment)
		secondCommand := f.command("SecurityInfo")
		secondDone := make(chan error, 1)
		go func() {
			tx, err := f.h.ApplicationPool().Begin(f.ctx)
			if err != nil {
				secondDone <- err
				return
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			err = f.service.Ingest(f.ctx, tx, IngestInput{DeviceChannelID: other, EnrolmentID: enrolment, CommandID: secondCommand, RequestType: "SecurityInfo", Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: confirmation, CMSPresent: true}, ReceivedAt: time.Now().UTC()})
			if err == nil {
				err = tx.Commit(f.ctx)
			}
			secondDone <- err
		}()
		select {
		case err := <-secondDone:
			t.Fatalf("overlap completed before first commit: %v", err)
		case <-time.After(200 * time.Millisecond):
		}
		if err := firstTx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-secondDone; err != nil {
			t.Fatal(err)
		}
		if n := f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, other); n != 0 {
			t.Fatalf("overlap replay accepted=%d", n)
		}
	})
}

func TestCompletedRotationClearsRevealFlagAtomically(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	f.first(oldPRK)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_filevault_status SET revealed_since_rotation=true WHERE device_channel_id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	pre := f.command("SecurityInfo")
	_, rotation := f.rotate(newPRK)
	f.ingest(f.device, f.enrolment, pre, "SecurityInfo", f.cms(newPRK))
	var revealed bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT revealed_since_rotation FROM mdm_filevault_status WHERE device_channel_id=$1`, f.device).Scan(&revealed); err != nil {
		t.Fatal(err)
	}
	if !revealed {
		t.Fatal("stale pre-ack confirmation cleared reveal flag")
	}
	rollbackCommand := f.command("SecurityInfo")
	rollbackTx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.Ingest(f.ctx, rollbackTx, IngestInput{DeviceChannelID: f.device, EnrolmentID: f.enrolment, CommandID: rollbackCommand, RequestType: "SecurityInfo", Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: f.cms(newPRK), CMSPresent: true}, ReceivedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := rollbackTx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT revealed_since_rotation FROM mdm_filevault_status WHERE device_channel_id=$1`, f.device).Scan(&revealed); err != nil {
		t.Fatal(err)
	}
	r, _ := f.state(rotation)
	if !revealed || r != "awaiting_confirmation" {
		t.Fatalf("rollback changed state: revealed=%t rotation=%s", revealed, r)
	}
	f.first(newPRK)
	r, _ = f.state(rotation)
	if r != "completed" {
		t.Fatalf("rotation=%s", r)
	}
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT revealed_since_rotation FROM mdm_filevault_status WHERE device_channel_id=$1`, f.device).Scan(&revealed); err != nil {
		t.Fatal(err)
	}
	if revealed {
		t.Fatal("completed rotation kept old key reveal flag")
	}
}

func TestNotAppliedRotationRecordsOldKeyConfirmation(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	f.first(oldPRK)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_filevault_status SET revealed_since_rotation=true WHERE device_channel_id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	current, _ := f.current()
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE mdm_filevault_prk_escrow SET last_confirmed_at=clock_timestamp()-interval '7 days 1 hour',last_confirmed_command_id=source_command_id,last_confirmed_enrolment_id=enrolment_id WHERE id=$1`, current); err != nil {
		t.Fatal(err)
	}
	pre := f.command("SecurityInfo")
	_, rotation := f.rotate(newPRK)
	f.ingest(f.device, f.enrolment, pre, "SecurityInfo", f.cms(oldPRK))
	var before uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT last_confirmed_command_id FROM mdm_filevault_prk_escrow WHERE id=$1`, current).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before == pre {
		t.Fatal("pre-ack old key refreshed confirmation")
	}
	post := f.command("SecurityInfo")
	f.ingest(f.device, f.enrolment, post, "SecurityInfo", f.cms(oldPRK))
	r, s := f.state(rotation)
	if r != "failed" || s != "escrowed_verified" {
		t.Fatalf("not-applied=%s/%s", r, s)
	}
	var confirmed uuid.UUID
	var confirmedAt time.Time
	var enrolment uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT last_confirmed_command_id,last_confirmed_at,last_confirmed_enrolment_id FROM mdm_filevault_prk_escrow WHERE id=$1`, current).Scan(&confirmed, &confirmedAt, &enrolment); err != nil {
		t.Fatal(err)
	}
	if confirmed != post || enrolment != f.enrolment || time.Since(confirmedAt) > time.Minute {
		t.Fatalf("old key confirmation command=%s enrolment=%s age=%s", confirmed, enrolment, time.Since(confirmedAt))
	}
	var revealed bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT revealed_since_rotation FROM mdm_filevault_status WHERE device_channel_id=$1`, f.device).Scan(&revealed); err != nil {
		t.Fatal(err)
	}
	if !revealed {
		t.Fatal("failed rotation cleared old key reveal flag")
	}
}
