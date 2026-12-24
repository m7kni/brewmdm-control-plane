package mdm

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMDMRelationalModelLifecycleAndCertificateReplacement(t *testing.T) {
	ctx := context.Background()
	harness := startMDMSchema(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, serial_number, model_identifier, operating_system, os_version, apple_silicon, updated_at) VALUES ('device-channel', 'SERIAL-1', 'Mac15,6', 'macos', '15.6', true, $1)`, now); err != nil {
		t.Fatalf("insert MDM device: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users (user_channel_id, device_channel_id, short_name, updated_at) VALUES ('user-channel', 'device-channel', 'user', $1)`, now); err != nil {
		t.Fatalf("insert MDM user: %v", err)
	}
	deviceEnrolment, userEnrolment := testUUID(11), testUUID(12)
	for _, enrolment := range []struct {
		id, normalisedID, userID, kind string
	}{
		{id: deviceEnrolment.String(), normalisedID: "device-channel", kind: "device"},
		{id: userEnrolment.String(), normalisedID: "device-channel:user-channel", userID: "user-channel", kind: "user"},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, user_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, last_seen_at, updated_at) VALUES ($1,$2,'device-channel',NULLIF($3,''),$4,'com.apple.mgmt.test','push','token',true,1,$5,$5)`, enrolment.id, enrolment.normalisedID, enrolment.userID, enrolment.kind, now); err != nil {
			t.Fatalf("insert %s enrolment: %v", enrolment.kind, err)
		}
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false, token_update_tally=0, topic=NULL, push_magic=NULL, token_hex=NULL, last_seen_at=$1, updated_at=$1 WHERE device_channel_id='device-channel'`, now.Add(time.Minute)); err != nil {
		t.Fatalf("disable for Authenticate: %v", err)
	}
	var disabled, tallies int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT enabled AND token_update_tally=0 AND topic IS NULL AND push_magic IS NULL AND token_hex IS NULL), sum(token_update_tally) FROM mdm_enrolments WHERE device_channel_id='device-channel'`).Scan(&disabled, &tallies); err != nil || disabled != 2 || tallies != 0 {
		t.Fatalf("Authenticate state = disabled %d tally %d error %v, want 2 and 0", disabled, tallies, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=true, token_update_tally=token_update_tally+1, topic='com.apple.mgmt.test', push_magic='push', token_hex='token', ddm_declarations_token='declarations', ddm_client_capabilities='{"supports":true}'::jsonb, updated_at=$1 WHERE id=$2`, now.Add(2*time.Minute), deviceEnrolment); err != nil {
		t.Fatalf("enable from TokenUpdate: %v", err)
	}
	var deviceTally, userTally int
	var declarations *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT token_update_tally, ddm_declarations_token FROM mdm_enrolments WHERE id=$1`, deviceEnrolment).Scan(&deviceTally, &declarations); err != nil || deviceTally != 1 || declarations == nil {
		t.Fatalf("device DDM state = tally %d declarations %v error %v", deviceTally, declarations, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT token_update_tally FROM mdm_enrolments WHERE id=$1`, userEnrolment).Scan(&userTally); err != nil || userTally != 0 {
		t.Fatalf("user enrolment changed with device DDM state: tally %d error %v", userTally, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=true WHERE id=$1`, userEnrolment); err == nil {
		t.Fatal("enabled an enrolment without TokenUpdate credentials")
	}
	first, second, replacement := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	for _, digest := range [][]byte{first, second} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations (device_channel_id, certificate_sha256) VALUES ('device-channel',$1)`, digest); err != nil {
			t.Fatalf("insert certificate association: %v", err)
		}
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM mdm_certificate_auth_associations WHERE device_channel_id='device-channel'`); err != nil {
		t.Fatalf("replace certificate associations: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations (device_channel_id, certificate_sha256) VALUES ('device-channel',$1)`, replacement); err != nil {
		t.Fatalf("insert replacement certificate association: %v", err)
	}
	var associations int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_certificate_auth_associations WHERE device_channel_id='device-channel'`).Scan(&associations); err != nil || associations != 1 {
		t.Fatalf("replacement certificate associations = %d, error %v", associations, err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `DELETE FROM mdm_devices WHERE device_channel_id='device-channel'`); err != nil {
		t.Fatalf("delete MDM device: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_certificate_auth_associations`).Scan(&associations); err != nil || associations != 0 {
		t.Fatalf("certificate associations after device cascade = %d, error %v", associations, err)
	}
}

func TestMDMEscrowUsesInstanceDEKCiphertextAtRest(t *testing.T) {
	ctx := context.Background()
	harness := startMDMSchema(t)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id) VALUES ('escrow-device')`); err != nil {
		t.Fatalf("insert MDM device: %v", err)
	}
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instanceID, brewcrypto.NewEnvelopeStore(harness.ApplicationPool()), mdmTestCustody{key: bytes.Repeat([]byte{0x71}, brewcrypto.KeyBytes)}, cryptorand.Reader)
	if err != nil {
		t.Fatalf("NewInstanceDEKManager() error = %v", err)
	}
	recordID := testUUID(13).String()
	plaintext := bytes.Repeat([]byte{0x42}, 32)
	sealed, err := SealEscrow(ctx, manager, recordID, plaintext)
	if err != nil {
		t.Fatalf("SealEscrow() error = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_device_escrow (id, device_channel_id, token_kind, dek_generation, aad_version, nonce, ciphertext, tag) VALUES ($1,'escrow-device','bootstrap',$2,$3,$4,$5,$6)`, recordID, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
		t.Fatalf("persist encrypted escrow: %v", err)
	}
	var nonce, ciphertext, tag []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT nonce, ciphertext, tag FROM mdm_device_escrow WHERE id=$1`, recordID).Scan(&nonce, &ciphertext, &tag); err != nil {
		t.Fatalf("read persisted escrow: %v", err)
	}
	if bytes.Contains(bytes.Join([][]byte{nonce, ciphertext, tag}, nil), plaintext) {
		t.Fatal("persisted escrow contains plaintext")
	}
	opened, err := OpenEscrow(ctx, manager, recordID, EscrowCiphertext{DEKGeneration: sealed.DEKGeneration, AADVersion: sealed.AADVersion, Nonce: nonce, Ciphertext: ciphertext, Tag: tag})
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("OpenEscrow() = %d bytes, error %v", len(opened), err)
	}
	clear(opened)
	if _, err := OpenEscrow(ctx, manager, testUUID(14).String(), sealed); err == nil {
		t.Fatal("OpenEscrow() accepted ciphertext under another escrow record")
	}
}

func TestMDMCorrelationRecordsReferenceExistingAgentDevices(t *testing.T) {
	ctx := context.Background()
	harness := startMDMSchema(t)
	agentID := testUUID(15)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at) VALUES ($1,'agent','test','active',clock_timestamp())`, agentID); err != nil {
		t.Fatalf("insert agent device: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id) VALUES ('correlated'), ('verified'), ('uncorrelated'), ('conflict')`); err != nil {
		t.Fatalf("insert MDM devices: %v", err)
	}
	now := time.Now().UTC()
	for _, correlation := range []struct {
		device, status, confidence string
		agent                      any
	}{
		{device: "correlated", status: CorrelationHigh, confidence: "high", agent: agentID},
		{device: "verified", status: CorrelationVerified, confidence: "verified", agent: agentID},
		{device: "uncorrelated", status: CorrelationUncorrelated, confidence: "none", agent: nil},
		{device: "conflict", status: CorrelationConflict, confidence: "none", agent: nil},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations (id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at) VALUES ($1,$2,$3,$4,$5,'{}'::jsonb,$6,$7)`, uuid.New(), correlation.device, correlation.agent, correlation.status, correlation.confidence, bytes.Repeat([]byte{0x19}, 32), now); err != nil {
			t.Fatalf("persist %s correlation: %v", correlation.status, err)
		}
	}
	var high, verified, uncorrelated, conflict int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='high' AND agent_device_id=$1), count(*) FILTER (WHERE status='verified' AND agent_device_id=$1), count(*) FILTER (WHERE status='uncorrelated' AND agent_device_id IS NULL), count(*) FILTER (WHERE status='conflict' AND agent_device_id IS NULL) FROM mdm_agent_device_correlations`, agentID).Scan(&high, &verified, &uncorrelated, &conflict); err != nil || high != 1 || verified != 1 || uncorrelated != 1 || conflict != 1 {
		t.Fatalf("stored correlations high=%d verified=%d uncorrelated=%d conflict=%d error=%v", high, verified, uncorrelated, conflict, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_agent_device_correlations SET agent_device_id=$1 WHERE device_channel_id='uncorrelated'`, agentID); err == nil {
		t.Fatal("stored an uncorrelated result with an agent device")
	}
}

type mdmTestCustody struct{ key []byte }

func (custody mdmTestCustody) CurrentWrappingKey() (brewcrypto.WrappingKey, error) {
	return brewcrypto.WrappingKey{Version: 1, Material: append([]byte(nil), custody.key...)}, nil
}

func (custody mdmTestCustody) WrappingKey(version uint32) (brewcrypto.WrappingKey, error) {
	if version != 1 {
		return brewcrypto.WrappingKey{}, ErrEscrowUnavailable
	}
	return custody.CurrentWrappingKey()
}

func startMDMSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000040_endpoint_device.sql", "000000000180_mdm_enrolments.sql", "000000000182_mdm_credentials.sql"} {
		content, err := fs.ReadFile(os.DirFS("../../db/schema"), name)
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build MDM schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func testUUID(value byte) uuid.UUID {
	return uuid.UUID{0, 0, 0, 0, 0, 0, 64, value, 128, value, 0, 0, 0, 0, 0, value}
}
