package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

func TestMDMRuntimeAcknowledgesOnlyCurrentADEMacUserToken(t *testing.T) {
	f := newRuntimeADEFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	const device = "fixture-mac"
	const user = "E9B0E010-0000-4000-8000-000000000001"
	cert, key := runtimeUserTokenSigner(t)
	f.seedUserTokenIdentity(ctx, t, cert, device)
	unrelatedCert, unrelatedKey := runtimeUserTokenSigner(t)
	f.seedUserTokenIdentity(ctx, t, unrelatedCert, "")
	client := &http.Client{Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
		recorder := httptest.NewRecorder()
		f.router.ServeHTTP(recorder, r)
		return recorder.Result(), nil
	})}
	transport := func(cert *x509.Certificate, key crypto.PrivateKey) *protocol.Transport {
		opts := []protocol.TransportOption{protocol.WithClient(client), protocol.WithMDMURLs(f.server.URL+"/mdm/v1/connect", f.server.URL+"/mdm/v1/checkin")}
		if cert != nil {
			opts = append(opts, protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }))
		}
		return protocol.NewTransport(opts...)
	}
	issued := transport(cert, key)
	encode := func(message any) []byte {
		t.Helper()
		raw, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	send := func(t *testing.T, sender *protocol.Transport, raw []byte, status int, causes ...string) {
		t.Helper()
		observed, signals := obstest.CaptureDeviceSignals(ctx, t)
		response, err := sender.DoCheckIn(observed, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := response.Body.Close(); err != nil {
				t.Errorf("close check-in response body: %v", err)
			}
		}()
		n, err := io.Copy(io.Discard, response.Body)
		if err != nil || response.StatusCode != status || n != 0 {
			t.Errorf("check-in status=%d bytes=%d err=%v, want %d empty", response.StatusCode, n, err, status)
		}
		signals.RequireCauses(t, "mdm-checkin", causes...)
	}
	topic := runtimeADEPushTopic
	userToken := func(udid, topic string) []byte {
		return encode(map[string]any{"MessageType": "TokenUpdate", "UDID": udid, "UserID": user, "UserShortName": "fixture-user", "UserLongName": "Fixture User", "NotOnConsole": false, "Topic": topic, "PushMagic": "fixture-user-magic", "Token": []byte{4, 5, 6}})
	}
	t.Run("device Authenticate", func(t *testing.T) {
		send(t, issued, encode(map[string]any{"MessageType": "Authenticate", "UDID": device, "SerialNumber": "SERIAL", "ProductName": "MacBookPro18,2", "OSVersion": "27.0", "Topic": topic}), http.StatusOK)
	})
	t.Run("user cannot activate pending bridge", func(t *testing.T) {
		send(t, issued, userToken(device, topic), http.StatusBadRequest, "checkin-service-unauthenticated")
	})
	t.Run("device TokenUpdate", func(t *testing.T) {
		send(t, issued, encode(map[string]any{"MessageType": "TokenUpdate", "UDID": device, "Topic": topic, "PushMagic": "fixture-device-magic", "Token": []byte{1, 2, 3}}), http.StatusOK)
	})
	var generation uuid.UUID
	if err := f.pool.QueryRow(ctx, `SELECT d.authentication_generation FROM mdm_devices d JOIN mdm_ade_enrolment_bridges b USING (device_channel_id)
 JOIN mdm_enrolments e ON e.id=b.actual_enrolment_id WHERE d.device_channel_id=$1 AND d.platform='macos' AND b.state='active'
 AND e.enabled AND e.token_hex='010203' AND e.topic=$2`, device, topic).Scan(&generation); err != nil {
		t.Fatalf("device activation did not commit: %v", err)
	}
	snapshot := func() string {
		t.Helper()
		var state string
		if err := f.pool.QueryRow(ctx, `SELECT jsonb_build_object(
 'devices',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.device_channel_id) FROM mdm_devices d),
 'enrolments',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM mdm_enrolments e),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.user_channel_id) FROM mdm_users u),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.id) FROM mdm_commands c),
 'queue',(SELECT jsonb_agg(to_jsonb(q) ORDER BY q.enrolment_id,q.queue_position) FROM mdm_enrolment_queue q),
 'escrow',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.id) FROM mdm_device_escrow s),
 'rights',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.enrolment_id) FROM mdm_issued_access_rights r),
 'bridges',(SELECT jsonb_agg(to_jsonb(b) ORDER BY b.challenge_sha256) FROM mdm_ade_enrolment_bridges b))::text`).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	for _, tc := range []struct {
		name   string
		sender *protocol.Transport
		body   []byte
		cause  string
	}{
		{"unsigned", transport(nil, nil), userToken(device, topic), "checkin-signature-missing"},
		{"signed malformed plist", issued, []byte("synthetic malformed plist"), "checkin-decode-refused"},
		{"wrong device", issued, userToken("fixture-other-device", topic), "checkin-authorization-refused"},
		{"unrelated issued identity", transport(unrelatedCert, unrelatedKey), userToken(device, topic), "checkin-authorization-refused"},
		{"wrong topic", issued, userToken(device, "com.apple.mgmt.fixture-other-topic"), "checkin-service-unauthenticated"},
		{"current user update", issued, userToken(device, topic), ""},
		{"current user retry", issued, userToken(device, topic), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := snapshot()
			if tc.cause == "" {
				send(t, tc.sender, tc.body, http.StatusOK)
			} else {
				send(t, tc.sender, tc.body, http.StatusBadRequest, tc.cause)
			}
			if snapshot() != before {
				t.Fatal("user check-in changed token, lifecycle, escrow or command state")
			}
		})
	}
	t.Run("user Connect cannot fetch device work", func(t *testing.T) {
		before := snapshot()
		body := encode(map[string]any{"UDID": device, "UserID": user, "Status": "Idle"})
		response, err := issued.DoReportResultsAndFetchNext(ctx, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := response.Body.Close(); err != nil {
				t.Errorf("close Connect response body: %v", err)
			}
		}()
		n, err := io.Copy(io.Discard, response.Body)
		if err != nil || response.StatusCode != http.StatusBadRequest || n != 0 || snapshot() != before {
			t.Fatalf("user Connect status=%d bytes=%d err=%v, want empty refusal and no changes", response.StatusCode, n, err)
		}
	})
	t.Run("stale authentication generation", func(t *testing.T) {
		// Advance only the current generation. The retained issued signer still
		// passes transport authentication, but is not current for the bridge.
		if _, err := f.pool.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, device, uuid.New()); err != nil {
			t.Fatal(err)
		}
		before := snapshot()
		send(t, issued, userToken(device, topic), http.StatusBadRequest, "checkin-service-unauthenticated")
		if snapshot() != before {
			t.Fatal("stale generation changed persisted state")
		}
		if _, err := f.pool.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, device, generation); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("terminal bridge", func(t *testing.T) {
		send(t, issued, encode(map[string]any{"MessageType": "CheckOut", "UDID": device, "Topic": topic}), http.StatusOK)
		var state string
		if err := f.pool.QueryRow(ctx, `SELECT state FROM mdm_ade_enrolment_bridges WHERE claimed_udid=$1`, device).Scan(&state); err != nil || state != "checked-out" {
			t.Fatalf("check-out did not commit: state=%s err=%v", state, err)
		}
		before := snapshot()
		send(t, issued, userToken(device, topic), http.StatusBadRequest, "checkin-service-unauthenticated")
		if snapshot() != before {
			t.Fatal("terminal bridge changed persisted state")
		}
	})
	t.Run("revoked identity", func(t *testing.T) {
		digest := sha256.Sum256(cert.Raw)
		if _, err := f.pool.Exec(ctx, `UPDATE mdm_scep_identities SET revoked_at=clock_timestamp() WHERE certificate_sha256=$1`, digest[:]); err != nil {
			t.Fatal(err)
		}
		before := snapshot()
		send(t, issued, userToken(device, topic), http.StatusBadRequest, "checkin-signature-refused")
		if snapshot() != before {
			t.Fatal("revoked identity changed persisted state")
		}
	})
}

func runtimeUserTokenSigner(t *testing.T) (*x509.Certificate, crypto.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// Seed only the persisted trust preconditions for an issued fixture. The
// mounted production check-in performs Authenticate and activation itself.
func (f *runtimeADEFixture) seedUserTokenIdentity(ctx context.Context, t *testing.T, cert *x509.Certificate, device string) {
	t.Helper()
	var prepared *ade.PreparedCredential
	var err error
	if device != "" {
		prepared, err = f.prep.credentials.Prepare(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer prepared.Close()
	}
	tx, err := f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	_, challenge, err := enrol.ReserveProfileIssuance(ctx, tx, enrol.AccessRights, now)
	if err != nil {
		t.Fatal(err)
	}
	signer := sha256.Sum256(cert.Raw)
	exec(`UPDATE mdm_scep_challenges SET consumed_at=$2 WHERE digest=$1`, challenge[:], now)
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, signer[:], cert.Raw, cert.NotAfter)
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, signer[:], challenge[:])
	if prepared != nil {
		facts := prepared.Facts()
		evidence, err := adesync.ReadBridgeAssignment(ctx, tx, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}, "SERIAL", "profile")
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline)
 VALUES($1,$2,$3,$4,'profile','SERIAL',$5,'brewmdm.ade.machineinfo.signed-claim-lineage.v1',$1,$1,$1,'{}',$6,$7,$7::timestamptz+interval '15 minutes')`, challenge[:], facts.ServerID, facts.Reference, facts.Version, device, enrol.AccessRights, now)
		exec(`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,kind,state,occurred_at) VALUES($1,1,'reserved','reserved',$2)`, challenge[:], now)
		exec(`INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,updated_at) VALUES($1,$2,'SERIAL',$3,1,'reserved',$4)`, challenge[:], facts.ServerID, device, now)
		exec(`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,previous_revision,kind,state,initial_certificate_sha256,current_certificate_sha256,occurred_at) VALUES($1,2,1,'issued','reserved',$2,$2,$3)`, challenge[:], signer[:], now)
		exec(`UPDATE mdm_ade_enrolment_bridges SET revision=2,initial_certificate_sha256=$2,current_certificate_sha256=$2 WHERE challenge_sha256=$1`, challenge[:], signer[:])
		exec(`INSERT INTO mdm_ade_bridge_admissions(challenge_sha256,revision,envelope_revision,credential_expires_at,receipt_id,baseline_receipt_id,readback_receipt_id,assignment_intent_id,assignment_receipt_id,sync_started_at,sync_completed_at,checked_at)
 SELECT $1,v.revision,e.envelope_revision,$2,$3,$4,h.receipt_id,a.intent_id,r.assignment_receipt_id,$5,$6,clock_timestamp()
 FROM instance_dek_envelopes e JOIN mdm_ade_bridge_readbacks h ON h.server_id=$7 AND h.serial_number='SERIAL'
 JOIN mdm_ade_profile_assignments a ON a.server_id=h.server_id AND a.serial_number=h.serial_number AND a.profile_uuid='profile'
 JOIN mdm_ade_bridge_assignment_receipts r ON r.intent_id=a.intent_id AND r.serial_number=a.serial_number CROSS JOIN (VALUES(1),(2)) v(revision) WHERE e.singleton`,
			challenge[:], facts.ExpiresAt, evidence.ReceiptID, evidence.BaselineReceiptID, evidence.SyncStartedAt, evidence.SyncCompletedAt, facts.ServerID)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
