package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

// A deliberately unconditional return body isolates the queue's authority
// check. The stored handoff is a precondition, not proof of operator admission.
type runtimeReturnBody struct {
	wifi  []byte
	token bool
}

func (r runtimeReturnBody) Materialise(_ context.Context, _ pgx.Tx, d command.SecretDelivery) ([]byte, error) {
	if d.RequestType == "DeviceLock" {
		return nil, command.ErrSecretUnavailable
	}
	payload := map[string]any{"Enabled": true, "WiFiProfileData": r.wifi}
	if r.token {
		payload["BootstrapToken"] = []byte("not-a-token")
	}
	return plist.Marshal(map[string]any{"CommandUUID": d.CommandUUID, "Command": map[string]any{"RequestType": "EraseDevice", "ReturnToService": payload}})
}

func TestSignedADEQualifiedReturnPoll(t *testing.T) {
	for _, scenario := range []string{"current", "stale-readback", "other-generation", "other-certificate", "web-sign-in", "other-wifi", "token-transfer", "ordinary-erase", "budget-current", "budget-stale", "migration-unheld", "migration-held", "credential-expired", "credential-mismatch", "credential-renewed"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			profile := ade.ProfileDefinition{ProfileName: "Return fixture", URL: "https://control.example.invalid/mdm/v1/ade/enroll", IsMandatory: true, IsSupervised: true}
			if scenario == "web-sign-in" {
				profile.ConfigurationWebURL = "https://control.example.invalid/mdm/v1/ade/auth"
			}
			profile.AwaitDeviceConfigured = scenario == "migration-held"
			lifetime := time.Hour
			var renewal *returnRenewalTrace
			if scenario == "credential-renewed" {
				renewal = &returnRenewalTrace{ready: make(chan struct{}), resume: make(chan struct{})}
			}
			if scenario == "credential-expired" || renewal != nil {
				lifetime = 10 * time.Second
			}
			f := newRuntimeADEFixtureForProfile(t, "ios", profile, lifetime, renewal)
			const device = "fixture-return"
			wifi := []byte("synthetic-return-wifi")
			material := runtimeReturnBody{wifi: wifi, token: scenario == "token-transfer"}
			if scenario == "other-wifi" {
				material.wifi = []byte("different-fixture-profile")
			}
			f.mount(t, material)
			cert, key := runtimeUserTokenSigner(t)
			f.seedUserTokenIdentity(ctx, t, cert, device)
			tr := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }), protocol.WithMDMURLs(f.server.URL+"/mdm/v1/connect", f.server.URL+"/mdm/v1/checkin"))
			encode := func(v any) []byte {
				t.Helper()
				b, err := plist.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			for _, msg := range []map[string]any{
				{"MessageType": "Authenticate", "UDID": device, "SerialNumber": "SERIAL", "ProductName": "iPhone12,1", "OSVersion": "27.0", "Topic": runtimeADEPushTopic},
				{"MessageType": "TokenUpdate", "UDID": device, "Topic": runtimeADEPushTopic, "PushMagic": "synthetic", "Token": []byte{1, 2, 3}},
			} {
				res, err := tr.DoCheckIn(ctx, bytes.NewReader(encode(msg)))
				if err != nil {
					t.Fatal(err)
				}
				if err := res.Body.Close(); err != nil {
					t.Fatal(err)
				}
				if res.StatusCode != 200 {
					t.Fatalf("signed %s status %d", msg["MessageType"], res.StatusCode)
				}
			}
			var target uuid.UUID
			if err := f.h.MigrationPool().QueryRow(ctx, `UPDATE mdm_enrolments SET supervised=true WHERE device_channel_id=$1 AND enabled AND ade RETURNING id`, device).Scan(&target); err != nil {
				t.Fatal(err)
			}
			exec := func(q string, args ...any) {
				t.Helper()
				tag, err := f.h.MigrationPool().Exec(ctx, q, args...)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("fixture: %v (%d rows)", err, tag.RowsAffected())
				}
			}
			// DeviceLock and EraseDevice share priority. Fifteen unavailable
			// sealed locks put discovery in the last slot of this poll.
			boundary := scenario == "budget-current" || scenario == "budget-stale"
			if boundary {
				for range 15 {
					lock, entry, name := uuid.New(), uuid.New(), uuid.NewString()
					placeholder := encode(map[string]any{"CommandUUID": name, "Command": map[string]any{"RequestType": "DeviceLock"}})
					exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceLock',$3,now()+interval '1 day')`, lock, name, placeholder)
					exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, entry, target, lock)
					exec(`INSERT INTO mdm_sealed_command_bodies(queue_id,command_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,1,1,$3,$4,$5)`, entry, lock, make([]byte, 12), []byte{1}, make([]byte, 16))
				}
			}
			commandID, queueID, id := uuid.New(), uuid.New(), uuid.NewString()
			plain := encode(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": "EraseDevice"}})
			exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'EraseDevice',$3,now()+interval '1 day')`, commandID, id, plain)
			exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, queueID, target, commandID)
			if scenario != "ordinary-erase" {
				actor, wifiID := uuid.New(), uuid.New()
				var other []byte
				if scenario == "other-certificate" {
					unrelated, _ := runtimeUserTokenSigner(t)
					f.seedUserTokenIdentity(ctx, t, unrelated, "")
					other = unrelated.Raw
				}
				exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
				exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,'example.test.return',$1,$2,sha256($2),ARRAY['com.apple.wifi.managed'],'raw_upload')`, wifiID, wifi)
				exec(`INSERT INTO mdm_rts_successor_handoffs(id,command_id,mode,predecessor_enrolment_id,device_channel_id,
 predecessor_authentication_generation,predecessor_certificate_sha256,predecessor_ade_challenge_sha256,wifi_profile_id,wifi_profile_sha256,
 approved_by,approved_session_id,created_at,expires_at)
 SELECT $1,$2,'ade',$3,d.device_channel_id,CASE WHEN $4 THEN $5 ELSE d.authentication_generation END,COALESCE(sha256($9::bytea),b.current_certificate_sha256),b.challenge_sha256,p.id,p.raw_sha256,
 $6,$7,now(),now()+interval '1 hour' FROM mdm_devices d JOIN mdm_ade_enrolment_bridges b USING(device_channel_id) CROSS JOIN mdm_profiles p
 WHERE b.state='active' AND b.actual_enrolment_id=$3 AND p.id=$8`, uuid.New(), commandID, target, scenario == "other-generation", uuid.New(), actor, uuid.New(), wifiID, other)
			}
			if scenario == "credential-expired" || scenario == "credential-mismatch" || renewal != nil {
				testCredentialReturnProgress(ctx, t, f, tr, target, queueID, device, scenario == "credential-expired", renewal)
				return
			}
			migration := scenario == "migration-unheld" || scenario == "migration-held"
			if migration || scenario == "stale-readback" || scenario == "ordinary-erase" || scenario == "budget-stale" {
				prepared, err := f.prep.credentials.Prepare(ctx)
				if err != nil {
					t.Fatal(err)
				}
				facts := prepared.Facts()
				prepared.Close()
				store, err := adesync.NewPostgresStore(f.pool)
				if err != nil {
					t.Fatal(err)
				}
				attempt, err := store.BeginSync(ctx, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version})
				if err != nil {
					t.Fatal(err)
				}
				if migration {
					defer attempt.Close(ctx)
					// A later readback adds a deadline without changing the assignment.
					if err := attempt.Reset(ctx); err != nil {
						t.Fatal(err)
					}
					p, status, deadline := "profile", ade.ProfileStatus("assigned"), time.Now().UTC().Add(time.Hour)
					if err := attempt.Apply(ctx, []ade.Device{{SerialNumber: "SERIAL", ProfileUUID: &p, ProfileStatus: &status, MDMMigrationDeadline: &deadline}}, time.Now()); err != nil {
						t.Fatal(err)
					}
					if err := attempt.Commit(ctx, adesync.Cursor{Value: "migration-readback", ObservedAt: time.Now()}); err != nil {
						t.Fatal(err)
					}
				} else {
					attempt.Close(ctx)
				}
			}
			idle := encode(map[string]any{"Status": "Idle", "UDID": device})
			if boundary {
				first, err := tr.DoReportResultsAndFetchNext(ctx, bytes.NewReader(idle))
				if err != nil {
					t.Fatal(err)
				}
				n, err := io.Copy(io.Discard, first.Body)
				if err := first.Body.Close(); err != nil {
					t.Fatal(err)
				}
				if err != nil || first.StatusCode != 200 || n != 0 {
					t.Fatalf("last-slot ADE discovery did not commit progress: status=%d bytes=%d err=%v", first.StatusCode, n, err)
				}
				var progressed bool
				if err := f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolment_queue q
 JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_command_queue_alarms a ON a.queue_id=q.id AND a.alarm_kind=q.park_reason
 WHERE q.enrolment_id=$1 AND c.request_type='DeviceLock' AND q.state='parked' AND q.park_reason='secret-unavailable')=15
 AND EXISTS(SELECT 1 FROM mdm_enrolment_queue WHERE id=$2 AND state='queued' AND attempts=0)`, target, queueID).Scan(&progressed); err != nil || !progressed {
					t.Fatal("first poll must commit fifteen parks and leave the return unoffered", err)
				}
			}
			res, err := tr.DoReportResultsAndFetchNext(ctx, bytes.NewReader(idle))
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := res.Body.Close(); err != nil {
					t.Error(err)
				}
			}()
			body, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != 200 {
				t.Fatalf("signed fetch status=%d err=%v", res.StatusCode, err)
			}
			var state string
			if err := f.pool.QueryRow(ctx, `SELECT state FROM mdm_enrolment_queue WHERE id=$1`, queueID).Scan(&state); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "ordinary-erase":
				if state != "in_flight" || !bytes.Equal(plain, body) {
					t.Fatal("unrelated ADE readback blocked ordinary erase")
				}
			case "current", "budget-current", "migration-held":
				var wire struct {
					CommandUUID string
					Command     struct {
						RequestType     string
						ReturnToService struct {
							Enabled         bool
							WiFiProfileData []byte
						}
					}
				}
				if state != "in_flight" || plist.Unmarshal(body, &wire) != nil || wire.CommandUUID != id || wire.Command.RequestType != "EraseDevice" || !wire.Command.ReturnToService.Enabled || !bytes.Equal(wire.Command.ReturnToService.WiFiProfileData, wifi) {
					t.Fatalf("current signed ADE return was not offered: %s", state)
				}
			case "migration-unheld":
				if state != "parked" || bytes.Contains(body, []byte("EraseDevice")) {
					t.Fatal("signed poll offered migration return without a Setup Assistant hold")
				}
			default:
				if state != "parked" || bytes.Contains(body, []byte("EraseDevice")) {
					t.Fatal("signed poll offered a return without current unattended ADE authority")
				}
			}
		})
	}
}

// The device reports an earlier result on the same poll that encounters
// the unusable return. Only authenticated expiry may consume that result
// and advance to the unrelated ordinary erase behind the return.
func testCredentialReturnProgress(ctx context.Context, t *testing.T, f *runtimeADEFixture, tr *protocol.Transport, target, returnID uuid.UUID, device string, expired bool, renewal *returnRenewalTrace) {
	t.Helper()
	pool := f.h.MigrationPool()
	seed := func(kind string, inFlight bool) (uuid.UUID, string, []byte) {
		t.Helper()
		cmd, entry, name := uuid.New(), uuid.New(), uuid.NewString()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": name, "Command": map[string]any{"RequestType": kind}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')`, cmd, name, kind, raw); err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts)
 SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,CASE WHEN $4 THEN 'in_flight' ELSE 'queued' END,
 CASE WHEN $4 THEN clock_timestamp() END,CASE WHEN $4 THEN 1 ELSE 0 END FROM mdm_enrolment_queue WHERE enrolment_id=$2`, entry, target, cmd, inFlight); err != nil {
			t.Fatal(err)
		}
		return entry, name, raw
	}
	previous, answer, _ := seed("RestartDevice", true)
	ordinary, _, want := seed("EraseDevice", false)
	if expired || renewal != nil {
		// Wait for the actual sealed token, not merely the database projection.
		var cutoff, now time.Time
		if err := pool.QueryRow(ctx, `SELECT expires_at,clock_timestamp() FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&cutoff, &now); err != nil {
			t.Fatal(err)
		}
		timer := time.NewTimer(cutoff.Sub(now) + time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-timer.C:
		}
	} else {
		// An expired-looking projection which disagrees with authenticated
		// custody must remain retryable rather than permanently parking work.
		if _, err := pool.Exec(ctx, `UPDATE mdm_instance_credentials SET expires_at=clock_timestamp()-interval '1 minute' WHERE credential_kind='ade-token'`); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := plist.Marshal(map[string]any{"Status": "Acknowledged", "UDID": device, "CommandUUID": answer})
	if err != nil {
		t.Fatal(err)
	}
	var status int
	var body []byte
	if renewal != nil {
		status, body, err = renewal.poll(ctx, t, f, tr, raw, target)
	} else {
		status, body, err = fetchCredentialReturn(ctx, tr, raw)
	}
	if err != nil {
		t.Fatal(err)
	}
	var prior, returned, next string
	var recorded bool
	if err := pool.QueryRow(ctx, `SELECT p.state,r.state,n.state,EXISTS(SELECT 1 FROM mdm_command_results WHERE queue_id=p.id AND status='Acknowledged')
 FROM mdm_enrolment_queue p,mdm_enrolment_queue r,mdm_enrolment_queue n WHERE p.id=$1 AND r.id=$2 AND n.id=$3`, previous, returnID, ordinary).Scan(&prior, &returned, &next, &recorded); err != nil {
		t.Fatal(err)
	}
	if expired {
		if status != 200 || !bytes.Equal(body, want) || prior != "acknowledged" || !recorded || returned != "parked" || next != "in_flight" {
			t.Fatalf("expired ADE credential blocked signed queue progress: status=%d prior=%s return=%s next=%s", status, prior, returned, next)
		}
	} else if status != 503 || len(body) != 0 || prior != "in_flight" || recorded || returned != "queued" || next != "queued" {
		if renewal != nil {
			t.Fatal("superseded ADE expiry permanently advanced the signed queue")
		}
		t.Fatal("unverified credential failure consumed the report or advanced the queue")
	}
}

// Stop the second signed transaction before target locks, after the first
// selection rolled back and preparation authenticated the expired token.
type returnRenewalTrace struct {
	discovered, stopped atomic.Bool
	ready, resume       chan struct{}
}

func (r *returnRenewalTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL == `SELECT mode FROM mdm_rts_successor_handoffs WHERE command_id=$1` {
		r.discovered.Store(true)
	}
	if data.SQL == `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1` && r.discovered.Load() && r.stopped.CompareAndSwap(false, true) {
		close(r.ready)
		select {
		case <-r.resume:
		case <-ctx.Done():
		}
	}
	return ctx
}
func (*returnRenewalTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// The caller that sends the signed request owns the body until it closes.
// Only the status and response bytes cross the goroutine boundary.
func fetchCredentialReturn(ctx context.Context, tr *protocol.Transport, raw []byte) (int, []byte, error) {
	res, err := tr.DoReportResultsAndFetchNext(ctx, bytes.NewReader(raw))
	if err != nil {
		if res != nil && res.Body != nil {
			err = errors.Join(err, res.Body.Close())
		}
		return 0, nil, err
	}
	body, readErr := io.ReadAll(res.Body)
	return res.StatusCode, body, errors.Join(readErr, res.Body.Close())
}

func (r *returnRenewalTrace) poll(ctx context.Context, t *testing.T, f *runtimeADEFixture, tr *protocol.Transport, raw []byte, target uuid.UUID) (int, []byte, error) {
	t.Helper()
	pool := f.h.ApplicationPool()
	preparation, err := ade.NewCredentialPreparation(pool, f.factory, f.factory.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	custody, err := ade.NewPreparedTokenCustody(pool, preparation)
	if err != nil {
		t.Fatal(err)
	}
	before, err := custody.Coordinates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var status int
	var body []byte
	var pollErr error
	pollCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	defer func() {
		cancel()
		<-done
	}()
	go func() {
		defer close(done)
		status, body, pollErr = fetchCredentialReturn(pollCtx, tr, raw)
	}()
	func() {
		defer close(r.resume)
		select {
		case <-r.ready:
		case <-done:
			t.Fatal("signed poll did not reselect the expired return")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		token := runtimeADEToken(t, time.Hour)
		defer clear(token)
		if err := custody.Import(ctx, token, "", f.wire); err != nil {
			t.Fatal(err)
		}
		after, err := custody.Coordinates(ctx)
		if err != nil || before.Version == after.Version {
			t.Fatal("renewal did not change generation", err)
		}
		var active bool
		if err := pool.QueryRow(ctx, `SELECT enabled AND ade AND NOT checked_out FROM mdm_enrolments WHERE id=$1`, target).Scan(&active); err != nil || !active {
			t.Fatal("same-server renewal lost ADE eligibility", err)
		}
	}()
	select {
	case <-done:
		return status, body, pollErr
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
}
