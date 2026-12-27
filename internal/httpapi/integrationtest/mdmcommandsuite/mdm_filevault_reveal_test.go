package mdmcommandsuite

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

const (
	fvRevealDevice   = "filevault-reveal-device"
	fvRevealOther    = "filevault-reveal-other"
	fvRevealSentinel = "FVKY-SNTL-NOT0-LOGD-ROUT-E000" //nolint:gosec // Test sentinel, not a credential.
)

type fvRevealFixture struct {
	h                     *testdb.Harness
	router                http.Handler
	token, csrf           []byte
	otherToken, otherCSRF []byte
	session, otherSession uuid.UUID
	user                  uuid.UUID
	manager               *brewcrypto.InstanceDEKManager
	escrowKey             uuid.UUID
	generations           map[string]uuid.UUID
	enrolments            map[string]uuid.UUID
	escrows               map[string]uuid.UUID
	hooks                 fvRevealHooks
	opens                 atomic.Int64
	openedMu              sync.Mutex
	opened                []string
}

func (f *fvRevealFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (f *fvRevealFixture) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := f.h.MigrationPool().QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func newFVRevealFixture(t *testing.T, role string) *fvRevealFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startMDMDeclarationSyncHarness(t)
	f := &fvRevealFixture{h: h, token: bytes.Repeat([]byte{0x61}, 32), csrf: bytes.Repeat([]byte{0x62}, 32), otherToken: bytes.Repeat([]byte{0x63}, 32), otherCSRF: bytes.Repeat([]byte{0x64}, 32), user: uuid.New(), session: uuid.New(), otherSession: uuid.New(),
		generations: map[string]uuid.UUID{}, enrolments: map[string]uuid.UUID{}, escrows: map[string]uuid.UUID{}}
	f.exec(t, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, f.user, role)
	f.addSession(t, f.session, f.token, f.csrf)
	f.addSession(t, f.otherSession, f.otherToken, f.otherCSRF)
	var instance string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x49}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	if f.manager, err = brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if err = f.manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	f.escrowKey = uuid.New()
	f.exec(t, `INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',$2,$3,1,1,$4,$5,$6)`, f.escrowKey, []byte{1}, bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 12), []byte{4}, bytes.Repeat([]byte{5}, 16))
	for index, device := range []string{fvRevealDevice, fvRevealOther} {
		f.seedDevice(ctx, t, device, byte(index+1))
	}
	fvRevealMount(t, f)
	return f
}

func (f *fvRevealFixture) addSession(t *testing.T, id uuid.UUID, token, csrf []byte) {
	t.Helper()
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf)
	f.exec(t, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, id, f.user, tokenDigest[:], csrfDigest[:])
	testdb.SignIn(t.Context(), t, f.h.MigrationPool(), id)
}

// seedDevice makes an eligible MDM-only Mac: one canonical device enrolment,
// a live authentication generation and a current escrow attested in that
// generation. Route tests seed the provenance stamp through the owner
// connection because they prove the reveal, not the producer; the producer
// tests in internal/mdm/filevault write it only through signed Connect.
func (f *fvRevealFixture) seedDevice(ctx context.Context, t *testing.T, device string, marker byte) {
	t.Helper()
	enrolment, command, escrow, generation := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": command.String(), "Command": map[string]any{"RequestType": "SecurityInfo"}})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.1',$2)`, device, generation)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, enrolment, device)
	f.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 day')`, command, command.String(), raw)
	sealed, err := f.manager.SealMDMFileVaultPRK(ctx, escrow.String(), device, 1, []byte(fvRevealSentinel))
	if err != nil {
		t.Fatal(err)
	}
	fvInsertAttestedEscrow(t, f, escrow, device, enrolment, command, marker, sealed, generation)
	f.exec(t, `INSERT INTO mdm_filevault_status(device_channel_id,enrolment_id,state,current_escrow_id) VALUES($1,$2,'escrowed_verified',$3)`, device, enrolment, escrow)
	f.generations[device], f.enrolments[device], f.escrows[device] = generation, enrolment, escrow
}

func fvRevealRequest(token, csrf []byte, device, leaf, body string) *http.Request {
	request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/filevault/devices/"+device+"/recovery-key/"+leaf, bytes.NewBufferString(body), token, csrf)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	return request
}

func (f *fvRevealFixture) serve(request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

func (f *fvRevealFixture) postAs(t *testing.T, token, csrf []byte, device, leaf, body string) *httptest.ResponseRecorder {
	t.Helper()
	return f.serve(fvRevealRequest(token, csrf, device, leaf, body))
}

func (f *fvRevealFixture) post(t *testing.T, device, leaf, body string) *httptest.ResponseRecorder {
	t.Helper()
	return f.postAs(t, f.token, f.csrf, device, leaf, body)
}

// goPost sends one request on its own goroutine.
func (f *fvRevealFixture) goPost(token, csrf []byte, device, leaf, body string) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	request := fvRevealRequest(token, csrf, device, leaf, body)
	go func() { done <- f.serve(request) }()
	return done
}

const fvRevealBody = `{"reasonCode":"device_recovery"}`

func (f *fvRevealFixture) reveals(t *testing.T) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.prk-revealed'`)
}

// requireNoRevealEffects proves a refused reveal left everything as it was: no
// audit event and no marker.
func (f *fvRevealFixture) requireNoRevealEffects(t *testing.T) {
	t.Helper()
	if n := f.reveals(t); n != 0 {
		t.Fatalf("refused reveal audited %d reveals", n)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_filevault_status WHERE revealed_since_rotation`); n != 0 {
		t.Fatalf("refused reveal set %d markers", n)
	}
}

func requireGenericRefusal(t *testing.T, name string, response *httptest.ResponseRecorder) {
	t.Helper()
	if response.Code != http.StatusForbidden || response.Header().Get("Cache-Control") != "no-store" || strings.Contains(response.Body.String(), fvRevealSentinel) || !strings.Contains(response.Body.String(), `"forbidden"`) {
		t.Fatalf("%s = %d %s", name, response.Code, response.Body)
	}
}

func requireRevealedSentinel(t *testing.T, response *httptest.ResponseRecorder, device string) {
	t.Helper()
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("reveal = %d cache=%q %s", response.Code, response.Header().Get("Cache-Control"), response.Body)
	}
	var revealed filevault.RevealedKey
	if err := json.Unmarshal(response.Body.Bytes(), &revealed); err != nil || revealed.RecoveryKey != fvRevealSentinel || revealed.DeviceChannelID != device || revealed.PRKGeneration != 1 || revealed.PreviousRecoveryKey != nil || revealed.PreviousGeneration != nil {
		t.Fatalf("revealed generation=%d err=%v", revealed.PRKGeneration, err)
	}
}

// A session no provider proved reveals nothing, whatever its role holds.
func TestFileVaultRevealRouteRequiresAProvedSession(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"owner", "admin"} {
		t.Run(role, func(t *testing.T) {
			f := newFVRevealFixture(t, role)
			unproveSessions(t, f.h, f.user.String())
			requireGenericRefusal(t, "unproved "+role+" reveal", f.post(t, fvRevealDevice, "reveal", fvRevealBody))
			f.requireNoRevealEffects(t)
		})
	}
}

func TestFileVaultRevealRouteRefusesRolesWithoutTheCapability(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"operator", "auditor"} {
		t.Run(role, func(t *testing.T) {
			f := newFVRevealFixture(t, role)
			requireGenericRefusal(t, role+" reveal", f.post(t, fvRevealDevice, "reveal", fvRevealBody))
			f.requireNoRevealEffects(t)
		})
	}
	// Demotion committed while the reveal waits on the actor's user row.
	f := newFVRevealFixture(t, "admin")
	holder := f.hold(t, `UPDATE access_assignments SET role='auditor' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`, f.user)
	done := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
	f.waitBlockedBy(t, holder)
	holder.release(t)
	requireGenericRefusal(t, "demoted mid-wait", f.await(t, done))
	if n := f.reveals(t); n != 0 {
		t.Fatalf("demoted reveal audited %d", n)
	}
}

func TestFileVaultRevealRouteRefusesStaleOrRevokedSession(t *testing.T) {
	t.Parallel()
	for name, statement := range map[string]string{
		"expired":  `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`,
		"absolute": `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second',absolute_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`,
		"revoked":  `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFVRevealFixture(t, "owner")
			f.exec(t, statement, f.session)
			response := f.post(t, fvRevealDevice, "reveal", fvRevealBody)
			if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), fvRevealSentinel) {
				t.Fatalf("reveal = %d %s", response.Code, response.Body)
			}
			f.requireNoRevealEffects(t)
		})
	}
	t.Run("paired credentials", func(t *testing.T) {
		f := newFVRevealFixture(t, "owner")
		mixed := fvRevealRequest(f.token, f.otherCSRF, fvRevealDevice, "reveal", fvRevealBody)
		headerMismatch := fvRevealRequest(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
		headerMismatch.Header.Set("X-CSRF-Token", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
		duplicate := fvRevealRequest(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
		duplicate.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		missing := fvRevealRequest(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
		missing.Header.Del("X-CSRF-Token")
		for name, request := range map[string]*http.Request{"mixed pair": mixed, "header mismatch": headerMismatch, "duplicate cookie": duplicate, "missing header": missing} {
			if response := f.serve(request); response.Code != http.StatusUnauthorized {
				t.Fatalf("%s = %d %s", name, response.Code, response.Body)
			}
		}
		f.requireNoRevealEffects(t)
	})
}

// The previous key is never decrypted or returned (replaces the old
// include-previous test): only the current row is ever opened.
func TestFileVaultRevealNeverOpensThePreviousKey(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "owner")
	ctx := context.Background()
	previous := uuid.New()
	sealed, err := f.manager.SealMDMFileVaultPRK(ctx, previous.String(), fvRevealDevice, 2, []byte("FVKY-PREV-IOUS-KEY0-NOT0-SHWN"))
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO mdm_filevault_prk_escrow(id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state,source_authentication_generation) SELECT $1,device_channel_id,enrolment_id,2,source,source_command_id,recipient_key_id,$2,1,1,$3,$4,$5,'previous',source_authentication_generation FROM mdm_filevault_prk_escrow WHERE id=$6`, previous, bytes.Repeat([]byte{9}, 32), sealed.Nonce, sealed.Ciphertext, sealed.Tag, f.escrows[fvRevealDevice])
	response := f.post(t, fvRevealDevice, "reveal", fvRevealBody)
	requireRevealedSentinel(t, response, fvRevealDevice)
	if strings.Contains(response.Body.String(), "PREV") {
		t.Fatal("previous key left the server")
	}
	f.openedMu.Lock()
	opened := append([]string(nil), f.opened...)
	f.openedMu.Unlock()
	if len(opened) != 1 || opened[0] != f.escrows[fvRevealDevice].String() {
		t.Fatalf("opened records = %v", opened)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.prk-revealed' AND data->'fallbackGeneration'='null'::jsonb`); n != 1 {
		t.Fatalf("audits with null fallback = %d", n)
	}
}

// TestFileVaultRevealDoesNotRenewSession: a reveal does not touch the session,
// so it never slides the idle expiry.
func TestFileVaultRevealDoesNotRenewSession(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "owner")
	read := func() string {
		var value string
		if err := f.h.MigrationPool().QueryRow(context.Background(), `SELECT idle_expires_at::text||'|'||last_seen_at::text FROM sessions WHERE id=$1`, f.session).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	f.exec(t, `UPDATE sessions SET last_seen_at=clock_timestamp()-interval '10 minutes' WHERE id=$1`, f.session)
	before := read()
	requireRevealedSentinel(t, f.post(t, fvRevealDevice, "reveal", fvRevealBody), fvRevealDevice)
	if after := read(); after != before {
		t.Fatalf("session renewed: %s -> %s", before, after)
	}
}

// A reveal takes one closed reason and nothing else, a retired passkey
// assertion included; the accepted one is audited and marks only its device.
func TestFileVaultRevealRouteRequiresAClosedReason(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"owner", "admin"} {
		t.Run(role, func(t *testing.T) {
			f := newFVRevealFixture(t, role)
			for _, body := range []string{`{}`, `{"reasonCode":"because"}`, `{"reasonCode":"other","includePrevious":false}`, `{"reasonCode":"other","includePrevious":true}`, `{"reasonCode":"other","note":"x"}`, `{"reasonCode":"device_recovery","challengeId":"6b1f0a52-0d5e-4b8c-9a51-0c1d3f0e7a11","response":{"id":"AA","type":"public-key"}}`} {
				if response := f.post(t, fvRevealDevice, "reveal", body); response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), fvRevealSentinel) {
					t.Fatalf("malformed reveal %s = %d %s", body, response.Code, response.Body)
				}
			}
			f.requireNoRevealEffects(t)
			if n := f.opens.Load(); n != 0 {
				t.Fatalf("malformed reveals opened custody %d times", n)
			}
			requireRevealedSentinel(t, f.post(t, fvRevealDevice, "reveal", fvRevealBody), fvRevealDevice)
			if n := f.opens.Load(); n != 1 {
				t.Fatalf("one reveal opened custody %d times", n)
			}
			if n := f.reveals(t); n != 1 {
				t.Fatalf("reveal audits = %d", n)
			}
			if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.prk-revealed' AND actor_user_id=$1 AND data->>'reasonCode'='device_recovery' AND position($2 in data::text)=0`, f.user, fvRevealSentinel); n != 1 {
				t.Fatalf("audit shape rows = %d", n)
			}
			if n := f.count(t, `SELECT count(*) FROM mdm_filevault_status WHERE revealed_since_rotation AND device_channel_id=$1`, fvRevealDevice); n != 1 {
				t.Fatal("reveal did not set revealed_since_rotation")
			}
			if n := f.count(t, `SELECT count(*) FROM mdm_filevault_status WHERE revealed_since_rotation AND device_channel_id=$1`, fvRevealOther); n != 0 {
				t.Fatal("reveal marked another device")
			}
		})
	}
}

// Every ineligible clause and an unknown channel are refused with the same
// status, headers and body, so a refusal does not say why the device has no
// revealable key.
func TestFileVaultRevealRefusalDoesNotRevealEligibility(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "owner")
	shape := func(name, device string) string {
		t.Helper()
		response := f.post(t, device, "reveal", fvRevealBody)
		requireGenericRefusal(t, name, response)
		var decoded map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
			t.Fatalf("%s body: %v", name, err)
		}
		delete(decoded, "requestId")
		encoded, err := json.Marshal(decoded)
		if err != nil {
			t.Fatal(err)
		}
		return response.Header().Get("Cache-Control") + "|" + response.Header().Get("Content-Type") + "|" + string(encoded)
	}
	want := shape("unknown channel", "filevault-reveal-unknown")
	device := fvRevealDevice
	for name, statement := range map[string]string{
		"no source stamp":          `UPDATE mdm_filevault_prk_escrow SET source_authentication_generation=NULL WHERE device_channel_id=$1`,
		"old generation":           `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`,
		"no generation":            `UPDATE mdm_devices SET authentication_generation=NULL WHERE device_channel_id=$1`,
		"rotating":                 `UPDATE mdm_filevault_status SET state='rotation_awaiting_confirmation' WHERE device_channel_id=$1`,
		"unusable":                 `UPDATE mdm_filevault_status SET state='escrow_unusable' WHERE device_channel_id=$1`,
		"open anomaly":             `UPDATE mdm_filevault_status SET anomaly_open=true WHERE device_channel_id=$1`,
		"retention marker":         `UPDATE mdm_filevault_status SET retained_after_unenrolment_since=clock_timestamp() WHERE device_channel_id=$1`,
		"newer capacity rejection": `UPDATE mdm_filevault_status SET last_capacity_rejection_at=clock_timestamp()+interval '1 minute' WHERE device_channel_id=$1`,
		"checked out":              `UPDATE mdm_enrolments SET checked_out=true WHERE device_channel_id=$1`,
		"not a Mac":                `UPDATE mdm_devices SET platform='ios',model_family='iPhone' WHERE device_channel_id=$1`,
		"no current key":           `UPDATE mdm_filevault_status SET current_escrow_id=NULL WHERE device_channel_id=$1`,
	} {
		t.Run(name, func(t *testing.T) {
			f.exec(t, statement, device)
			if got := shape(name, device); got != want {
				t.Fatalf("%s = %s, want %s", name, got, want)
			}
			// Restore the eligible device for the next clause.
			f.exec(t, `UPDATE mdm_devices SET authentication_generation=$2,platform='macos',model_family='Mac' WHERE device_channel_id=$1`, device, f.generations[device])
			f.exec(t, `UPDATE mdm_enrolments SET checked_out=false WHERE device_channel_id=$1`, device)
			f.exec(t, `UPDATE mdm_filevault_prk_escrow SET source_authentication_generation=$2 WHERE device_channel_id=$1`, device, f.generations[device])
			f.exec(t, `UPDATE mdm_filevault_status SET state='escrowed_verified',anomaly_open=false,retained_after_unenrolment_since=NULL,last_capacity_rejection_at=NULL,current_escrow_id=$2 WHERE device_channel_id=$1`, device, f.escrows[device])
		})
	}
	f.requireNoRevealEffects(t)
	if n := f.opens.Load(); n != 0 {
		t.Fatalf("refusals opened custody %d times", n)
	}
	// The restored device is eligible, so the clauses above were the cause.
	requireRevealedSentinel(t, f.post(t, device, "reveal", fvRevealBody), device)
}

// Concurrent reveals inside one window are each audited.
func TestFileVaultConcurrentRevealsAreEachAudited(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "owner")
	holder := f.hold(t, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, f.user)
	first := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
	second := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
	f.waitBlockedCount(t, holder, 2)
	holder.release(t)
	requireRevealedSentinel(t, f.await(t, first), fvRevealDevice)
	requireRevealedSentinel(t, f.await(t, second), fvRevealDevice)
	if audits, opens := f.reveals(t), f.opens.Load(); audits != 2 || opens != 2 {
		t.Fatalf("audits = %d, opens = %d, want 2 each", audits, opens)
	}
}

// TestFileVaultRevealRefusesAgentsAndBearers covers the reveal mounted without
// agent approvals, before any database work: an admitted agent's own request is
// 401, an agent request carrying browser headers is 400, and any Authorization
// header is 400. TestAgentCredentialFileVaultRevealAudit covers the router that
// admits an agent with an approval.
func TestFileVaultRevealRefusesAgentsAndBearers(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "owner")
	admitted := func(request *http.Request) *http.Request {
		return request.WithContext(auth.WithAdmittedAgent(request.Context(), auth.Session{ID: f.session.String(), UserID: f.user.String(), Scope: auth.GeneralSession, AgentGrant: &auth.AgentGrant{}}))
	}
	agent := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/filevault/devices/"+fvRevealDevice+"/recovery-key/reveal", strings.NewReader(`{"approvalId":"`+uuid.NewString()+`"}`))
	agent.Header.Set("Content-Type", "application/json")
	if response := f.serve(admitted(agent)); response.Code != http.StatusUnauthorized {
		t.Fatalf("admitted agent = %d %s", response.Code, response.Body)
	}
	if response := f.serve(admitted(fvRevealRequest(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody))); response.Code != http.StatusBadRequest {
		t.Fatalf("admitted agent with browser headers = %d %s", response.Code, response.Body)
	}
	bearer := fvRevealRequest(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
	bearer.Header.Set("Authorization", "Bearer token")
	if response := f.serve(bearer); response.Code != http.StatusBadRequest {
		t.Fatalf("bearer = %d %s", response.Code, response.Body)
	}
	f.requireNoRevealEffects(t)
	if n := f.opens.Load(); n != 0 {
		t.Fatalf("agent or bearer opened custody %d times", n)
	}
}
