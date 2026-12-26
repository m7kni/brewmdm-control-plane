package mdmcommandsuite

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock/activationlocktest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

const (
	activationLockEnrolment = "55555555-5555-4555-8555-555555555555"
	activationLockSentinel  = "SNTL9-ROUTE-BYPS-C0DE-NOT0-LOGD" //nolint:gosec // Test sentinel, not a credential.
)

type activationLockFixture struct {
	h           *testdb.Harness
	router      http.Handler
	token, csrf []byte
	device      string
	user        uuid.UUID
	service     *activationlock.Service
}

func newActivationLockFixture(t *testing.T, role string, escrow bool) activationLockFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startMDMDeclarationSyncHarness(t)
	f := activationLockFixture{h: h, token: bytes.Repeat([]byte{0x71}, 32), csrf: bytes.Repeat([]byte{0x72}, 32), device: "activation-lock-device", user: uuid.New()}
	session := uuid.New()
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", f.token)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", f.csrf)
	f.exec(t, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, f.user, role)
	f.exec(t, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, f.user, tokenDigest[:], csrfDigest[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), session)
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'ios','iPhone','iOS','26.1')`, f.device)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, activationLockEnrolment, f.device)
	f.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, activationLockEnrolment)
	var instance string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x48}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	if escrow {
		prepared, err := activationlock.Prepare(ctx, manager, []byte(activationLockSentinel))
		if err != nil {
			t.Fatal(err)
		}
		command := uuid.New()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": command.String(), "Command": map[string]any{"RequestType": activationlock.RequestType}})
		if err != nil {
			t.Fatal(err)
		}
		f.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'ActivationLockBypassCode',$3,clock_timestamp()+interval '1 day')`, command, command.String(), raw)
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = activationlock.Record(ctx, tx, prepared, activationlock.RecordInput{DeviceChannelID: f.device, EnrolmentID: uuid.MustParse(activationLockEnrolment), CommandID: command, CommandUUID: command, ReceivedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	router := chi.NewRouter()
	service := activationlock.NewService(h.ApplicationPool(), manager, audit.NewPostgresAppender())
	if err := httpapi.MountMDMActivationLockRoutes(router, httpapi.MDMActivationLockRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	f.router, f.service = router, service
	return f
}

func (f activationLockFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (f activationLockFixture) post(t *testing.T, path, body, key string) *httptest.ResponseRecorder {
	t.Helper()
	request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/enrolments/"+activationLockEnrolment+path, bytes.NewBufferString(body), f.token, f.csrf)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

func (f activationLockFixture) status(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	request := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/enrolments/"+activationLockEnrolment+"/activation-lock", nil, f.token, f.csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

func (f activationLockFixture) reveals(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.h.MigrationPool().QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-revealed'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

const revealPath = "/activation-lock/bypass-code/reveal"

// A reveal takes one closed reason and nothing else; the accepted one returns
// the current code uncached, is audited once, and the status never carries it.
func TestMDMActivationLockRevealRouteRequiresAClosedReason(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"owner", "admin"} {
		t.Run(role, func(t *testing.T) {
			f := newActivationLockFixture(t, role, true)
			for _, body := range []string{`{}`, `{"reasonCode":"because I said so"}`, `{"reasonCode":"other","note":"x"}`, `{"reasonCode":"` + activationLockSentinel + `"}`} {
				if response := f.post(t, revealPath, body, ""); response.Code != http.StatusBadRequest {
					t.Fatalf("malformed reveal %s = %d %s", body, response.Code, response.Body)
				}
			}
			if n := f.reveals(t); n != 0 {
				t.Fatalf("refused reveals audited: %d", n)
			}
			response := f.post(t, revealPath, `{"reasonCode":"device_recovery"}`, "")
			if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("reveal = %d cache=%q %s", response.Code, response.Header().Get("Cache-Control"), response.Body)
			}
			var revealed activationlock.Reveal
			if err := json.Unmarshal(response.Body.Bytes(), &revealed); err != nil || revealed.BypassCode != activationLockSentinel ||
				!revealed.EscrowCurrent || !strings.Contains(response.Body.String(), `"escrowCurrent":true`) {
				t.Fatalf("reveal body=%s err=%v", response.Body, err)
			}
			if n := f.reveals(t); n != 1 {
				t.Fatalf("reveal audits=%d", n)
			}
			status := f.status(t)
			if status.Code != http.StatusOK || strings.Contains(status.Body.String(), activationLockSentinel) || !strings.Contains(status.Body.String(), `"custody":"escrowed"`) {
				t.Fatalf("status = %d %s", status.Code, status.Body)
			}
		})
	}
}

func TestMDMActivationLockRevealRouteRefusesRolesWithoutTheCapability(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"operator", "auditor"} {
		t.Run(role, func(t *testing.T) {
			f := newActivationLockFixture(t, role, true)
			if response := f.post(t, revealPath, `{"reasonCode":"security_investigation"}`, ""); response.Code != http.StatusForbidden || f.reveals(t) != 0 {
				t.Fatalf("%s reveal = %d %s", role, response.Code, response.Body)
			}
			if response := f.post(t, "/activation-lock/policy", `{"allowedWhileSupervised":false}`, "activation-lock-role-0001"); response.Code != http.StatusForbidden {
				t.Fatalf("%s policy = %d %s", role, response.Code, response.Body)
			}
		})
	}
}

// The user Activation Lock setting stays Owner-only.
func TestMDMActivationLockPolicyRouteIsOwnerOnly(t *testing.T) {
	t.Parallel()
	admin := newActivationLockFixture(t, "admin", true)
	if response := admin.post(t, "/activation-lock/policy", `{"allowedWhileSupervised":false}`, "activation-lock-admin-0001"); response.Code != http.StatusForbidden {
		t.Fatalf("admin policy = %d %s", response.Code, response.Body)
	}
	f := newActivationLockFixture(t, "owner", false)
	if response := f.post(t, "/activation-lock/policy", `{"allowedWhileSupervised":true}`, "activation-lock-policy-0001"); response.Code != http.StatusConflict {
		t.Fatalf("allow without escrow = %d %s", response.Code, response.Body)
	}
	if response := f.post(t, "/activation-lock/policy", `{"allowedWhileSupervised":false}`, ""); response.Code != http.StatusBadRequest {
		t.Fatalf("missing key = %d", response.Code)
	}
	if response := f.post(t, "/activation-lock/policy", `{"allowedWhileSupervised":"no"}`, "activation-lock-policy-0002"); response.Code != http.StatusBadRequest {
		t.Fatalf("non-boolean = %d", response.Code)
	}
	if response := f.post(t, "/activation-lock/policy", `{"allowedWhileSupervised":false}`, "activation-lock-policy-0003"); response.Code != http.StatusAccepted {
		t.Fatalf("disallow = %d %s", response.Code, response.Body)
	}
	if response := f.post(t, revealPath, `{"reasonCode":"other"}`, ""); response.Code != http.StatusConflict {
		t.Fatalf("reveal without escrow = %d %s", response.Code, response.Body)
	}
	if response := f.status(t); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"custody":"not-watched"`) {
		t.Fatalf("status = %d %s", response.Code, response.Body)
	}
}

func TestMDMActivationLockServerRoutesRequireExplicitActionAndSource(t *testing.T) {
	t.Parallel()
	f := newActivationLockFixture(t, "owner", true)
	const path = "/activation-lock/server-bypass-code"
	for _, body := range []string{`{}`, `{"confirmed":false}`, `{"confirmed":true,"retryConfirmationId":"invalid"}`, `{"confirmed":true,"device":"other"}`} {
		if got := f.post(t, path, body, ""); got.Code != http.StatusBadRequest {
			t.Fatalf("invalid activation request returned %d", got.Code)
		}
	}
	if got := f.post(t, path, `{"confirmed":true}`, ""); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured provider returned %d", got.Code)
	}
	if got := f.post(t, path+"/reveal", `{"reasonCode":"other"}`, ""); got.Code != http.StatusConflict {
		t.Fatalf("server reveal with only device custody returned %d", got.Code)
	}
}

// #4330: through the mounted routes, an Owner reads why an iPhone cannot take
// organisation-linked Activation Lock and a refused request names the same
// closed reason, with no device or account identifier in either body.
func TestMDMActivationLockServerUnavailableReasonIsServedAndRefused(t *testing.T) {
	t.Parallel()
	f := newActivationLockFixture(t, "owner", false)
	f.service.WithServerProvider(func(context.Context, uuid.UUID, func(context.Context) error) (ade.ActivationLockAPI, func(), error) {
		t.Fatal("a refused request reached the provider")
		return nil, nil, nil
	})
	const path = "/activation-lock/server-bypass-code"
	check := func(name, reason string) {
		t.Helper()
		status := f.status(t)
		if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"serverUnavailable":"`+reason+`"`) || strings.Contains(status.Body.String(), "serverEligible") {
			t.Fatalf("%s: status = %d %s, want serverUnavailable %q", name, status.Code, status.Body, reason)
		}
		refused := f.post(t, path, `{"confirmed":true}`, "")
		var body map[string]any
		if err := json.Unmarshal(refused.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if refused.Code != http.StatusConflict || body["error"] != "invalid-state" || body["cause"] != reason {
			t.Fatalf("%s: refusal = %d %s, want 409 invalid-state cause %q", name, refused.Code, refused.Body, reason)
		}
		for _, private := range []string{f.device, activationLockEnrolment} {
			if strings.Contains(refused.Body.String(), private) {
				t.Fatalf("%s: refusal carries an identifier", name)
			}
		}
	}
	check("no Apple Business connection", "apple-business-not-connected")
	f.exec(t, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) SELECT 'mdm.appleBusiness.binding','"fixture-business@fixture"',1,$1,id,clock_timestamp() FROM sessions WHERE user_id=$1`, f.user)
	check("not enrolled through Automated Device Enrolment", "device-not-eligible")
}

type activationLockProvider struct{ requests []ade.ActivationLockRequest }

func (p *activationLockProvider) ActivationLock(_ context.Context, r ade.ActivationLockRequest) (ade.ActivationLockResult, error) {
	p.requests = append(p.requests, r)
	return ade.ActivationLockResult{Status: ade.ActivationLockSucceeded}, nil
}

// An Admin or Owner locks one iPhone to the organisation on the authority that
// changes the mdm.ade.activationLock setting, with no recent sign-in. The audit
// names the person and session. A role without it is refused before Apple is asked.
func TestMDMActivationLockServerRouteFollowsTheSettingAuthority(t *testing.T) {
	const serial = "SYNTHETIC-ROUTE-LOCK"
	for role, allowed := range map[string]bool{"owner": true, "admin": true, "operator": false, "auditor": false} {
		t.Run(role, func(t *testing.T) {
			f := newActivationLockFixture(t, role, false)
			credential := uuid.New()
			f.exec(t, `UPDATE mdm_devices SET authentication_generation=$1,serial_number=$2 WHERE device_channel_id=$3`, uuid.New(), serial, f.device)
			activationlocktest.SeedServerBinding(t, f.h, uuid.MustParse(activationLockEnrolment), f.device, credential, serial, "fixture-business", "fixture-ade", "fixture-org-device")
			f.exec(t, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) SELECT 'mdm.appleBusiness.binding','"fixture-business@fixture"',1,$1,id,clock_timestamp() FROM sessions WHERE user_id=$1`, f.user)
			f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '30 minutes'`)
			provider := &activationLockProvider{}
			f.service.WithServerProvider(func(ctx context.Context, _ uuid.UUID, guard func(context.Context) error) (ade.ActivationLockAPI, func(), error) {
				return provider, func() {}, guard(ctx)
			})
			response := f.post(t, "/activation-lock/server-bypass-code", `{"confirmed":true}`, "")
			var admitted, settled int
			if err := f.h.MigrationPool().QueryRow(t.Context(), `SELECT
 count(*) FILTER (WHERE event_type='mdm.activation-lock.server-code-admitted' AND data->>'sessionId'=(SELECT id::text FROM sessions WHERE user_id=$1)),
 count(*) FILTER (WHERE event_type='mdm.activation-lock.server-code-settled' AND data->>'outcome'='enabled')
FROM audit_events WHERE actor_user_id=$1 AND subject_id=$2`, f.user, activationLockEnrolment).Scan(&admitted, &settled); err != nil {
				t.Fatal(err)
			}
			if !allowed {
				if response.Code != http.StatusForbidden || len(provider.requests) != 0 || admitted != 0 || settled != 0 {
					t.Fatalf("lock = %d %s, requests=%d audits=%d/%d, want a refusal with no effect", response.Code, response.Body, len(provider.requests), admitted, settled)
				}
				return
			}
			if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != `"enabled"` || len(provider.requests) != 1 || provider.requests[0].Serial != serial || admitted != 1 || settled != 1 {
				t.Fatalf("lock = %d %s, requests=%d audits=%d/%d", response.Code, response.Body, len(provider.requests), admitted, settled)
			}
			// The same aged session cannot reveal the code it just made.
			if reveal := f.post(t, "/activation-lock/server-bypass-code/reveal", `{"reasonCode":"other"}`, ""); reveal.Code != http.StatusForbidden || f.reveals(t) != 0 {
				t.Fatalf("reveal on an aged session = %d %s", reveal.Code, reveal.Body)
			}
		})
	}
}
