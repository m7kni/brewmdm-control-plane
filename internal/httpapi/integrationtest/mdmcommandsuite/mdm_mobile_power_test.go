package mdmcommandsuite

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

const mobilePowerEnrolment = "33333333-3333-4333-8333-333333333333"

func TestMDMMobilePowerQueue(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ model, role string }{{"iPhone", "owner"}, {"iPad", "admin"}, {"iPad", "operator"}, {"iPhone", "auditor"}} {
		t.Run(tc.model+"/"+tc.role, func(t *testing.T) {
			router, token, csrf, h, user := mobilePowerRouter(t, tc.model, tc.role)
			detail, _ := readMobilePower(t, router, token, csrf)
			for name, wantAvailable := range map[string]bool{
				"restart": tc.role != "auditor", "shutdown": tc.role == "owner" || tc.role == "admin",
			} {
				matches := 0
				for _, action := range detail.Actions {
					if action.Action != name {
						continue
					}
					matches++
					if action.Available != wantAvailable || (wantAvailable && action.Reason != nil) ||
						(!wantAvailable && (action.Reason == nil || !strings.Contains(*action.Reason, "permission"))) {
						t.Errorf("%s mobile %s = %+v, want available=%t or a permission refusal", tc.role, name, action, wantAvailable)
					}
				}
				if matches != 1 {
					t.Errorf("%s mobile %s: got %d action rows, want exactly one for the console response", tc.role, name, matches)
				}
			}
			post := func(command, key string) *httptest.ResponseRecorder {
				res := httptest.NewRecorder()
				router.ServeHTTP(res, remoteOperationRequest(token, csrf, `{"command":"`+command+`"}`, key))
				return res
			}
			effects := 0
			t.Run("restart", func(t *testing.T) {
				const key = "mobile-power-restart-0001"
				restart := post("RestartDevice", key)
				if tc.role == "auditor" {
					if code, cause := refusal(restart); code != http.StatusForbidden || cause == stepUpRequired {
						t.Fatalf("auditor restart = %d %q", code, cause)
					}
					assertRemoteEffects(t, h, 0)
					return
				}
				if restart.Code == http.StatusAccepted {
					effects++
				}
				receipt := assertMobilePowerQueued(t, h, user, "RestartDevice", restart)
				assertMobilePowerHistory(t, router, token, csrf, receipt)
				replay := post("RestartDevice", key)
				if replay.Code != restart.Code || replay.Body.String() != restart.Body.String() {
					t.Fatalf("restart replay = %d %s, first = %d %s", replay.Code, replay.Body, restart.Code, restart.Body)
				}
				assertRemoteEffects(t, h, effects)
			})
			t.Run("shutdown", func(t *testing.T) {
				const key = "mobile-power-shutdown-001"
				canShutDown := tc.role == "owner" || tc.role == "admin"
				code, cause := refusal(post("ShutDownDevice", key))
				if code != http.StatusForbidden || (cause == stepUpRequired) != canShutDown {
					t.Fatalf("aged shutdown = %d %q for %s", code, cause, tc.role)
				}
				assertRemoteEffects(t, h, effects)
				oidcAge(t, h, user, 0)
				shutdown := post("ShutDownDevice", key)
				if !canShutDown {
					if code, cause := refusal(shutdown); code != http.StatusForbidden || cause == stepUpRequired {
						t.Fatalf("fresh %s shutdown = %d %q", tc.role, code, cause)
					}
					assertRemoteEffects(t, h, effects)
					return
				}
				receipt := assertMobilePowerQueued(t, h, user, "ShutDownDevice", shutdown)
				assertMobilePowerHistory(t, router, token, csrf, receipt)
				assertRemoteEffects(t, h, effects+1)
			})
		})
	}
}

func TestMDMMobilePowerAvailabilityAndRefusal(t *testing.T) {
	t.Parallel()
	router, token, csrf, h, user := mobilePowerRouter(t, "iPad", "admin")
	oidcAge(t, h, user, 0)
	for _, tc := range []struct{ name, setup, reason string }{
		{"unsupervised", `UPDATE mdm_enrolments SET supervised=false`, "supervision"},
		{"unknown-supervision", `UPDATE mdm_enrolments SET supervised=NULL`, "supervision"},
		{"unsupported-version", `UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_devices SET os_version='10.2'`, "does not support"},
		{"missing-right", `UPDATE mdm_devices SET os_version='26.1'; UPDATE mdm_issued_access_rights SET rights_mask=1`, "access rights"},
		{"unbound", `UPDATE mdm_issued_access_rights SET rights_mask=8191; DELETE FROM mdm_certificate_auth_associations`, "signed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oidcExec(t, h, tc.setup)
			detail, body := readMobilePower(t, router, token, csrf)
			for action, command := range map[string]string{"restart": "RestartDevice", "shutdown": "ShutDownDevice"} {
				found := false
				for _, item := range detail.Actions {
					if item.Action != action {
						continue
					}
					found = true
					if item.Available || item.Reason == nil || !strings.Contains(*item.Reason, tc.reason) {
						t.Errorf("%s = %+v; want disabled for %s (%s)", action, item, tc.reason, body)
					}
				}
				if !found {
					t.Errorf("%s not shown in %s", action, body)
				}
				denied := httptest.NewRecorder()
				router.ServeHTTP(denied, remoteOperationRequest(token, csrf, `{"command":"`+command+`"}`, uuid.NewString()))
				if denied.Code != http.StatusBadRequest {
					t.Errorf("%s = %d %s; want 400", command, denied.Code, denied.Body)
				}
			}
			assertRemoteEffects(t, h, 0)
		})
	}
}

func TestMDMMobilePowerBearerAuthority(t *testing.T) {
	t.Parallel()
	for _, model := range []string{"iPhone", "iPad"} {
		t.Run(model, func(t *testing.T) {
			testMobilePowerBearerAuthority(t, model)
		})
	}
}

func testMobilePowerBearerAuthority(t *testing.T, model string) {
	t.Helper()
	router, token, csrf, h, user := mobilePowerRouter(t, model, "owner")
	oidcAge(t, h, user, 0)
	ownerGrant := mintOperationFixture(t, router, token, csrf, "agent:operations")
	scopedGrant := mintOperationFixture(t, router, token, csrf, "fleet:read")
	oidcAge(t, h, user, 30*time.Minute)
	const path = "/api/v1/mdm/enrolments/" + mobilePowerEnrolment + "/remote-operations"
	const restart = `{"command":"RestartDevice"}`
	const shutdown = `{"command":"ShutDownDevice"}`
	const shutdownKey = "fixture-mobile-shutdown-0001"
	const restartKey = "fixture-mobile-restart-0001"
	post := func(body, key string) *httptest.ResponseRecorder {
		return postOperationFixture(router, ownerGrant.Secret, path, body, key)
	}
	assertStatus := func(t *testing.T, label string, res *httptest.ResponseRecorder, status int) {
		t.Helper()
		if res.Code != status {
			t.Fatalf("%s: HTTP %d, want %d", label, res.Code, status)
		}
	}
	for _, body := range []string{restart, shutdown} {
		assertStatus(t, "read-only credential "+body, postOperationFixture(router, scopedGrant.Secret, path, body, uuid.NewString()), http.StatusForbidden)
	}
	assertRemoteEffects(t, h, 0)

	first := post(shutdown, shutdownKey)
	assertStatus(t, "eligible supervised mobile shutdown with Owner credential", first, http.StatusAccepted)
	receipt := assertMobilePowerQueued(t, h, user, "ShutDownDevice", first)
	var attributed int
	err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events a
JOIN api_agent_domain_events l ON l.event_id=a.id
JOIN api_token_audit_events u ON u.id=l.use_event_id
JOIN mdm_commands c ON c.agent_use_id=u.id AND c.command_uuid=a.data->>'commandUuid'
WHERE a.event_type='mdm.remote-operation.requested' AND a.subject_id=$1
  AND a.actor_user_id=$2 AND u.actor_user_id=$2 AND u.actor_token_id=$3
  AND u.operation='use' AND c.command_uuid=$4`, mobilePowerEnrolment, user, ownerGrant.Token.ID, receipt.CommandUUID.String()).Scan(&attributed)
	if err != nil || attributed != 1 {
		t.Fatalf("shutdown command and audit must share the exact Owner credential use: count %d, err %v", attributed, err)
	}
	replay := post(shutdown, shutdownKey)
	if replay.Code != first.Code || replay.Body.String() != first.Body.String() {
		t.Fatalf("shutdown replay = %d, want the original queued receipt", replay.Code)
	}
	assertStatus(t, "same key, different command", post(restart, shutdownKey), http.StatusConflict)
	assertMobilePowerQueued(t, h, user, "RestartDevice", post(restart, restartKey))
	assertRemoteEffects(t, h, 2)

	assertStatus(t, "missing idempotency key", post(shutdown, ""), http.StatusBadRequest)
	assertStatus(t, "unexpected command field", post(`{"command":"ShutDownDevice","userName":"fixture"}`, uuid.NewString()), http.StatusBadRequest)
	for _, tc := range []struct{ name, alter, restore string }{
		{"unsupervised", `UPDATE mdm_enrolments SET supervised=false`, `UPDATE mdm_enrolments SET supervised=true`},
		{"unsupported version", `UPDATE mdm_devices SET os_version='10.2'`, `UPDATE mdm_devices SET os_version='26.1'`},
		{"missing issued right", `UPDATE mdm_issued_access_rights SET rights_mask=1`, `UPDATE mdm_issued_access_rights SET rights_mask=8191`},
		{"revoked signer", `UPDATE mdm_scep_identities SET revoked_at=clock_timestamp()`, `UPDATE mdm_scep_identities SET revoked_at=NULL`},
	} {
		oidcExec(t, h, tc.alter)
		assertStatus(t, tc.name, post(shutdown, uuid.NewString()), http.StatusBadRequest)
		oidcExec(t, h, tc.restore)
	}
	oidcExec(t, h, `UPDATE mdm_devices SET platform='tvos',model_family='Apple TV',operating_system='tvOS'`)
	assertStatus(t, "unsupported platform", post(shutdown, uuid.NewString()), http.StatusBadRequest)
	oidcExec(t, h, `UPDATE mdm_devices SET platform='ios',model_family=$1,operating_system='iOS'`, model)

	// A failed link write must leave no command, queue row, audit or receipt.
	const rollbackKey = "fixture-mobile-audit-rollback"
	oidcExec(t, h, `ALTER TABLE api_agent_domain_events ADD CONSTRAINT fixture_refuse_mobile_power_link CHECK (false) NOT VALID`)
	assertStatus(t, "audit attribution write refused", post(shutdown, rollbackKey), http.StatusServiceUnavailable)
	assertRemoteEffects(t, h, 2)
	oidcExec(t, h, `ALTER TABLE api_agent_domain_events DROP CONSTRAINT fixture_refuse_mobile_power_link`)
	assertMobilePowerQueued(t, h, user, "ShutDownDevice", post(shutdown, rollbackKey))

	// The same credential follows the issuer to Admin, including on replay.
	oidcExec(t, h, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, user)
	assertStatus(t, "Admin restart replay", post(restart, restartKey), http.StatusAccepted)
	assertStatus(t, "Admin shutdown replay", post(shutdown, shutdownKey), http.StatusAccepted)
	assertMobilePowerQueued(t, h, user, "ShutDownDevice", post(shutdown, uuid.NewString()))
	oidcExec(t, h, `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, user)
	oidcAge(t, h, user, 0)
	revoke := ownerLogRequestWithCredentials(http.MethodDelete, "/api/v1/access/api-tokens/"+ownerGrant.Token.ID, nil, token, csrf)
	operationFixtureBrowserHeaders(revoke)
	revoke.Header.Del("Content-Type")
	revoked := httptest.NewRecorder()
	router.ServeHTTP(revoked, revoke)
	assertStatus(t, "browser revocation", revoked, http.StatusNoContent)
	for _, key := range []string{shutdownKey, uuid.NewString()} {
		assertStatus(t, "revoked credential shutdown", post(shutdown, key), http.StatusUnauthorized)
	}
	assertRemoteEffects(t, h, 4)
}

func mobilePowerGET(router http.Handler, token, csrf []byte, suffix string) *httptest.ResponseRecorder {
	req := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/enrolments/"+mobilePowerEnrolment+suffix, nil, token, csrf)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)
	return res
}

func assertMobilePowerHistory(t *testing.T, router http.Handler, token, csrf []byte, receipt remoteops.Receipt) {
	t.Helper()
	res := mobilePowerGET(router, token, csrf, "/commands?commandUuid="+receipt.CommandUUID.String())
	var page deviceread.CommandHistoryPage
	if err := json.Unmarshal(res.Body.Bytes(), &page); res.Code != http.StatusOK || err != nil || len(page.Commands) != 1 || page.NextCursor != nil ||
		page.Commands[0].CommandUUID != receipt.CommandUUID.String() || page.Commands[0].RequestType != receipt.Command || page.Commands[0].State != "queued" {
		t.Fatalf("command history for the exact receipt = %d %s, err=%v", res.Code, res.Body, err)
	}
}

func readMobilePower(t *testing.T, router http.Handler, token, csrf []byte) (deviceread.EnrolmentDetail, string) {
	t.Helper()
	res := mobilePowerGET(router, token, csrf, "")
	var detail deviceread.EnrolmentDetail
	if err := json.Unmarshal(res.Body.Bytes(), &detail); res.Code != http.StatusOK || err != nil {
		t.Fatalf("enrolment read = %d %s, err=%v", res.Code, res.Body, err)
	}
	return detail, res.Body.String()
}

func mobilePowerRouter(t *testing.T, model, role string) (http.Handler, []byte, []byte, *testdb.Harness, string) {
	t.Helper()
	_, token, csrf, h := remoteOperationsRouter(t, role)
	var user string
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT user_id FROM sessions`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	oidcSessions(t, h, user, 30*time.Minute)
	oidcExec(t, h, `UPDATE mdm_devices SET operating_system='iOS',platform='ios',model_family=$1,os_version='26.1'`, model)
	oidcExec(t, h, `UPDATE mdm_enrolments SET supervised=true`)
	// Synthetic persisted signer and issued profile relationship. No device or signing service runs.
	der := []byte("synthetic-mobile-power-identity")
	certificate, challenge := sha256.Sum256(der), sha256.Sum256([]byte("synthetic-mobile-power-profile"))
	oidcExec(t, h, `INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, challenge[:])
	oidcExec(t, h, `INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, challenge[:])
	oidcExec(t, h, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) SELECT $1,$2,device_channel_id,clock_timestamp()+interval '1 hour' FROM mdm_enrolments`, certificate[:], der)
	oidcExec(t, h, `INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, certificate[:], challenge[:])
	oidcExec(t, h, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) SELECT device_channel_id,$1 FROM mdm_enrolments`, certificate[:])
	pool := h.ApplicationPool()
	reads, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	return oidcRouter(t, httpapi.RouterConfig{
		APITokens:           &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens.EnableReadScopes(), ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMDevices:          &httpapi.MDMDeviceRoutesConfig{Sessions: sessions, Service: reads, ExpectedOrigin: ownerEnrollmentTestOrigin, Limits: limits, ResponseBytes: 1 << 20},
		MDMRemoteOperations: &httpapi.MDMRemoteOperationsRoutesConfig{Sessions: sessions, Service: remoteops.NewService(pool, audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin},
	}), token, csrf, h, user
}

func assertMobilePowerQueued(t *testing.T, h *testdb.Harness, user, command string, response *httptest.ResponseRecorder) remoteops.Receipt {
	t.Helper()
	var receipt remoteops.Receipt
	if err := json.Unmarshal(response.Body.Bytes(), &receipt); response.Code != http.StatusAccepted || err != nil || receipt.Command != command || receipt.EnrolmentID.String() != mobilePowerEnrolment || receipt.State != "queued" {
		t.Fatalf("%s receipt = %d %s, err=%v", command, response.Code, response.Body, err)
	}
	var wire []byte
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT c.raw_payload FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE c.command_uuid=$1 AND c.request_type=$2 AND q.enrolment_id=$3 AND q.state='queued'`, receipt.CommandUUID.String(), command, mobilePowerEnrolment).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		CommandUUID string
		Command     map[string]any
	}
	if err := plist.Unmarshal(wire, &payload); err != nil || payload.CommandUUID != receipt.CommandUUID.String() || len(payload.Command) != 1 || payload.Command["RequestType"] != command {
		t.Fatalf("%s command = %+v, err=%v", command, payload, err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='mdm.remote-operation.requested' AND actor_user_id=$1 AND subject_id=$2 AND data->>'commandUuid'=$3 AND data->>'command'=$4`, user, mobilePowerEnrolment, receipt.CommandUUID.String(), command).Scan(&count); err != nil || count != 1 {
		t.Fatalf("%s audit count = %d, err=%v", command, count, err)
	}
	return receipt
}
