package mdmcommandsuite

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/lostmode"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
)

func mintOperationFixture(t *testing.T, router http.Handler, cookie, csrf []byte, scopes ...string) apitoken.Minted {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"name": "Fixture agent", "scopes": scopes, "expiresAt": time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/access/api-tokens", bytes.NewBuffer(raw), cookie, csrf)
	operationFixtureBrowserHeaders(request)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, request)
	var minted apitoken.Minted
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &minted) != nil || minted.Secret == "" || minted.Token.ID == "" {
		t.Fatalf("fixture mint status %d, want 201 with credentials", w.Code)
	}
	return minted
}

func operationFixtureBrowserHeaders(r *http.Request) {
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", ownerEnrollmentTestOrigin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
}

func postOperationFixture(router http.Handler, token, path, body, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	return w
}

func TestAgentCredentialDeviceOperations(t *testing.T) {
	t.Parallel()
	f := newDestructiveRouteFixture(t, "owner")
	oidcSessions(t, f.h, f.user, 0)
	const mac = "73475282-2a9c-4092-a753-ca7f40455bc0"
	oidcExec(t, f.h, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('fixture-mac','macos','Mac','macOS','26.1')`)
	oidcExec(t, f.h, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,'fixture-mac','fixture-mac','device',true,true,'com.apple.mgmt.test','magic','aa',1)`, mac)
	oidcExec(t, f.h, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac)
	pool := f.h.ApplicationPool()
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions, appender := auth.NewStore(pool), audit.NewPostgresAppender()
	f.router = oidcRouter(t, httpapi.RouterConfig{
		APITokens:           &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens.EnableReadScopes(), ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMDestructive:      &httpapi.MDMDestructiveRoutesConfig{Sessions: sessions, Service: destructive.NewService(pool, appender, nil), ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMRemoteOperations: &httpapi.MDMRemoteOperationsRoutesConfig{Sessions: sessions, Service: remoteops.NewService(pool, appender), ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMLostMode:         &httpapi.MDMLostModeRoutesConfig{Sessions: sessions, Service: lostmode.NewService(pool, appender), ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	grant := mintOperationFixture(t, f.router, f.token, f.csrf, "agent:operations")
	other := mintOperationFixture(t, f.router, f.token, f.csrf, "agent:operations")
	scoped := mintOperationFixture(t, f.router, f.token, f.csrf, "fleet:read")
	oidcAge(t, f.h, f.user, 30*time.Minute)
	phone := "/api/v1/mdm/enrolments/" + destructiveEnrolment
	const key = "fixture-replay-key-0001"
	const rts = rtsConfirmedPrefix + rtsIntentFields + `}`
	if w := f.post(t, rtsConfirmedPrefix+browserSerialField+rtsIntentFields+`}`, key+"rts-aged"); w.Code != http.StatusForbidden {
		t.Errorf("aged browser RTS session = %d, want 403", w.Code)
	}
	if w := postOperationFixture(f.router, scoped.Secret, phone+"/destructive-commands", rts, key+"rts-scoped"); w.Code != http.StatusForbidden {
		t.Errorf("read-only credential RTS intent = %d, want 403", w.Code)
	}
	if w := postOperationFixture(f.router, grant.Secret, phone+"/destructive-commands", rts, key+"rts-operator"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not enrolled through Automated Device Enrollment") {
		t.Errorf("erase grant RTS intent = %d, want a named non-ADE refusal", w.Code)
	}
	personal := uuid.NewString()
	oidcExec(t, f.h, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('fixture-personal','ios','iPhone','iOS','27.0')`)
	oidcExec(t, f.h, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally)
		VALUES($1,'fixture-personal','fixture-personal','user-enrollment-device',true,false,'com.apple.mgmt.test','magic','aa',1)`, personal)
	if w := postOperationFixture(f.router, grant.Secret, "/api/v1/mdm/enrolments/"+personal+"/destructive-commands", strings.Replace(rts, destructiveEnrolment, personal, 1), key+"rts-personal"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "User Enrollment") {
		t.Errorf("User Enrollment RTS intent = %d, want a named refusal", w.Code)
	}
	cases := []struct{ command, enrolment, path, body, invalid, event string }{
		{"DeviceLock", destructiveEnrolment, phone + "/destructive-commands", destructiveLockBody, `{"command":"DeviceLock","confirmation":"wrong"}`, "mdm.destructive-command.requested"},
		{"EraseDevice", destructiveEnrolment, phone + "/destructive-commands", destructiveEraseBody, `{"command":"EraseDevice","confirmation":"wrong"}`, "mdm.destructive-command.requested"},
		{"RestartDevice", mac, "/api/v1/mdm/enrolments/" + mac + "/remote-operations", `{"command":"RestartDevice"}`, `{"command":"RestartDevice","userName":"not-allowed"}`, "mdm.remote-operation.requested"},
		{"EnableLostMode", destructiveEnrolment, phone + "/lost-mode", lostModeEnableBody, `{"command":"EnableLostMode"}`, "mdm.lost-mode.requested"},
	}
	// Lock, Erase and Restart require issued rights. Lost Mode instead needs
	// supervision, exercised separately below. Restore rights before queueing.
	oidcExec(t, f.h, `UPDATE mdm_issued_access_rights SET rights_mask=0 WHERE enrolment_id IN ($1,$2)`, destructiveEnrolment, mac)
	for _, tc := range cases {
		if tc.command == "EnableLostMode" {
			continue
		}
		if w := postOperationFixture(f.router, grant.Secret, tc.path, tc.body, key+tc.command); w.Code != http.StatusBadRequest {
			t.Errorf("%s without issued rights = %d, want 400", tc.command, w.Code)
		}
	}
	if got := f.commands(t); got != 0 {
		t.Fatalf("commands without issued rights = %d, want 0", got)
	}
	oidcExec(t, f.h, `UPDATE mdm_issued_access_rights SET rights_mask=8191 WHERE enrolment_id IN ($1,$2)`, destructiveEnrolment, mac)
	for _, tc := range cases {
		t.Run(tc.command, func(t *testing.T) {
			operationKey := key + tc.command
			if w := postOperationFixture(f.router, scoped.Secret, tc.path, tc.body, operationKey); w.Code != http.StatusForbidden {
				t.Errorf("scoped token status = %d, want 403", w.Code)
			}
			if w := postOperationFixture(f.router, grant.Secret, tc.path, tc.invalid, operationKey); w.Code != http.StatusBadRequest {
				t.Errorf("invalid command status = %d, want 400", w.Code)
			}
			first := postOperationFixture(f.router, grant.Secret, tc.path, tc.body, operationKey)
			var receipt struct {
				EnrolmentID string `json:"enrolmentId"`
				CommandUUID string `json:"commandUuid"`
				Command     string `json:"command"`
				State       string `json:"state"`
			}
			if first.Code != http.StatusAccepted || json.Unmarshal(first.Body.Bytes(), &receipt) != nil || receipt.EnrolmentID != tc.enrolment || receipt.Command != tc.command || receipt.CommandUUID == "" || receipt.State != "queued" {
				t.Fatalf("bearer command status %d, receipt %+v; want a queued %s", first.Code, receipt, tc.command)
			}
			replay := postOperationFixture(f.router, grant.Secret, tc.path, tc.body, operationKey)
			if replay.Code != http.StatusAccepted || !bytes.Equal(first.Body.Bytes(), replay.Body.Bytes()) {
				t.Fatalf("replay status %d did not return the stored receipt", replay.Code)
			}
			var rows int
			err := pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_events a JOIN api_agent_domain_events l ON l.event_id=a.id JOIN api_token_audit_events u ON u.id=l.use_event_id
JOIN mdm_commands c ON c.command_uuid=a.data->>'commandUuid' AND c.agent_use_id=u.id
JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=$6 AND q.state='queued'
WHERE a.event_type=$1 AND a.actor_user_id=$2 AND u.actor_user_id=$2 AND u.actor_token_id=$3 AND c.command_uuid=$4 AND c.request_type=$5
AND (a.event_type<>'mdm.destructive-command.requested' OR a.data->>'sessionKind'='agent-credential')`, tc.event, f.user, grant.Token.ID, receipt.CommandUUID, tc.command, receipt.EnrolmentID).Scan(&rows)
			if err != nil || rows != 1 {
				t.Fatalf("command and domain event linked to the same credential use: count %d, err %v", rows, err)
			}
		})
	}
	if got := f.commands(t); got != 4 {
		t.Fatalf("commands after four actions and replays = %d, want 4", got)
	}
	if w := postOperationFixture(f.router, grant.Secret, phone+"/destructive-commands", destructiveLockBody, key+"EraseDevice"); w.Code != http.StatusConflict {
		t.Errorf("different confirmation under a spent key: %d, want 409", w.Code)
	}
	if w := postOperationFixture(f.router, other.Secret, phone+"/destructive-commands", destructiveLockBody, key+"EraseDevice"); w.Code != http.StatusAccepted {
		t.Errorf("distinct credential with the same key: %d, want 202", w.Code)
	}
	oidcExec(t, f.h, `UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, destructiveEnrolment)
	if w := postOperationFixture(f.router, grant.Secret, phone+"/lost-mode", lostModeEnableBody, key+"ineligible"); w.Code != http.StatusBadRequest {
		t.Errorf("unsupervised Lost Mode status = %d, want 400", w.Code)
	}
	oidcAge(t, f.h, f.user, 0)
	request := ownerLogRequestWithCredentials(http.MethodDelete, "/api/v1/access/api-tokens/"+grant.Token.ID, nil, f.token, f.csrf)
	operationFixtureBrowserHeaders(request)
	request.Header.Del("Content-Type")
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, request)
	if w.Code != http.StatusNoContent {
		t.Fatalf("browser revocation = %d, want 204", w.Code)
	}
	for _, tc := range cases {
		if w := postOperationFixture(f.router, grant.Secret, tc.path, tc.body, key+tc.command); w.Code != http.StatusUnauthorized {
			t.Errorf("revoked credential %s replay = %d, want 401", tc.command, w.Code)
		}
	}
	// Leave the other token row live to test the live issuer authority lookup
	// itself: losing both Owner and Admin roles ends the grant (issue #89).
	oidcExec(t, f.h, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.user)
	for _, tc := range cases {
		if w := postOperationFixture(f.router, other.Secret, tc.path, tc.body, key+tc.command); w.Code != http.StatusForbidden {
			t.Errorf("demoted issuer's credential %s = %d, want 403", tc.command, w.Code)
		}
	}
	if w := postOperationFixture(f.router, other.Secret, phone+"/destructive-commands", destructiveLockBody, key+"EraseDevice"); w.Code != http.StatusForbidden {
		t.Errorf("demoted Owner's credential replay = %d, want 403", w.Code)
	}
	if got := f.commands(t); got != 5 {
		t.Fatalf("commands after refusals = %d, want 5", got)
	}
}

func TestAgentCredentialDeviceSecretsReveal(t *testing.T) {
	t.Parallel()
	f := newActivationLockFixture(t, "owner", true)
	oidcSessions(t, f.h, f.user.String(), 0)
	pool := f.h.ApplicationPool()
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	router := oidcRouter(t, httpapi.RouterConfig{
		APITokens:         &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMActivationLock: &httpapi.MDMActivationLockRoutesConfig{Sessions: sessions, Service: f.service, ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	plain := mintOperationFixture(t, router, f.token, f.csrf, "agent:operations")
	const reason = `{"reasonCode":"device_recovery"}`
	path := "/api/v1/mdm/enrolments/" + activationLockEnrolment + "/activation-lock/bypass-code"
	if w := postOperationFixture(router, plain.Secret, path+"/reveal", reason, ""); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), activationLockSentinel) {
		t.Fatalf("plain Owner grant reveal = %d; want 403 without a secret", w.Code)
	}
	grant := mintOperationFixture(t, router, f.token, f.csrf, "agent:operations", "agent:device-secrets")
	mint := func(scopeJSON string) *httptest.ResponseRecorder {
		body := `{"name":"Fixture secret grant","scopes":` + scopeJSON + `,"expiresAt":"` + time.Now().UTC().Add(time.Hour).Format(time.RFC3339) + `"}`
		r := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/access/api-tokens", bytes.NewBufferString(body), f.token, f.csrf)
		operationFixtureBrowserHeaders(r)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	if w := mint(`["agent:device-secrets"]`); w.Code != http.StatusBadRequest {
		t.Errorf("standalone Device secrets mint = %d, want 400", w.Code)
	}
	oidcAge(t, f.h, f.user.String(), 30*time.Minute)
	if code, cause := refusal(mint(`["agent:operations","agent:device-secrets"]`)); code != http.StatusForbidden || cause != stepUpRequired {
		t.Errorf("aged mint = %d %q, want step-up-required", code, cause)
	}
	if w := postOperationFixture(router, grant.Secret, path+"/reveal-challenge", reason, ""); w.Code != http.StatusNotFound {
		t.Fatalf("challenge = %d, want 404", w.Code)
	}
	if w := postOperationFixture(router, grant.Secret, path+"/reveal", `{"reasonCode":"device_recovery","challengeId":"not-allowed"}`, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bearer assertion fields = %d, want 400", w.Code)
	}
	if w := postOperationFixture(router, grant.Secret, path+"/reveal", reason, ""); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), activationLockSentinel) {
		t.Fatalf("opted-in reveal = %d, want a non-cacheable escrowed code", w.Code)
	}
	var count int
	err = pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_events a JOIN api_agent_domain_events l ON l.event_id=a.id JOIN api_token_audit_events u ON u.id=l.use_event_id
WHERE a.event_type='mdm.activation-lock.bypass-code-revealed' AND a.actor_user_id=$1 AND u.actor_user_id=$1 AND u.actor_token_id=$2
AND a.data->>'stepUp'='agent-credential' AND a.data->>'reasonCode'='device_recovery'
AND EXISTS(SELECT 1 FROM api_token_scopes s WHERE s.token_id=u.actor_token_id AND s.scope='agent:device-secrets')
AND position($3 in a.data::text)=0`, f.user, grant.Token.ID, activationLockSentinel).Scan(&count)
	if err != nil || count != 1 {
		t.Fatalf("linked secret-free reveal audit count %d: %v", count, err)
	}
}

func TestAgentCredentialFileVaultRevealAudit(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "owner")
	oidcSessions(t, f.h, f.user.String(), 0)
	pool := f.h.ApplicationPool()
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	spy := fvRevealSpy{manager: f.manager, opens: &f.opens, mu: &f.openedMu, records: &f.opened}
	router := oidcRouter(t, httpapi.RouterConfig{
		APITokens:          &httpapi.APITokenRoutesConfig{Sessions: auth.NewStore(pool), Service: tokens, ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMFileVaultReveal: &httpapi.MDMFileVaultRevealRoutesConfig{Service: filevault.NewRevealService(pool, spy), ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	plain := mintOperationFixture(t, router, f.token, f.csrf, "agent:operations")
	grant := mintOperationFixture(t, router, f.token, f.csrf, "agent:operations", "agent:device-secrets")
	escrow := f.escrows[fvRevealDevice]
	f.exec(t, `UPDATE mdm_filevault_prk_escrow SET last_confirmed_at=clock_timestamp(),last_confirmed_command_id=source_command_id,last_confirmed_enrolment_id=enrolment_id WHERE id=$1`, escrow)
	approvalPath := "/api/v1/mdm/enrolments/" + f.enrolments[fvRevealDevice].String() + "/filevault/reveal-approval"
	approvalPost := func(body string) *httptest.ResponseRecorder {
		r := ownerLogRequestWithCredentials(http.MethodPost, approvalPath, bytes.NewBufferString(body), f.token, f.csrf)
		operationFixtureBrowserHeaders(r)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	var draft filevault.AgentRevealReview
	w := approvalPost(`{"action":"review","credentialId":"` + grant.Token.ID + `","reasonCode":"device_recovery"}`)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &draft) != nil {
		t.Fatalf("review = %d", w.Code)
	}
	var approval filevault.AgentRevealApproval
	w = approvalPost(`{"action":"approve","reviewId":"` + draft.ReviewID.String() + `"}`)
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &approval) != nil {
		t.Fatalf("approve = %d", w.Code)
	}
	oidcAge(t, f.h, f.user.String(), 30*time.Minute)
	body := `{"approvalId":"` + approval.ApprovalID.String() + `"}`
	const route = "/api/v1/mdm/filevault/devices/" + fvRevealDevice + "/recovery-key/reveal"
	requireRefused := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status || strings.Contains(w.Body.String(), fvRevealSentinel) || f.reveals(t) != 0 || f.count(t, `SELECT count(*) FROM mdm_filevault_status WHERE revealed_since_rotation`) != 0 {
			t.Fatalf("FileVault refusal status = %d, want %d without a key, audit or reveal marker", w.Code, status)
		}
	}
	requireRefused(postOperationFixture(router, plain.Secret, route, body, ""), http.StatusForbidden)
	requireRefused(postOperationFixture(router, grant.Secret, "/api/v1/mdm/filevault/devices/"+fvRevealOther+"/recovery-key/reveal", body, ""), http.StatusForbidden)
	f.exec(t, `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=$2 WHERE id=$1`, grant.Token.ID, f.user)
	w = postOperationFixture(router, grant.Secret, route, body, "")
	if w.Code == http.StatusUnauthorized {
		requireRefused(w, http.StatusUnauthorized)
	} else {
		requireRefused(w, http.StatusForbidden)
	}
	f.exec(t, `UPDATE api_tokens SET revoked_at=NULL,revoked_by_user_id=NULL WHERE id=$1`, grant.Token.ID)
	f.exec(t, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.user)
	requireRefused(postOperationFixture(router, grant.Secret, route, body, ""), http.StatusForbidden)
	// The same issuer can use the existing approval as an Admin.
	f.exec(t, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, f.user)
	f.exec(t, `UPDATE mdm_filevault_agent_reveal_approvals SET reviewed_at='2000-01-01T00:00:00Z',approved_at='2000-01-01T00:00:01Z',expires_at='2000-01-01T00:00:02Z' WHERE handle=$1`, approval.ApprovalID)
	requireRefused(postOperationFixture(router, grant.Secret, route, body, ""), http.StatusForbidden)
	f.exec(t, `UPDATE mdm_filevault_agent_reveal_approvals SET expires_at=$2 WHERE handle=$1`, approval.ApprovalID, approval.ExpiresAt)
	f.exec(t, `UPDATE mdm_filevault_prk_escrow SET last_confirmed_at=clock_timestamp()-interval '8 days' WHERE id=$1`, escrow)
	requireRefused(postOperationFixture(router, grant.Secret, route, body, ""), http.StatusForbidden)
	f.exec(t, `UPDATE mdm_filevault_prk_escrow SET last_confirmed_at=clock_timestamp() WHERE id=$1`, escrow)
	// A replacement that is independently current, attested, and recent is
	// refused before opening. Restore only the synthetic row for the next case.
	replacement := uuid.New()
	f.exec(t, `UPDATE mdm_filevault_prk_escrow SET state='previous' WHERE id=$1`, escrow)
	f.exec(t, `INSERT INTO mdm_filevault_prk_escrow(id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state,source_authentication_generation,last_confirmed_at,last_confirmed_command_id,last_confirmed_enrolment_id)
 SELECT $1,device_channel_id,enrolment_id,2,source,source_command_id,recipient_key_id,$2,dek_generation,aad_version,nonce,ciphertext,tag,'current',source_authentication_generation,last_confirmed_at,last_confirmed_command_id,last_confirmed_enrolment_id FROM mdm_filevault_prk_escrow WHERE id=$3`,
		replacement, []byte(strings.Repeat("r", 32)), escrow)
	f.exec(t, `UPDATE mdm_filevault_status SET current_escrow_id=$2 WHERE device_channel_id=$1`, fvRevealDevice, replacement)
	requireRefused(postOperationFixture(router, grant.Secret, route, body, ""), http.StatusForbidden)
	f.exec(t, `UPDATE mdm_filevault_status SET current_escrow_id=$2 WHERE device_channel_id=$1`, fvRevealDevice, escrow)
	f.exec(t, `DELETE FROM mdm_filevault_prk_escrow WHERE id=$1`, replacement)
	f.exec(t, `UPDATE mdm_filevault_prk_escrow SET state='current' WHERE id=$1`, escrow)
	if opens := f.opens.Load(); opens != 0 {
		t.Fatalf("review, approve or refusal opened custody %d times", opens)
	}
	// Refuse writes to the credential-use link, not HTTP admission. A failure
	// to attribute a successful read must roll back both marker and consume.
	f.exec(t, `ALTER TABLE api_agent_domain_events ADD CONSTRAINT fixture_no_agent_event_link CHECK (false) NOT VALID`)
	requireRefused(postOperationFixture(router, grant.Secret, route, body, ""), http.StatusServiceUnavailable)
	f.exec(t, `ALTER TABLE api_agent_domain_events DROP CONSTRAINT fixture_no_agent_event_link`)
	if f.count(t, `SELECT count(*) FROM mdm_filevault_agent_reveal_approvals WHERE handle=$1`, approval.ApprovalID) != 1 {
		t.Fatal("failed audit consumed the approval")
	}
	w = postOperationFixture(router, grant.Secret, route, body, "")
	var result filevault.RevealedKey
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.RecoveryKey != fvRevealSentinel || result.DeviceChannelID != fvRevealDevice {
		t.Fatalf("opted-in FileVault reveal = %d, want the non-cacheable fixture key", w.Code)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events a JOIN api_agent_domain_events l ON l.event_id=a.id
JOIN api_token_audit_events u ON u.id=l.use_event_id
WHERE a.event_type='mdm.filevault.prk-revealed' AND a.actor_user_id=$1 AND u.actor_user_id=$1 AND u.actor_token_id=$2
AND u.request_operation='POST /api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal'
AND a.data->>'reasonCode'='device_recovery' AND position($3 in a.data::text)=0`, f.user, grant.Token.ID, fvRevealSentinel); n != 1 || f.reveals(t) != 1 {
		t.Fatalf("value-free FileVault audit and credential use matches = %d, want one", n)
	}
}
