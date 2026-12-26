package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/micromdm/plist"
)

func TestProductionFileVaultAgentApproval(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	tokens, err := newServingAPITokenService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	console := startFirstOwnerConsole(ctx, t, h, idp, fileVaultServingEnvironment(idp.server.URL, "production"), func(routes *httpapi.RouterConfig) {
		routes.APITokens = &httpapi.APITokenRoutesConfig{Sessions: routes.BrowserSessions, Service: tokens, ExpectedOrigin: firstOwnerOrigin}
	})
	// The reserved subject can use the browser reveal but is not eligible
	// to approve one for an agent. Seed an ordinary assigned Owner on the
	// same startup-bound provider, as in the scoped credential rotation proof.
	ownerID := uuid.New()
	if tag, err := h.ApplicationPool().Exec(ctx, `WITH person AS (
		INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id
	), fixture_owner AS (
		INSERT INTO access_assignments(user_id,role,role_source,limited)
		SELECT id,'owner','local',false FROM person RETURNING user_id AS id
	) INSERT INTO oidc_identities (connection_id, issuer, subject, user_id, state)
	SELECT c.id, c.issuer, $2, u.id, 'active' FROM oidc_connections c CROSS JOIN fixture_owner u
	WHERE c.state='active'`, ownerID, ordinaryOIDCOwnerSubject); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("assign the synthetic ordinary Owner: %v", err)
	}
	owner := console.signIn(ordinaryOIDCOwnerSubject)
	console.confirmIdentityProvider(owner, ordinaryOIDCOwnerSubject)
	mint := func(name string, scoped bool) apitoken.Minted {
		t.Helper()
		scopes := `"agent:operations"`
		if scoped {
			scopes += `,"agent:device-secrets"`
		}
		input := `{"name":"` + name + `","scopes":[` + scopes + `],"expiresAt":"` + time.Now().UTC().Add(time.Hour).Format(time.RFC3339) + `"}`
		response := console.browserRequest(owner, http.MethodPost, "/api/v1/access/api-tokens", input)
		var minted apitoken.Minted
		if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &minted) != nil || minted.Secret == "" || minted.Token.CreatedByUserID != ownerID.String() {
			t.Fatalf("synthetic mint = %d, want 201", response.Code)
		}
		return minted
	}
	grant, wrongGrant, plain := mint("fixture selected", true), mint("fixture other", true), mint("fixture ungranted", false)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatalf("synthetic approval fixture: %v", err)
		}
	}
	const device = "fixture-reviewed-mac"
	const otherDevice = "fixture-other-mac"
	const marker = "synthetic approval fixture, not a recovery key"
	recipient := uuid.New()
	exec(`INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',$2,$3,1,1,$4,$5,$6)`, recipient, []byte{1}, bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 12), []byte{4}, bytes.Repeat([]byte{5}, 16))
	seed := func(channel string) (enrolment, generation, escrow uuid.UUID) {
		t.Helper()
		enrolment, generation, escrow, command := uuid.New(), uuid.New(), uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.1',$2)`, channel, generation)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, enrolment, channel)
		payload, err := plist.Marshal(map[string]any{"CommandUUID": command.String(), "Command": map[string]any{"RequestType": "SecurityInfo"}})
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := console.waveFour.mdmCustody.SealMDMFileVaultPRK(ctx, escrow.String(), channel, 1, []byte(marker))
		if err != nil {
			t.Fatal("seal synthetic fixture marker")
		}
		exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 day')`, command, command.String(), payload)
		exec(`INSERT INTO mdm_filevault_prk_escrow(id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state,source_authentication_generation,last_confirmed_at,last_confirmed_command_id,last_confirmed_enrolment_id)
 VALUES($1,$2,$3,1,'security_info',$4,$5,$6,1,1,$7,$8,$9,'current',$10,clock_timestamp(),$4,$3)`, escrow, channel, enrolment, command, recipient, bytes.Repeat([]byte{6}, 32), sealed.Nonce, sealed.Ciphertext, sealed.Tag, generation)
		exec(`INSERT INTO mdm_filevault_status(device_channel_id,enrolment_id,state,current_escrow_id) VALUES($1,$2,'escrowed_verified',$3)`, channel, enrolment, escrow)
		return enrolment, generation, escrow
	}
	enrolment, generation, escrow := seed(device)
	otherEnrolment, _, _ := seed(otherDevice)
	detailPath := "/api/v1/mdm/enrolments/" + enrolment.String()
	approvalPath := detailPath + "/filevault/reveal-approval"
	otherApprovalPath := "/api/v1/mdm/enrolments/" + otherEnrolment.String() + "/filevault/reveal-approval"
	requireApprovalOffer := func(account consoleAccount, actor string, want bool) {
		t.Helper()
		var detail struct {
			FileVaultReveal *struct {
				DeviceChannelID string `json:"deviceChannelId"`
				Offer           *bool  `json:"agentRevealApprovalAvailable"`
			} `json:"fileVaultReveal"`
		}
		status := console.call(account, http.MethodGet, detailPath, "", &detail)
		if status != http.StatusOK || detail.FileVaultReveal == nil {
			t.Fatalf("%s: production enrolment GET = %d, browser FileVault locator present = %t", actor, status, detail.FileVaultReveal != nil)
		}
		if detail.FileVaultReveal.DeviceChannelID != device {
			t.Fatalf("%s: browser locator addressed the wrong device", actor)
		}
		offer := detail.FileVaultReveal.Offer
		if want && (offer == nil || !*offer) || !want && offer != nil {
			t.Fatalf("%s: agent approval offer present = %t, enabled = %t, want present and enabled = %t", actor, offer != nil, offer != nil && *offer, want)
		}
	}
	requireApprovalOffer(owner, "ordinary Owner", true)
	requireApprovalOffer(console.signIn(oidcOnlySubject), "emergency Owner", false)
	reviewBody := func(token apitoken.Minted) string {
		return `{"action":"review","credentialId":"` + token.Token.ID + `","reasonCode":"device_recovery"}`
	}
	assertRefusal := func(response *httptest.ResponseRecorder, status int) {
		t.Helper()
		if response.Code != status || strings.Contains(response.Body.String(), marker) {
			t.Fatalf("fixture request = %d, want %d without key material", response.Code, status)
		}
	}
	if status := console.call(owner, http.MethodPost, "/api/v1/session/step-up/end", "{}", nil); status != http.StatusOK {
		t.Fatalf("end elevation = %d", status)
	}
	response := console.browserRequest(owner, http.MethodPost, approvalPath, reviewBody(grant))
	assertRefusal(response, http.StatusForbidden)
	if !strings.Contains(response.Body.String(), `"error":"step-up-required"`) {
		t.Fatal("aged Owner did not receive in-session confirmation")
	}
	console.confirmIdentityProvider(owner, ordinaryOIDCOwnerSubject)
	assertRefusal(console.browserRequest(owner, http.MethodPost, approvalPath, reviewBody(plain)), http.StatusForbidden)
	review := func() filevault.AgentRevealReview {
		t.Helper()
		r := console.browserRequest(owner, http.MethodPost, approvalPath, reviewBody(grant))
		var draft filevault.AgentRevealReview
		if r.Code != http.StatusOK || r.Header().Get("Cache-Control") != "no-store" || strings.Contains(r.Body.String(), marker) || json.Unmarshal(r.Body.Bytes(), &draft) != nil ||
			draft.ReviewID == uuid.Nil || draft.CredentialID.String() != grant.Token.ID || draft.EnrolmentID != enrolment || draft.DeviceChannelID != device || draft.PRKGeneration != 1 {
			t.Fatalf("value-free bound review = %d, want 200", r.Code)
		}
		return draft
	}
	approveBody := func(draft filevault.AgentRevealReview) string {
		return `{"action":"approve","reviewId":"` + draft.ReviewID.String() + `"}`
	}
	approve := func(draft filevault.AgentRevealReview) filevault.AgentRevealApproval {
		t.Helper()
		r := console.browserRequest(owner, http.MethodPost, approvalPath, approveBody(draft))
		var a filevault.AgentRevealApproval
		if r.Code != http.StatusCreated || r.Header().Get("Cache-Control") != "no-store" || strings.Contains(r.Body.String(), marker) || json.Unmarshal(r.Body.Bytes(), &a) != nil ||
			a.ApprovalID == uuid.Nil || a.ApprovalID == draft.ReviewID || !a.ExpiresAt.Equal(draft.ExpiresAt) {
			t.Fatalf("approve once = %d, want uncached 201 with unchanged expiry", r.Code)
		}
		return a
	}
	bearerPost := func(path string, token apitoken.Minted, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, firstOwnerOrigin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token.Secret)
		return console.record(r)
	}
	redeem := func(channel string, token apitoken.Minted, id uuid.UUID) *httptest.ResponseRecorder {
		return bearerPost("/api/v1/mdm/filevault/devices/"+channel+"/recovery-key/reveal", token, `{"approvalId":"`+id.String()+`"}`)
	}
	assertRefusal(bearerPost(approvalPath, grant, reviewBody(grant)), http.StatusBadRequest)
	otherSession := console.signIn(ordinaryOIDCOwnerSubject)
	console.confirmIdentityProvider(otherSession, ordinaryOIDCOwnerSubject)
	draft := review()
	assertRefusal(console.browserRequest(otherSession, http.MethodPost, approvalPath, approveBody(draft)), http.StatusForbidden)
	assertRefusal(console.browserRequest(owner, http.MethodPost, otherApprovalPath, approveBody(draft)), http.StatusForbidden)
	assertRefusal(redeem(device, grant, draft.ReviewID), http.StatusForbidden)
	a := approve(draft)
	assertRefusal(console.browserRequest(owner, http.MethodPost, approvalPath, approveBody(draft)), http.StatusForbidden)
	assertRefusal(console.browserRequest(owner, http.MethodPost, approvalPath, reviewBody(grant)), http.StatusForbidden)
	assertRefusal(redeem(otherDevice, grant, a.ApprovalID), http.StatusForbidden)
	assertRefusal(redeem(device, wrongGrant, a.ApprovalID), http.StatusForbidden)
	assertRefusal(redeem(device, plain, a.ApprovalID), http.StatusForbidden)
	assertRefusal(bearerPost("/api/v1/mdm/filevault/devices/"+device+"/recovery-key/reveal", grant, `{"reasonCode":"device_recovery"}`), http.StatusBadRequest)
	// Keep the row independently eligible after re-authentication. It is
	// rejected because the reviewed authentication generation changed.
	reenrolled := uuid.New()
	exec(`UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, device, reenrolled)
	exec(`UPDATE mdm_filevault_prk_escrow SET confirmed_authentication_generation=$2 WHERE id=$1`, escrow, reenrolled)
	assertRefusal(redeem(device, grant, a.ApprovalID), http.StatusForbidden)
	exec(`UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, device, generation)
	exec(`UPDATE mdm_filevault_prk_escrow SET confirmed_authentication_generation=NULL,last_confirmed_at=clock_timestamp()-interval '8 days' WHERE id=$1`, escrow)
	assertRefusal(redeem(device, grant, a.ApprovalID), http.StatusForbidden)
	exec(`UPDATE mdm_filevault_prk_escrow SET last_confirmed_at=clock_timestamp() WHERE id=$1`, escrow)
	exec(`UPDATE mdm_filevault_status SET state='stale' WHERE device_channel_id=$1`, device)
	assertRefusal(redeem(device, grant, a.ApprovalID), http.StatusForbidden)
	exec(`UPDATE mdm_filevault_status SET state='escrowed_verified' WHERE device_channel_id=$1`, device)
	// The real production router must not publish after a failed audit link.
	exec(`ALTER TABLE api_agent_domain_events ADD CONSTRAINT fixture_refuse_filevault_link CHECK (false) NOT VALID`)
	assertRefusal(redeem(device, grant, a.ApprovalID), http.StatusServiceUnavailable)
	exec(`ALTER TABLE api_agent_domain_events DROP CONSTRAINT fixture_refuse_filevault_link`)
	var disclosures, slots, markers int
	err = h.ApplicationPool().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.prk-revealed'),
 (SELECT count(*) FROM mdm_filevault_agent_reveal_approvals WHERE handle=$1),
 (SELECT count(*) FROM mdm_filevault_status WHERE revealed_since_rotation)`, a.ApprovalID).Scan(&disclosures, &slots, &markers)
	if err != nil || disclosures != 0 || slots != 1 || markers != 0 {
		t.Fatal("failed audit did not roll back disclosure, consumption and marker together")
	}
	// Both requests are independently admitted. Only one can consume the slot.
	responses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { responses <- redeem(device, grant, a.ApprovalID) }()
	}
	response, refused := <-responses, <-responses
	if refused.Code == http.StatusOK {
		response, refused = refused, response
	}
	// Admission may time out on the token row before replay reaches the
	// approval boundary. The subsequent sequential replay must still be 403.
	if refused.Code == http.StatusConflict {
		assertRefusal(refused, http.StatusConflict)
	} else {
		assertRefusal(refused, http.StatusForbidden)
	}
	var key filevault.RevealedKey
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &key) != nil ||
		key.RecoveryKey != marker || key.DeviceChannelID != device || key.PRKGeneration != 1 || key.PreviousRecoveryKey != nil || key.PreviousGeneration != nil {
		t.Fatalf("approved production reveal = %d, want uncached current synthetic marker only", response.Code)
	}
	assertRefusal(redeem(device, grant, a.ApprovalID), http.StatusForbidden)
	var linked int
	err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events a JOIN api_agent_domain_events l ON l.event_id=a.id JOIN api_token_audit_events u ON u.id=l.use_event_id
 WHERE a.event_type='mdm.filevault.prk-revealed' AND a.subject_id=$1 AND a.actor_user_id=$2 AND u.actor_user_id=$2 AND u.actor_token_id=$3 AND u.request_operation=$4
 AND a.data=jsonb_build_object('schemaVersion',1,'prkGeneration',1,'fallbackGeneration',NULL,'reasonCode','device_recovery')`,
		filevault.AuditSubject(device), grant.Token.CreatedByUserID, grant.Token.ID, filevault.AgentRevealOperation).Scan(&linked)
	if err != nil || linked != 1 {
		t.Fatal("wanted exactly one value-free reveal linked to the admitted use and its issuing Owner")
	}
}
