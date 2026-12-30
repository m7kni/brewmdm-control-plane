package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

type postureRemediationFixture struct {
	*scriptRequesterFixture
	posture       *posture.Service
	postureRouter http.Handler
	approvalID    string
}

func newPostureRemediationFixture(t *testing.T) *postureRemediationFixture {
	t.Helper()
	base := newScriptRequesterFixture(t)
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := posture.NewService(base.h.ApplicationPool(), limits)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(base.h.ApplicationPool())
	r := chi.NewRouter()
	var registry routeAuthorityRegistry
	r.Use(routeAuthorityBoundary(r, &registry))
	r.Use(deviceGroupScopeBoundary(sessions))
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(contextWithAgentAuthority(req.Context(), base.people.tokens)))
		})
	})
	if err := MountPostureRoutes(r, PostureRoutesConfig{
		Sessions:       sessions,
		Service:        svc,
		ExpectedOrigin: ownerOperationTestOrigin,
		Limits:         limits,
	}); err != nil {
		t.Fatal(err)
	}
	if registry, err = compileRouteAuthority(r, routeAuthorityManifest); err != nil {
		t.Fatal(err)
	}
	var approvalID string
	if err := base.h.ApplicationPool().QueryRow(t.Context(),
		`SELECT id::text FROM managed_script_assignments WHERE script_id=$1 AND removed_at IS NULL AND approved_revision=$2 ORDER BY id LIMIT 1`,
		base.script, base.revision).Scan(&approvalID); err != nil {
		t.Fatal(err)
	}
	base.exec(t, `INSERT INTO runtime_settings(key, value, revision, updated_by_user_id, updated_by_session_id, updated_at)
		VALUES('notifications.endpointStoppedReportingSeconds', '86400'::jsonb, 1, $1, $2, clock_timestamp())
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, revision=runtime_settings.revision+1, updated_by_user_id=EXCLUDED.updated_by_user_id, updated_by_session_id=EXCLUDED.updated_by_session_id, updated_at=EXCLUDED.updated_at`,
		base.admin.session.UserID, base.admin.session.ID)
	return &postureRemediationFixture{
		scriptRequesterFixture: base,
		posture:                svc,
		postureRouter:          r,
		approvalID:             approvalID,
	}
}

func (f *postureRemediationFixture) callPosture(t *testing.T, who scriptCaller, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload)).WithContext(t.Context())
	if method != http.MethodGet {
		req.Header.Set("Content-Type", "application/json")
	}
	if who.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+who.bearer)
	} else {
		csrf := base64.RawURLEncoding.EncodeToString(who.csrf)
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(who.token), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.Header.Set("X-CSRF-Token", csrf)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Origin", ownerOperationTestOrigin)
	}
	rec := httptest.NewRecorder()
	f.postureRouter.ServeHTTP(rec, req)
	return rec
}

func (f *postureRemediationFixture) createPolicy(t *testing.T, who scriptCaller, body map[string]any, wantStatus int) posture.CheckPolicy {
	t.Helper()
	rec := f.callPosture(t, who, http.MethodPost, postureCheckPoliciesPath, body)
	if rec.Code != wantStatus {
		t.Fatalf("create check policy = %d %s, want %d", rec.Code, rec.Body.String(), wantStatus)
	}
	if wantStatus != http.StatusOK {
		return posture.CheckPolicy{}
	}
	var reply struct {
		Policy posture.CheckPolicy `json:"policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	return reply.Policy
}

func (f *postureRemediationFixture) revisePolicy(t *testing.T, who scriptCaller, id string, body map[string]any, wantStatus int) posture.CheckPolicy {
	t.Helper()
	rec := f.callPosture(t, who, http.MethodPost, postureCheckPoliciesPath+"/"+id+"/revise", body)
	if rec.Code != wantStatus {
		t.Fatalf("revise check policy = %d %s, want %d", rec.Code, rec.Body.String(), wantStatus)
	}
	if wantStatus != http.StatusOK {
		return posture.CheckPolicy{}
	}
	var reply struct {
		Policy posture.CheckPolicy `json:"policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	return reply.Policy
}

func (f *postureRemediationFixture) retirePolicy(t *testing.T, who scriptCaller, id string, expectedRev int) posture.CheckPolicy {
	t.Helper()
	rec := f.callPosture(t, who, http.MethodPost, postureCheckPoliciesPath+"/"+id+"/retire", map[string]any{"expectedRevision": expectedRev})
	if rec.Code != http.StatusOK {
		t.Fatalf("retire check policy = %d %s", rec.Code, rec.Body.String())
	}
	var reply struct {
		Policy posture.CheckPolicy `json:"policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	return reply.Policy
}

func (f *postureRemediationFixture) setAgentFailing(t *testing.T, mac workMac) {
	t.Helper()
	f.exec(t, `UPDATE managed_endpoints SET platform='macos', first_authoritative_activity_at=now()-interval '2 days', last_seen_at=now()-interval '2 days' WHERE id=$1`, mac.id)
}

func (f *postureRemediationFixture) setAgentPassing(t *testing.T, mac workMac) {
	t.Helper()
	f.exec(t, `UPDATE managed_endpoints SET platform='macos', first_authoritative_activity_at=now()-interval '2 days', last_seen_at=now()-interval '1 minute' WHERE id=$1`, mac.id)
}

func (f *postureRemediationFixture) setAgentMissingActivity(t *testing.T, mac workMac) {
	t.Helper()
	f.exec(t, `UPDATE managed_endpoints SET platform='macos', first_authoritative_activity_at=NULL WHERE id=$1`, mac.id)
}

// fetchEntryIDsErr performs an agent work fetch without touching *testing.T so
// it is safe to call from concurrent test goroutines. Callers should advance
// the test clock via f.nextMinute(t) on the main goroutine beforehand.
func (f *postureRemediationFixture) fetchEntryIDsErr(ctx context.Context, mac workMac) ([]string, error) {
	if f.pollContext != nil {
		ctx = f.pollContext(ctx)
	}
	req := httptest.NewRequest(http.MethodGet, agentScriptWorkPath, nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+mac.token)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code == http.StatusNoContent {
		return nil, nil
	}
	if rec.Code != http.StatusOK {
		return nil, fmt.Errorf("GET %s = %d %s, want 200 or 204", agentScriptWorkPath, rec.Code, rec.Body.String())
	}
	authentic, err := protocol.AuthenticateScriptWorkV1(rec.Body.Bytes(), protocol.ScriptWorkTrustV1{
		InstanceID: f.root.InstanceID, SigningKeyEpoch: f.root.SigningKeyEpoch, PublicKey: f.root.PublicKey, DeviceKeySHA256: mac.keyDigest,
	}, uint64(time.Now().UnixMilli())) // #nosec G115 -- contemporary fixture time.
	if err != nil {
		return nil, fmt.Errorf("authenticate work payload: %w", err)
	}
	return workIDs(authentic.Payload), nil
}

// fetchEntryIDs performs a fresh agent work fetch on the main test goroutine
// and returns delivered entry IDs, accepting 204 No Content as empty work.
func (f *postureRemediationFixture) fetchEntryIDs(t *testing.T, mac workMac) []string {
	t.Helper()
	f.nextMinute(t)
	ids, err := f.fetchEntryIDsErr(t.Context(), mac)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// attachEnrolledMac creates a verified unambiguous MDM enrolment linked to mac
// with an acknowledged SecurityInfo firewall observation.
func (f *postureRemediationFixture) attachEnrolledMac(t *testing.T, mac workMac, firewallEnabled bool, observedAt time.Time) string {
	t.Helper()
	enrolmentID := uuid.NewString()
	channelID := "posture-" + enrolmentID
	commandID := uuid.NewString()
	queueID := uuid.NewString()
	digest := sha256.Sum256([]byte(channelID))
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id, operating_system, os_version, platform, model_family, authentication_generation)
		VALUES($1, 'macOS', '27.0', 'macos', 'Mac', gen_random_uuid())`, channelID)
	f.exec(t, `INSERT INTO mdm_enrolments(id, normalised_id, device_channel_id, enrolment_type, enabled, checked_out, topic, push_magic, token_hex, token_update_tally, last_seen_at)
		VALUES($1, $2, $2, 'device', true, false, 'topic', 'magic', 'aa', 1, clock_timestamp()-interval '1 minute')`, enrolmentID, channelID)
	f.exec(t, `INSERT INTO mdm_agent_device_correlations(id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at)
		VALUES(gen_random_uuid(), $1, $2, 'verified', 'verified', '{}'::jsonb, $3, clock_timestamp())`, channelID, mac.id, digest[:])
	f.exec(t, `INSERT INTO mdm_commands(id, command_uuid, request_type, raw_payload, expires_at)
		VALUES($1, $2, 'SecurityInfo', $3, clock_timestamp()+interval '1 hour')`, commandID, commandID, []byte("payload"))
	fwVal := `{"schemaVersion":1,"state":"reported","settings":{"FirewallEnabled":false}}`
	if firewallEnabled {
		fwVal = `{"schemaVersion":1,"state":"reported","settings":{"FirewallEnabled":true}}`
	}
	f.exec(t, `INSERT INTO mdm_inventory_facts(enrolment_id, command_id, request_type, path, value, observed_at)
		VALUES($1, $2, 'SecurityInfo', 'SecurityInfo/SecurityInfo/FirewallSettings', $3::jsonb, $4)`,
		enrolmentID, commandID, fwVal, observedAt)
	f.exec(t, `INSERT INTO mdm_enrolment_queue(id, enrolment_id, command_id, queue_position, state)
		VALUES($1, $2, $3, 1, 'acknowledged')`, queueID, enrolmentID, commandID)
	f.exec(t, `INSERT INTO mdm_command_results(queue_id, enrolment_id, command_id, status, raw_payload)
		VALUES($1, $2, $3, 'Acknowledged', 'result')`, queueID, enrolmentID, commandID)
	return enrolmentID
}

func TestPostureRemediationPolicyBindingContracts(t *testing.T) {
	t.Parallel()
	f := newPostureRemediationFixture(t)
	mac := f.newMac(t)
	group := f.people.group(f.admin, "Remediation Binding Macs", mac.id)

	// 1. Off by default when remediationScript is omitted.
	plain := f.createPolicy(t, f.admin, map[string]any{
		"name":     "Plain macOS policy",
		"platform": "macos",
		"ruleIds":  []string{"agent-reporting"},
		"groupIds": []string{group},
	}, http.StatusOK)
	if plain.RemediationScript != nil || plain.RemediationSummary != nil {
		t.Fatalf("expected no remediation script by default, got %+v", plain)
	}

	// 2. Non-macOS policy refuses remediationScript.
	f.createPolicy(t, f.admin, map[string]any{
		"name":     "iOS cannot remediate",
		"platform": "ios",
		"ruleIds":  []string{"passcode-present"},
		"groupIds": []string{group},
		"remediationScript": map[string]any{
			"scriptId":             f.script,
			"scriptRevision":       f.revision,
			"approvalAssignmentId": f.approvalID,
			"retryCap":             1,
		},
	}, http.StatusBadRequest)

	// 3. Retry cap outside 0..5 is refused.
	f.createPolicy(t, f.admin, map[string]any{
		"name":     "Cap too high",
		"platform": "macos",
		"ruleIds":  []string{"agent-reporting"},
		"groupIds": []string{group},
		"remediationScript": map[string]any{
			"scriptId":             f.script,
			"scriptRevision":       f.revision,
			"approvalAssignmentId": f.approvalID,
			"retryCap":             6,
		},
	}, http.StatusBadRequest)

	// 4. Stale revision and unknown/unapproved assignment are refused (no personal scripts.manage fallback).
	unapproved := f.people.want(http.StatusCreated, f.admin, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Unapproved remediation")).ID
	f.createPolicy(t, f.admin, map[string]any{
		"name":     "Unapproved script",
		"platform": "macos",
		"ruleIds":  []string{"agent-reporting"},
		"groupIds": []string{group},
		"remediationScript": map[string]any{
			"scriptId":             unapproved,
			"scriptRevision":       1,
			"approvalAssignmentId": f.approvalID, // belongs to f.script, not unapproved
			"retryCap":             0,
		},
	}, http.StatusNotFound)
	f.createPolicy(t, f.admin, map[string]any{
		"name":     "Wrong script revision",
		"platform": "macos",
		"ruleIds":  []string{"agent-reporting"},
		"groupIds": []string{group},
		"remediationScript": map[string]any{
			"scriptId":             f.script,
			"scriptRevision":       99,
			"approvalAssignmentId": f.approvalID,
			"retryCap":             0,
		},
	}, http.StatusConflict)

	// 5. Operator without IdentityManage cannot bind a check policy.
	op := f.people.person(authz.Operator)
	f.createPolicy(t, op, map[string]any{
		"name":     "Operator refused",
		"platform": "macos",
		"ruleIds":  []string{"agent-reporting"},
		"groupIds": []string{group},
		"remediationScript": map[string]any{
			"scriptId":             f.script,
			"scriptRevision":       f.revision,
			"approvalAssignmentId": f.approvalID,
			"retryCap":             1,
		},
	}, http.StatusForbidden)

	// 6. Valid binding with agent credential preserves agent_use_id in posture_script_actions.
	agentAdmin := f.people.agentOf(f.admin)
	bound := f.createPolicy(t, agentAdmin, map[string]any{
		"name":     "Agent bound remediation",
		"platform": "macos",
		"ruleIds":  []string{"agent-reporting"},
		"groupIds": []string{group},
		"remediationScript": map[string]any{
			"scriptId":             f.script,
			"scriptRevision":       f.revision,
			"approvalAssignmentId": f.approvalID,
			"retryCap":             2,
		},
	}, http.StatusOK)
	if bound.RemediationScript == nil || bound.RemediationScript.ScriptID != f.script || bound.RemediationScript.RetryCap != 2 || bound.RemediationScript.ApprovalAssignmentID != f.approvalID {
		t.Fatalf("unexpected bound remediationScript: %+v", bound.RemediationScript)
	}
	var hasAgentUse bool
	if err := f.h.ApplicationPool().QueryRow(t.Context(),
		`SELECT agent_use_id IS NOT NULL FROM posture_script_actions WHERE policy_id=$1 AND revision=$2`, bound.ID, bound.Revision).Scan(&hasAgentUse); err != nil || !hasAgentUse {
		t.Fatalf("agent_use_id was dropped on posture_script_actions (hasAgentUse=%t, err=%v)", hasAgentUse, err)
	}

	// 7. Revising without remediationScript does NOT auto-carry; history retains revision 1's action.
	revised := f.revisePolicy(t, f.admin, bound.ID, map[string]any{
		"expectedRevision": bound.Revision,
		"name":             "Agent bound remediation",
		"ruleIds":          []string{"agent-reporting"},
		"groupIds":         []string{group},
	}, http.StatusOK)
	if revised.RemediationScript != nil {
		t.Fatalf("remediationScript auto-carried onto revision %d: %+v", revised.Revision, revised.RemediationScript)
	}
	detailRec := f.callPosture(t, f.admin, http.MethodGet, postureCheckPoliciesPath+"/"+bound.ID, nil)
	if detailRec.Code != http.StatusOK {
		t.Fatalf("detail = %d %s", detailRec.Code, detailRec.Body.String())
	}
	var detail struct {
		Policy posture.CheckPolicyDetail `json:"policy"`
	}
	if err := json.Unmarshal(detailRec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Policy.RemediationScript != nil || len(detail.Policy.History) != 2 || detail.Policy.History[0].RemediationScript != nil || detail.Policy.History[1].RemediationScript == nil {
		t.Fatalf("unexpected revision history remediation actions: %+v", detail.Policy.History)
	}
}

func TestPostureRemediationCapZeroExhaustionStaleAndRecovery(t *testing.T) {
	t.Parallel()
	f := newPostureRemediationFixture(t)
	mac := f.newMac(t)
	group := f.people.group(f.admin, "Cap Zero Macs", mac.id)
	f.setAgentFailing(t, mac)

	// Zero-grace, cap-zero macOS check policy with approved remediation script.
	pol := f.createPolicy(t, f.admin, map[string]any{
		"name":      "Cap zero policy",
		"platform":  "macos",
		"ruleIds":   []string{"agent-reporting"},
		"groupIds":  []string{group},
		"graceDays": 0,
		"remediationScript": map[string]any{
			"scriptId":             f.script,
			"scriptRevision":       f.revision,
			"approvalAssignmentId": f.approvalID,
			"retryCap":             0,
		},
	}, http.StatusOK)

	// First sweep queues attempt=0 (zero-grace rule included in sweep).
	sweepCtx := auth.NewDeliveryFixture(t)(t.Context())
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	var ep1 string
	if err := f.h.ApplicationPool().QueryRow(t.Context(),
		`SELECT id::text FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2 AND attempt=0 AND episode_ended_at IS NULL`,
		pol.ID, mac.id).Scan(&ep1); err != nil {
		t.Fatalf("expected open attempt=0 episode after sweep: %v", err)
	}

	// Repeated sweeps must not duplicate requests.
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if got := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2`, pol.ID, mac.id); got != 1 {
		t.Fatalf("repeated sweep created %d requests, want 1", got)
	}

	// Queue-time access.delivery.decision audit exists.
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='access.delivery.decision' AND subject_id=$1 AND data->>'reason'='allowed'`, ep1); got != 1 {
		t.Fatalf("queue decision audit count = %d, want 1", got)
	}

	// Mac fetches and runs the remediation script, which fails (exit code 1).
	held := f.fresh(t, mac)
	f.wantWork(t, "cap-zero remediation delivered", held, ep1)
	f.report(t, mac, runOf(held, held.Entries[0], 1), http.StatusOK)

	// Next sweep sees still-failing check + failed attempt=0 at retry_cap=0 -> no retry, episode stays open.
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if got := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2`, pol.ID, mac.id); got != 1 {
		t.Fatalf("cap zero queued extra retry: count=%d, want 1", got)
	}

	// Device posture API shows exhausted episode; CheckPolicy list shows open=1, exhausted=1.
	devRec := f.callPosture(t, f.admin, http.MethodGet, "/api/v1/posture/devices/"+mac.id, nil)
	if devRec.Code != http.StatusOK {
		t.Fatalf("device posture = %d %s", devRec.Code, devRec.Body.String())
	}
	var devView struct {
		Remediations []posture.RemediationEpisode `json:"remediations"`
	}
	if err := json.Unmarshal(devRec.Body.Bytes(), &devView); err != nil {
		t.Fatal(err)
	}
	if len(devView.Remediations) != 1 || devView.Remediations[0].Status != posture.RemediationStatusExhausted || devView.Remediations[0].Attempts != 1 || devView.Remediations[0].RetryCap != 0 || devView.Remediations[0].LastExitCode == nil || *devView.Remediations[0].LastExitCode != 1 {
		t.Fatalf("unexpected device remediations = %+v", devView.Remediations)
	}
	listRec := f.callPosture(t, f.admin, http.MethodGet, postureCheckPoliciesPath, nil)
	var listView posture.CheckPolicyList
	if listRec.Code != http.StatusOK || json.Unmarshal(listRec.Body.Bytes(), &listView) != nil {
		t.Fatalf("list check policies = %d %s", listRec.Code, listRec.Body.String())
	}
	idx := slices.IndexFunc(listView.Policies, func(p posture.CheckPolicy) bool { return p.ID == pol.ID })
	if idx < 0 || listView.Policies[idx].RemediationSummary == nil || listView.Policies[idx].RemediationSummary.OpenEpisodes != 1 || listView.Policies[idx].RemediationSummary.ExhaustedEpisodes != 1 {
		t.Fatalf("unexpected check policy remediationSummary = %+v", listView.Policies)
	}

	// Missing evidence must NOT reset the open episode.
	f.setAgentMissingActivity(t, mac)
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if ended := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE id=$1 AND episode_ended_at IS NOT NULL`, ep1); ended != 0 {
		t.Fatalf("missing evidence reset open episode %s", ep1)
	}
	// Returning to failing without passing first still stays on ep1 (exhausted, no new request).
	f.setAgentFailing(t, mac)
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if got := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2`, pol.ID, mac.id); got != 1 {
		t.Fatalf("re-failing after missing evidence created new episode: count=%d", got)
	}

	// Passing check (recovery) ends ep1.
	f.setAgentPassing(t, mac)
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if ended := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE id=$1 AND episode_ended_at IS NOT NULL`, ep1); ended != 1 {
		t.Fatalf("recovery did not end episode %s", ep1)
	}

	// Re-failure AFTER recovery starts a brand new episode.
	f.setAgentFailing(t, mac)
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	var ep2 string
	if err := f.h.ApplicationPool().QueryRow(t.Context(),
		`SELECT id::text FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2 AND attempt=0 AND episode_ended_at IS NULL`,
		pol.ID, mac.id).Scan(&ep2); err != nil || ep2 == ep1 {
		t.Fatalf("expected new episode after recovery, got ep2=%q err=%v", ep2, err)
	}
}

func TestNotStartedLibraryRemediationStaysPendingUntilExpiry(t *testing.T) {
	t.Parallel()
	f := newPostureRemediationFixture(t)
	mac := f.newMac(t)
	group := f.people.group(f.admin, "Waiting Macs", mac.id)
	f.setAgentFailing(t, mac)
	f.createPolicy(t, f.admin, map[string]any{
		"name": "Waiting remediation", "platform": "macos", "ruleIds": []string{"agent-reporting"},
		"groupIds": []string{group}, "graceDays": 0,
		"remediationScript": map[string]any{
			"scriptId": f.script, "scriptRevision": f.revision, "approvalAssignmentId": f.approvalID, "retryCap": 2,
		},
	}, http.StatusOK)
	sweepCtx := auth.NewDeliveryFixture(t)(t.Context())
	sweep := func() {
		t.Helper()
		if _, err := f.posture.Sweep(sweepCtx); err != nil {
			t.Fatal(err)
		}
	}
	sweep()
	payload := f.fresh(t, mac)
	if len(payload.Entries) != 1 {
		t.Fatalf("expected one remediation, got %v", workIDs(payload))
	}
	id := payload.Entries[0].EntryID
	for _, status := range []string{posture.RemediationStatusPending, posture.RemediationStatusExpired} {
		if status == posture.RemediationStatusExpired {
			f.expireScriptRequests(t, mac)
		}
		f.report(t, mac, unstartedRun(payload, workEntry(t, payload, id)), http.StatusOK)
		sweep()
		rec := f.callPosture(t, f.admin, http.MethodGet, "/api/v1/posture/devices/"+mac.id, nil)
		var view struct{ Remediations []posture.RemediationEpisode }
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &view) != nil || len(view.Remediations) != 1 {
			t.Fatalf("device posture = %d %s", rec.Code, rec.Body)
		}
		if ep := view.Remediations[0]; ep.Status != status || ep.Attempts != 1 {
			t.Fatalf("remediation = %s, attempts = %d, want %s and 1", ep.Status, ep.Attempts, status)
		}
		payload = f.fresh(t, mac)
		if status == posture.RemediationStatusPending {
			f.wantWork(t, "same request offered again", payload, id)
		} else {
			f.wantWork(t, "no retry after expiry", payload)
		}
	}
}

func TestPostureRemediationGracePeriodRetriesAndNonFailureAnswer(t *testing.T) {
	t.Parallel()
	f := newPostureRemediationFixture(t)
	mac := f.newMac(t)
	macSuccess := f.newMac(t)
	enrolmentID := f.attachEnrolledMac(t, mac, false, f.dbNow(t).Add(-time.Hour))
	enrolmentSuccess := f.attachEnrolledMac(t, macSuccess, false, f.dbNow(t).Add(-time.Hour))
	group := f.people.group(f.admin, "Grace Macs", mac.id, macSuccess.id)

	pol := f.createPolicy(t, f.admin, map[string]any{
		"name":      "Firewall grace remediation",
		"platform":  "macos",
		"ruleIds":   []string{"firewall"},
		"groupIds":  []string{group},
		"graceDays": 2,
		"remediationScript": map[string]any{
			"scriptId":             f.script,
			"scriptRevision":       f.revision,
			"approvalAssignmentId": f.approvalID,
			"retryCap":             2,
		},
	}, http.StatusOK)

	// During grace period, sweep records posture_grace_starts and must NOT enqueue remediation.
	sweepCtx := auth.NewDeliveryFixture(t)(t.Context())
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if got := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1`, pol.ID); got != 0 {
		t.Fatalf("remediation triggered during grace period: count=%d", got)
	}

	// Move recorded grace start beyond 2 days while keeping SecurityInfo observation fresh.
	f.exec(t, `UPDATE posture_grace_starts SET first_failed_at=now()-interval '3 days' WHERE enrolment_id IN ($1, $2)`, enrolmentID, enrolmentSuccess)
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if got := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND attempt=0`, pol.ID); got != 2 {
		t.Fatalf("expected 2 attempt=0 requests after grace ended, got %d", got)
	}

	// macSuccess exits 0 while firewall is still false: answered alone is NOT failure, so NO retry!
	heldSuccess := f.fresh(t, macSuccess)
	if len(heldSuccess.Entries) != 1 {
		t.Fatalf("macSuccess entries = %d, want 1", len(heldSuccess.Entries))
	}
	f.report(t, macSuccess, runOf(heldSuccess, heldSuccess.Entries[0], 0), http.StatusOK)
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if got := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2`, pol.ID, macSuccess.id); got != 1 {
		t.Fatalf("exit 0 triggered retry: count=%d, want 1", got)
	}

	// mac fails attempt 0, 1, 2 (exit code 1) -> reaches cap 2 (3 total requests, then stops).
	for wantAttempt := 0; wantAttempt <= 2; wantAttempt++ {
		held := f.fresh(t, mac)
		if len(held.Entries) != 1 {
			t.Fatalf("attempt %d: mac entries = %d, want 1", wantAttempt, len(held.Entries))
		}
		f.report(t, mac, runOf(held, held.Entries[0], 1), http.StatusOK)
		if _, err := f.posture.Sweep(sweepCtx); err != nil {
			t.Fatal(err)
		}
		wantTotal := min(wantAttempt+2, 3)
		if got := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2`, pol.ID, mac.id); got != wantTotal {
			t.Fatalf("after attempt %d failure: request count = %d, want %d", wantAttempt, got, wantTotal)
		}
	}

	// Ambiguous correlation (a second 'high' correlation on an active Mac) must
	// neither open a remediation episode nor fall back to agent-only evaluation.
	macAmbig := f.newMac(t)
	enrolAmbig := f.attachEnrolledMac(t, macAmbig, false, f.dbNow(t).Add(-time.Hour))
	extraChannel := "posture-ambig-" + uuid.NewString()
	extraDigest := sha256.Sum256([]byte(extraChannel))
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id, operating_system, os_version, platform, model_family, authentication_generation)
		VALUES($1, 'macOS', '27.0', 'macos', 'Mac', gen_random_uuid())`, extraChannel)
	f.exec(t, `INSERT INTO mdm_agent_device_correlations(id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at)
		VALUES(gen_random_uuid(), $1, $2, 'high', 'high', '{}'::jsonb, $3, clock_timestamp())`, extraChannel, macAmbig.id, extraDigest[:])
	ambigGroup := f.people.group(f.admin, "Ambiguous Correlation Macs", macAmbig.id)
	ambigPol := f.createPolicy(t, f.admin, map[string]any{
		"name":      "Ambiguous correlation policy",
		"platform":  "macos",
		"ruleIds":   []string{"firewall"},
		"groupIds":  []string{ambigGroup},
		"graceDays": 0,
		"remediationScript": map[string]any{
			"scriptId":             f.script,
			"scriptRevision":       f.revision,
			"approvalAssignmentId": f.approvalID,
			"retryCap":             1,
		},
	}, http.StatusOK)
	_ = enrolAmbig
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if got := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2`, ambigPol.ID, macAmbig.id); got != 0 {
		t.Fatalf("ambiguous correlation queued remediation: count=%d", got)
	}

	// Fleet posture view surfaces remediationStatus="exhausted" for the enrolled Mac.
	fleetRec := f.callPosture(t, f.admin, http.MethodGet, postureDevicesPath, nil)
	if fleetRec.Code != http.StatusOK {
		t.Fatalf("fleet posture = %d %s", fleetRec.Code, fleetRec.Body.String())
	}
	var fleet struct {
		Devices []struct {
			EnrolmentID       string `json:"enrolmentId"`
			RemediationStatus string `json:"remediationStatus"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(fleetRec.Body.Bytes(), &fleet); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range fleet.Devices {
		if d.EnrolmentID == enrolmentID && d.RemediationStatus == posture.RemediationStatusExhausted {
			found = true
		}
	}
	if !found {
		t.Fatalf("fleet posture missing remediationStatus=exhausted for %s: %+v", enrolmentID, fleet.Devices)
	}
}

func TestPostureRemediationConcurrentDeliveryAndPassingCheck(t *testing.T) {
	t.Parallel()
	f := newPostureRemediationFixture(t)
	mac := f.newMac(t)
	group := f.people.group(f.admin, "Concurrent Macs", mac.id)
	f.setAgentFailing(t, mac)

	pol := f.createPolicy(t, f.admin, map[string]any{
		"name":     "Concurrent recovery policy",
		"platform": "macos",
		"ruleIds":  []string{"agent-reporting"},
		"groupIds": []string{group},
		"remediationScript": map[string]any{
			"scriptId":             f.script,
			"scriptRevision":       f.revision,
			"approvalAssignmentId": f.approvalID,
			"retryCap":             1,
		},
	}, http.StatusOK)

	sweepCtx := auth.NewDeliveryFixture(t)(t.Context())
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	// First prove stale/missing evidence defers delivery without closing the request or episode.
	f.setAgentMissingActivity(t, mac)
	if delivered := f.fetchEntryIDs(t, mac); len(delivered) != 0 {
		t.Fatalf("missing evidence delivered remediation script: %v", delivered)
	}
	if open := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2 AND completed_at IS NULL AND episode_ended_at IS NULL`, pol.ID, mac.id); open != 1 {
		t.Fatalf("missing evidence closed pending request or episode: open=%d", open)
	}

	// Now check passes concurrently with device fetch and sweep: script must NOT be delivered and episode closes cleanly.
	f.setAgentPassing(t, mac)
	f.nextMinute(t)
	var wg sync.WaitGroup
	var fetchPayload []string
	var fetchErr, sweepErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		fetchPayload, fetchErr = f.fetchEntryIDsErr(t.Context(), mac)
	}()
	go func() {
		defer wg.Done()
		_, sweepErr = f.posture.Sweep(sweepCtx)
	}()
	wg.Wait()
	if fetchErr != nil {
		t.Fatalf("concurrent fetch failed: %v", fetchErr)
	}
	if sweepErr != nil {
		t.Fatalf("concurrent sweep failed: %v", sweepErr)
	}
	if len(fetchPayload) != 0 {
		t.Fatalf("passing check still delivered remediation script: %v", fetchPayload)
	}
	if closed := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2 AND closed_reason='scope-ended' AND episode_ended_at IS NOT NULL`, pol.ID, mac.id); closed != 1 {
		t.Fatalf("passing check did not close request and episode cleanly: closed=%d", closed)
	}
}

func TestPostureRemediationInvalidationStopsAndClosesPending(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		useAgent     bool
		invalidate   func(t *testing.T, f *postureRemediationFixture, author scriptCaller, pol posture.CheckPolicy, group string, mac workMac)
		wantReason   string
		triggerSweep bool
	}{
		{
			name: "policy edited without re-selecting script",
			invalidate: func(t *testing.T, f *postureRemediationFixture, _ scriptCaller, pol posture.CheckPolicy, group string, _ workMac) {
				f.revisePolicy(t, f.admin, pol.ID, map[string]any{
					"expectedRevision": pol.Revision,
					"name":             pol.Name,
					"ruleIds":          []string{"agent-reporting"},
					"groupIds":         []string{group},
				}, http.StatusOK)
			},
			wantReason: "approval-ended",
		},
		{
			name: "policy retired",
			invalidate: func(t *testing.T, f *postureRemediationFixture, _ scriptCaller, pol posture.CheckPolicy, _ string, _ workMac) {
				f.retirePolicy(t, f.admin, pol.ID, pol.Revision)
			},
			wantReason: "approval-ended",
		},
		{
			name: "script revised",
			invalidate: func(t *testing.T, f *postureRemediationFixture, _ scriptCaller, _ posture.CheckPolicy, _ string, _ workMac) {
				f.ask(t, http.MethodPost, f.path("/revisions"), scriptRoleDraft(), http.StatusCreated, nil)
			},
			wantReason: "approval-ended",
		},
		{
			name: "script archived",
			invalidate: func(t *testing.T, f *postureRemediationFixture, _ scriptCaller, _ posture.CheckPolicy, _ string, _ workMac) {
				f.ask(t, http.MethodPost, f.path("/archive"), map[string]any{}, http.StatusNoContent, nil)
			},
			wantReason: "archived",
		},
		{
			name: "approval assignment replaced",
			invalidate: func(t *testing.T, f *postureRemediationFixture, _ scriptCaller, _ posture.CheckPolicy, _ string, _ workMac) {
				// Replacing assignments ends the old approval_assignment_id even if a new assignment approves the same revision.
				f.ask(t, http.MethodPut, f.path("/assignments"), scriptRoleApproval(f.group, f.revision), http.StatusOK, nil)
			},
			wantReason: "approval-ended",
		},
		{
			name: "author lost policy rights",
			invalidate: func(t *testing.T, f *postureRemediationFixture, author scriptCaller, _ posture.CheckPolicy, _ string, _ workMac) {
				// Operator still has ScriptsRun, but lost IdentityManage policy rights.
				f.role(t, author, authz.Operator)
			},
			wantReason:   "requester-ended",
			triggerSweep: true,
		},
		{
			name:     "agent token revoked",
			useAgent: true,
			invalidate: func(t *testing.T, f *postureRemediationFixture, author scriptCaller, _ posture.CheckPolicy, _ string, _ workMac) {
				f.revoke(t, author)
			},
			wantReason:   "requester-ended",
			triggerSweep: true,
		},
		{
			name: "device left policy group",
			invalidate: func(t *testing.T, f *postureRemediationFixture, _ scriptCaller, _ posture.CheckPolicy, group string, _ workMac) {
				f.emptyScriptGroup(t, group)
			},
			wantReason:   "scope-ended",
			triggerSweep: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPostureRemediationFixture(t)
			if !tc.triggerSweep {
				// These invalidations close the request themselves, so the
				// fetch has no authority check for the delivery fixture to see.
				f.pollContext = nil
			}
			mac := f.newMac(t)
			group := f.people.group(f.admin, "Invalidation Macs", mac.id)
			f.setAgentFailing(t, mac)

			author := f.people.person(authz.Admin)
			if tc.useAgent {
				author = f.people.agentOf(author)
			}

			pol := f.createPolicy(t, author, map[string]any{
				"name":     "Invalidation test",
				"platform": "macos",
				"ruleIds":  []string{"agent-reporting"},
				"groupIds": []string{group},
				"remediationScript": map[string]any{
					"scriptId":             f.script,
					"scriptRevision":       f.revision,
					"approvalAssignmentId": f.approvalID,
					"retryCap":             2,
				},
			}, http.StatusOK)

			sweepCtx := auth.NewDeliveryFixture(t)(t.Context())
			if _, err := f.posture.Sweep(sweepCtx); err != nil {
				t.Fatal(err)
			}
			f.wantOpen(t, "queued before invalidation", mac, 1)

			tc.invalidate(t, f, author, pol, group, mac)

			// Delivery never hands out an invalidated remediation request.
			if delivered := f.fetchEntryIDs(t, mac); len(delivered) != 0 {
				t.Fatalf("invalidated remediation delivered: %v", delivered)
			}
			if tc.triggerSweep {
				if _, err := f.posture.Sweep(sweepCtx); err != nil {
					t.Fatal(err)
				}
			}

			var closedReason string
			var ended bool
			if err := f.h.ApplicationPool().QueryRow(t.Context(),
				`SELECT COALESCE(closed_reason,''), episode_ended_at IS NOT NULL FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2 AND attempt=0`,
				pol.ID, mac.id).Scan(&closedReason, &ended); err != nil {
				t.Fatal(err)
			}
			if closedReason != tc.wantReason || !ended {
				t.Fatalf("after %s: closed_reason=%q ended=%t, want %q and true", tc.name, closedReason, ended, tc.wantReason)
			}
		})
	}
}

func TestPostureRemediationRetryAttemptConcurrentDeliveryAndSweep(t *testing.T) {
	t.Parallel()
	f := newPostureRemediationFixture(t)
	mac := f.newMac(t)
	group := f.people.group(f.admin, "Retry Race Macs", mac.id)
	f.setAgentFailing(t, mac)

	pol := f.createPolicy(t, f.admin, map[string]any{
		"name":     "Retry race policy",
		"platform": "macos",
		"ruleIds":  []string{"agent-reporting"},
		"groupIds": []string{group},
		"remediationScript": map[string]any{
			"scriptId":             f.script,
			"scriptRevision":       f.revision,
			"approvalAssignmentId": f.approvalID,
			"retryCap":             2,
		},
	}, http.StatusOK)

	// Enqueue attempt=0, deliver it, and answer with non-zero exit so sweep queues attempt=1.
	sweepCtx := auth.NewDeliveryFixture(t)(t.Context())
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	held0 := f.fresh(t, mac)
	if len(held0.Entries) != 1 {
		t.Fatalf("attempt=0 entries = %+v, want 1", held0.Entries)
	}
	f.report(t, mac, runOf(held0, held0.Entries[0], 1), http.StatusOK)
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	var attempt1ID string
	if err := f.h.ApplicationPool().QueryRow(t.Context(),
		`SELECT id::text FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2 AND attempt=1 AND completed_at IS NULL`,
		pol.ID, mac.id).Scan(&attempt1ID); err != nil {
		t.Fatalf("expected open attempt=1 retry: %v", err)
	}

	// 1. Recover the Mac and race concurrent device fetch (standingWork closing
	// attempt=1 after locking attempt=0) against posture.Sweep (serialised on
	// managed_endpoints and also locking attempt=0 before attempt=1).
	f.setAgentPassing(t, mac)
	f.nextMinute(t)
	var wg sync.WaitGroup
	var fetchPayload []string
	var fetchErr, sweepErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		fetchPayload, fetchErr = f.fetchEntryIDsErr(t.Context(), mac)
	}()
	go func() {
		defer wg.Done()
		_, sweepErr = f.posture.Sweep(sweepCtx)
	}()
	wg.Wait()
	if fetchErr != nil {
		t.Fatalf("concurrent fetch on attempt=1 failed: %v", fetchErr)
	}
	if sweepErr != nil {
		t.Fatalf("concurrent sweep on attempt=1 failed: %v", sweepErr)
	}
	if len(fetchPayload) != 0 {
		t.Fatalf("passing check delivered attempt=1 remediation: %v", fetchPayload)
	}
	var attempt1Reason string
	if err := f.h.ApplicationPool().QueryRow(t.Context(),
		`SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1 AND completed_at IS NOT NULL`, attempt1ID).Scan(&attempt1Reason); err != nil || attempt1Reason != "scope-ended" {
		t.Fatalf("attempt=1 closed_reason = %q (%v), want scope-ended", attempt1Reason, err)
	}
	if ended := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2 AND attempt=0 AND episode_ended_at IS NOT NULL`, pol.ID, mac.id); ended != 1 {
		t.Fatalf("attempt=0 episode_ended_at count = %d, want 1", ended)
	}

	// 2. Drive a second Mac to open attempt=1 and race policy retirement
	// (withdrawPolicyRemediationEpisodes, which does not lock managed_endpoints)
	// directly against device fetch (standingWork) to prove zero deadlock on
	// attempt=0 / attempt=1 rows.
	mac2 := f.newMac(t)
	group2 := f.people.group(f.admin, "Retry Retire Race Macs", mac2.id)
	f.setAgentFailing(t, mac2)
	pol2 := f.createPolicy(t, f.admin, map[string]any{
		"name":     "Retry retire race policy",
		"platform": "macos",
		"ruleIds":  []string{"agent-reporting"},
		"groupIds": []string{group2},
		"remediationScript": map[string]any{
			"scriptId":             f.script,
			"scriptRevision":       f.revision,
			"approvalAssignmentId": f.approvalID,
			"retryCap":             2,
		},
	}, http.StatusOK)
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	held2 := f.fresh(t, mac2)
	if len(held2.Entries) != 1 {
		t.Fatalf("mac2 attempt=0 entries = %+v, want 1", held2.Entries)
	}
	f.report(t, mac2, runOf(held2, held2.Entries[0], 1), http.StatusOK)
	if _, err := f.posture.Sweep(sweepCtx); err != nil {
		t.Fatal(err)
	}
	var attempt1ID2 string
	if err := f.h.ApplicationPool().QueryRow(t.Context(),
		`SELECT id::text FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2 AND attempt=1 AND completed_at IS NULL`,
		pol2.ID, mac2.id).Scan(&attempt1ID2); err != nil {
		t.Fatalf("expected open mac2 attempt=1 retry: %v", err)
	}
	f.nextMinute(t)
	var fetch2Err error
	var retireCode int
	var retireBody string
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, fetch2Err = f.fetchEntryIDsErr(t.Context(), mac2)
	}()
	go func() {
		defer wg.Done()
		payload, err := json.Marshal(map[string]any{"expectedRevision": pol2.Revision})
		if err != nil {
			retireCode = -1
			retireBody = err.Error()
			return
		}
		req := httptest.NewRequest(http.MethodPost, postureCheckPoliciesPath+"/"+pol2.ID+"/retire", bytes.NewReader(payload)).WithContext(t.Context())
		req.Header.Set("Content-Type", "application/json")
		csrf := base64.RawURLEncoding.EncodeToString(f.admin.csrf)
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(f.admin.token), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.Header.Set("X-CSRF-Token", csrf)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Origin", ownerOperationTestOrigin)
		rec := httptest.NewRecorder()
		f.postureRouter.ServeHTTP(rec, req)
		retireCode = rec.Code
		retireBody = rec.Body.String()
	}()
	wg.Wait()
	if fetch2Err != nil {
		t.Fatalf("concurrent fetch during retire on attempt=1 failed: %v", fetch2Err)
	}
	if retireCode != http.StatusOK {
		t.Fatalf("concurrent retire on attempt=1 = %d %s, want 200", retireCode, retireBody)
	}
	var attempt1Reason2 string
	if err := f.h.ApplicationPool().QueryRow(t.Context(),
		`SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1 AND completed_at IS NOT NULL`, attempt1ID2).Scan(&attempt1Reason2); err != nil || attempt1Reason2 != "approval-ended" {
		t.Fatalf("mac2 attempt=1 closed_reason = %q (%v), want approval-ended", attempt1Reason2, err)
	}
	if ended := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2 AND attempt=0 AND episode_ended_at IS NOT NULL`, pol2.ID, mac2.id); ended != 1 {
		t.Fatalf("mac2 attempt=0 episode_ended_at count = %d, want 1", ended)
	}
}
