package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestMDMProfileManualRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	router, token, csrf, h := productionSystemExtensionsEditorRouter(t, "operator")
	const enrolment = "33333333-3333-4333-8333-333333333333"
	const identifier = "app.example.http-retry"
	post := func(path, body string, withCSRF bool) *httptest.ResponseRecorder {
		r := ownerLogRequestWithCredentials(http.MethodPost, path, bytes.NewBufferString(body), token, csrf)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", ownerEnrollmentTestOrigin)
		if !withCSRF {
			r.Header.Del("X-CSRF-Token")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, r)
		return response
	}
	body := `{"enrolmentId":"` + enrolment + `","displayName":"System extensions","profileIdentifier":"` + identifier + `","payload":{"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]},"AllowUserOverrides":false}}`
	create := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/profile-editors/sysext", bytes.NewBufferString(body), token, csrf)
	create.Header.Set("Sec-Fetch-Site", "same-origin")
	create.Header.Set("Sec-Fetch-Mode", "cors")
	create.Header.Set("Content-Type", "application/json")
	create.Header.Set("Origin", ownerEnrollmentTestOrigin)
	create.Header.Set("Idempotency-Key", "retry-test-create-profile")
	created := httptest.NewRecorder()
	router.ServeHTTP(created, create)
	if created.Code != http.StatusAccepted {
		t.Fatalf("create profile: %d %s", created.Code, created.Body)
	}
	pool := h.ApplicationPool()
	store := profiles.NewPostgresStore(pool, audit.NewPostgresAppender())
	queue := mdmcommand.NewPostgresQueue(pool, store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	id := uuid.MustParse(enrolment)
	var action, receipt string
	var generation int64
	if err := pool.QueryRow(ctx, `SELECT a.id::text,p.authority_receipt_id::text,p.generation FROM mdm_profile_route_actions a JOIN mdm_profile_assignments p ON p.id=a.assignment_id WHERE p.enrolment_id=$1 AND a.action='install'`, id).Scan(&action, &receipt, &generation); err != nil {
		t.Fatal(err)
	}
	next, err := queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.RequestType != "InstallProfile" {
		t.Fatalf("original delivery: %#v %v", next, err)
	}
	path := "/api/v1/mdm/profiles/enrolments/" + enrolment + "/delivery-actions/" + action + "/retry"
	retryBody := `{"failedCommandUuid":"` + next.Command.UUID + `"}`
	if result := post(path, retryBody, true); result.Code != http.StatusConflict {
		t.Errorf("in-flight retry: %d %s, want 409", result.Code, result.Body)
	}
	refuse := func(command string) {
		t.Helper()
		if _, err := queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Error", CommandUUID: command, Raw: []byte(`<plist version="1.0"><dict><key>ErrorChain</key><array><dict><key>ErrorCode</key><integer>12021</integer><key>LocalizedDescription</key><string>do not disclose fixture detail</string></dict></array></dict></plist>`)}); err != nil {
			t.Fatal(err)
		}
	}
	refuse(next.Command.UUID)
	if result := post(path, retryBody, false); result.Code != http.StatusUnauthorized {
		t.Errorf("retry without CSRF: %d %s, want 401", result.Code, result.Body)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='auditor'`); err != nil {
		t.Fatal(err)
	}
	if result := post(path, retryBody, true); result.Code != http.StatusForbidden {
		t.Errorf("auditor retry: %d %s, want 403", result.Code, result.Body)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='operator'`); err != nil {
		t.Fatal(err)
	}
	// Park via the real scheduler, without waiting for production backoffs.
	for i := 1; i <= 10; i++ {
		if _, err := pool.Exec(ctx, `UPDATE mdm_profile_route_actions SET retry_after=NULL WHERE id=$1`, action); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE mdm_profile_assignments SET retry_after=NULL`); err != nil {
			t.Fatal(err)
		}
		if err := store.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		if i == 10 {
			break
		}
		next, err = queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Idle"})
		if err != nil || next.Command == nil {
			t.Fatalf("automatic retry %d: %#v %v", i, next, err)
		}
		refuse(next.Command.UUID)
	}
	readEvidence := func(wantState string) {
		t.Helper()
		r := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/profiles/enrolments/"+enrolment+"/delivery-actions", nil, token, csrf)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, r)
		got := response.Body.String()
		if response.Code != http.StatusOK || !strings.Contains(got, `"state":"`+wantState+`"`) || !strings.Contains(got, `"status":"Error"`) || !strings.Contains(got, `"errorCode":12021`) || strings.Contains(got, "do not disclose fixture detail") {
			t.Errorf("%s evidence: %d %s", wantState, response.Code, got)
		}
	}
	readEvidence("parked")
	reader, err := layerread.NewService(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{Scope: authz.GeneralSession}
	if err := pool.QueryRow(ctx, `SELECT user_id::text,id::text FROM sessions`).Scan(&session.UserID, &session.ID); err != nil {
		t.Fatal(err)
	}
	effective, err := reader.Configuration(ctx, session, enrolment)
	if err != nil || effective.Pending || len(effective.Intents) != 1 || effective.Intents[0].Delivery == nil || effective.Intents[0].Delivery.TransitionState != "parked" {
		t.Errorf("parked intent is not pending: %#v %v", effective, err)
	}
	retryBody = `{"failedCommandUuid":"` + next.Command.UUID + `"}`
	results := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { results <- post(path, retryBody, true) }()
	}
	accepted, conflicts := 0, 0
	for range 2 {
		result := <-results
		switch result.Code {
		case http.StatusAccepted:
			accepted++
		case http.StatusConflict:
			conflicts++
		default:
			t.Errorf("parked retry: %d %s, want 202 or 409", result.Code, result.Body)
		}
	}
	if accepted != 1 || conflicts != 1 {
		t.Fatalf("concurrent retries: %d accepted and %d conflicts, want one each", accepted, conflicts)
	}
	readEvidence("pending")
	if err := store.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	next, err = queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.RequestType != "InstallProfile" || strings.Contains(retryBody, next.Command.UUID) {
		t.Fatalf("manual retry did not deliver a fresh install: %#v %v", next, err)
	}
	var gotGeneration int64
	var gotReceipt string
	var live, audits int
	if err := pool.QueryRow(ctx, `SELECT p.generation,p.authority_receipt_id::text,
(SELECT count(*) FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id WHERE o.action_id=a.id AND q.state IN ('queued','in_flight')),
(SELECT count(*) FROM audit_events WHERE event_type='mdm.profile.delivery-retry-requested' AND actor_user_id IS NOT NULL AND subject_id=p.id)
FROM mdm_profile_route_actions a JOIN mdm_profile_assignments p ON p.id=a.assignment_id WHERE a.id=$1`, action).Scan(&gotGeneration, &gotReceipt, &live, &audits); err != nil {
		t.Fatal(err)
	}
	if gotGeneration != generation || gotReceipt != receipt || live != 1 || audits != 1 {
		t.Fatalf("retry changed intent or duplicated effects: generation=%d receipt=%s live=%d audits=%d", gotGeneration, gotReceipt, live, audits)
	}
	refuse(next.Command.UUID)
	readEvidence("failed")
	if result := post(path, retryBody, true); result.Code != http.StatusConflict {
		t.Errorf("stale failure retry: %d %s, want 409", result.Code, result.Body)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_profile_route_actions SET retry_after=NULL WHERE id=$1`, action); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_profile_assignments SET retry_after=NULL`); err != nil {
		t.Fatal(err)
	}
	if err := store.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	reply, err := queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.UUID == next.Command.UUID {
		t.Fatalf("one new refusal must not spend the restored budget: %#v %v", reply, err)
	}
	refuse(reply.Command.UUID)
	if result := post(path, `{"failedCommandUuid":"`+reply.Command.UUID+`"}`, true); result.Code != http.StatusAccepted {
		t.Fatalf("failed delivery retry before the refusal cap: %d %s, want 202", result.Code, result.Body)
	}
	readEvidence("pending")
}
