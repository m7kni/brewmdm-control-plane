package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
)

type stubManagedScriptService struct {
	listItems         []managedscript.Summary
	script            managedscript.Script
	assignments       []managedscript.Assignment
	runRequests       []managedscript.RunRequest
	scheduledRuns     []managedscript.ScheduledRun
	runs              []managedscript.RunView
	lastCreate        managedscript.CreateInput
	lastRevise        managedscript.Draft
	lastAssign        []managedscript.AssignmentInput
	lastRunNow        []string
	lastApproved      int64
	lastStartsAt      *time.Time
	lastFilter        managedscript.RunFilter
	lastSchedFilter   managedscript.ScheduledRunFilter
	archivedID        string
	cancelledScriptID string
	cancelledReqID    string
	err               error
}

func (s *stubManagedScriptService) List(context.Context, auth.Session) ([]managedscript.Summary, error) {
	return s.listItems, s.err
}

func (s *stubManagedScriptService) Get(context.Context, auth.Session, string) (managedscript.Script, error) {
	return s.script, s.err
}

func (s *stubManagedScriptService) Create(_ context.Context, _ auth.Session, input managedscript.CreateInput) (managedscript.Script, error) {
	s.lastCreate = input
	return s.script, s.err
}

func (s *stubManagedScriptService) Revise(_ context.Context, _ auth.Session, _ string, draft managedscript.Draft) (managedscript.Script, error) {
	s.lastRevise = draft
	return s.script, s.err
}

func (s *stubManagedScriptService) Archive(_ context.Context, _ auth.Session, id string) error {
	s.archivedID = id
	return s.err
}

func (s *stubManagedScriptService) SetAssignments(_ context.Context, _ auth.Session, _ string, inputs []managedscript.AssignmentInput) ([]managedscript.Assignment, error) {
	s.lastAssign = inputs
	return s.assignments, s.err
}

func (s *stubManagedScriptService) RunNow(_ context.Context, _ auth.Session, _ string, devices []string, approved int64) ([]managedscript.RunRequest, error) {
	s.lastRunNow, s.lastApproved, s.lastStartsAt = devices, approved, nil
	return s.runRequests, s.err
}

func (s *stubManagedScriptService) ScheduleRun(_ context.Context, _ auth.Session, _ string, devices []string, approved int64, startsAt time.Time) ([]managedscript.RunRequest, error) {
	at := startsAt.UTC()
	s.lastRunNow, s.lastApproved, s.lastStartsAt = devices, approved, &at
	return s.runRequests, s.err
}

func (s *stubManagedScriptService) ScheduledRuns(_ context.Context, _ auth.Session, filter managedscript.ScheduledRunFilter) ([]managedscript.ScheduledRun, error) {
	s.lastSchedFilter = filter
	return s.scheduledRuns, s.err
}

func (s *stubManagedScriptService) CancelScheduledRun(_ context.Context, _ auth.Session, scriptID, requestID string) error {
	s.cancelledScriptID, s.cancelledReqID = scriptID, requestID
	return s.err
}

func (s *stubManagedScriptService) Runs(_ context.Context, _ auth.Session, filter managedscript.RunFilter) ([]managedscript.RunView, error) {
	s.lastFilter = filter
	return s.runs, s.err
}

func (s *stubManagedScriptService) ClosedRequests(context.Context, auth.Session, managedscript.RunFilter) ([]managedscript.ClosedRequest, error) {
	return []managedscript.ClosedRequest{{DeviceName: "Withdrawn Mac"}}, s.err
}

func (s *stubManagedScriptService) WaitingForUser(context.Context, auth.Session, managedscript.RunFilter) ([]managedscript.WaitingRun, error) {
	return []managedscript.WaitingRun{{DeviceName: "Waiting Mac"}}, s.err
}

type stubAgentManagedScriptService struct {
	result managedscript.Result
	err    error
	raw    []byte
}

func (s *stubAgentManagedScriptService) Accept(_ context.Context, _ endpoint.SessionTokenDigest, raw []byte) (managedscript.Result, error) {
	s.raw = append([]byte(nil), raw...)
	return s.result, s.err
}

type stubManagedScriptAgentAuthority struct {
	deviceID string
	err      error
}

func (s stubManagedScriptAgentAuthority) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return s.deviceID, s.err
}

func mountTestManagedScriptRouter(t *testing.T, owner ManagedScriptService, agent AgentManagedScriptService, deviceID string) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := MountManagedScriptRoutes(router, &ManagedScriptRoutesConfig{
		Sessions:       endpointSecretSessions{},
		Service:        owner,
		ExpectedOrigin: endpointTestOrigin,
		RequestBytes:   managedscript.RequestBytes(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := MountAgentManagedScriptRoutes(router, &AgentManagedScriptRoutesConfig{
		Authority: stubManagedScriptAgentAuthority{deviceID: deviceID},
		Service:   agent,
	}); err != nil {
		t.Fatal(err)
	}
	return router
}

func ownerScriptRequest(method, path, body string) *http.Request {
	req := endpointSecretOwnerRequest(method, path, body)
	if method == http.MethodGet {
		req.Body = nil
		req.Header.Del("Content-Type")
	}
	return req
}

func TestManagedScriptOwnerRoutesContracts(t *testing.T) {
	t.Parallel()
	const (
		scriptID = "11111111-1111-4111-8111-111111111111"
		deviceID = "22222222-2222-4222-8222-222222222222"
		groupID  = "33333333-3333-4333-8333-333333333333"
	)
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	svc := &stubManagedScriptService{
		listItems: []managedscript.Summary{{ID: scriptID, Name: "Check disk", LatestRevision: 1, Interpreter: "zsh", ExecutionContext: managedscript.ContextRoot, CreatedAt: now}},
		script: managedscript.Script{
			Summary:             managedscript.Summary{ID: scriptID, Name: "Check disk", LatestRevision: 1, Interpreter: "zsh", ExecutionContext: managedscript.ContextRoot, CreatedAt: now},
			Revisions:           []managedscript.Revision{},
			AssignmentList:      []managedscript.Assignment{},
			PreviousAssignments: []managedscript.Assignment{{ID: "44444444-4444-4444-8444-444444444444", GroupID: groupID, GroupName: "Canary Macs", Frequency: managedscript.FrequencyOnce, RetryCount: 1, AssignedAt: now}},
		},
		assignments: []managedscript.Assignment{{ID: "44444444-4444-4444-8444-444444444444", GroupID: groupID, GroupName: "Canary Macs", Frequency: managedscript.FrequencyOnce, RetryCount: 1, AssignedAt: now}},
		runRequests: []managedscript.RunRequest{{ID: "55555555-5555-4555-8555-555555555555", DeviceID: deviceID, ScriptRevision: 1, ExpiresAt: now.Add(time.Hour)}},
		runs:        []managedscript.RunView{{RunID: "66666666-6666-4666-8666-666666666666", DeviceID: deviceID, DeviceName: "Studio Mac", ScriptID: scriptID, ScriptName: "Check disk", ScriptRevision: 1, Trigger: managedscript.TriggerRunNow, StartedAt: now, EndedAt: now.Add(50 * time.Millisecond), DurationMilliseconds: 50, Outcome: "exited", Failed: true, ReceivedAt: now}},
	}
	router := mountTestManagedScriptRouter(t, svc, &stubAgentManagedScriptService{}, deviceID)

	// List
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodGet, "/api/v1/scripts", ""))
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"Check disk"`) {
		t.Fatalf("list = %d %s", resp.Code, resp.Body.String())
	}

	// Create
	createBody := `{"name":"Check disk","description":"Disk check","interpreter":"zsh","executionContext":"root","body":"df -h","parameters":[{"name":"PARAM_TARGET","value":"/"}],"timeoutMilliseconds":10000,"outputBytesPerStream":4096}`
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodPost, "/api/v1/scripts", createBody))
	if resp.Code != http.StatusCreated || svc.lastCreate.Name != "Check disk" || len(svc.lastCreate.Parameters) != 1 {
		t.Fatalf("create = %d %s", resp.Code, resp.Body.String())
	}

	// Revise rejects unknown field "name"
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodPost, "/api/v1/scripts/"+scriptID+"/revisions", createBody))
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("revise with name = %d, want 400", resp.Code)
	}

	// Get includes previousAssignments
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodGet, "/api/v1/scripts/"+scriptID, ""))
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"previousAssignments":[`) || !strings.Contains(resp.Body.String(), `"Canary Macs"`) {
		t.Fatalf("get = %d %s", resp.Code, resp.Body.String())
	}

	// Revise accepts Draft
	reviseBody := `{"interpreter":"zsh","executionContext":"root","body":"df -h","parameters":[],"timeoutMilliseconds":10000,"outputBytesPerStream":4096}`
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodPost, "/api/v1/scripts/"+scriptID+"/revisions", reviseBody))
	if resp.Code != http.StatusCreated || svc.lastRevise.ExecutionContext != managedscript.ContextRoot || !strings.Contains(resp.Body.String(), `"previousAssignments":[`) {
		t.Fatalf("revise = %d %s", resp.Code, resp.Body.String())
	}

	// Assignments
	assignBody := `{"assignments":[{"groupId":"` + groupID + `","frequency":"recurring","intervalSeconds":3600,"retryCount":2,"approvedRevision":1}]}`
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodPut, "/api/v1/scripts/"+scriptID+"/assignments", assignBody))
	if resp.Code != http.StatusOK || len(svc.lastAssign) != 1 || svc.lastAssign[0].IntervalSeconds != 3600 || svc.lastAssign[0].ApprovedRevision != 1 {
		t.Fatalf("assign = %d %s", resp.Code, resp.Body.String())
	}

	// Run now
	runNowBody := `{"deviceIds":["` + deviceID + `"],"approvedRevision":2}`
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodPost, "/api/v1/scripts/"+scriptID+"/runs", runNowBody))
	if resp.Code != http.StatusCreated || len(svc.lastRunNow) != 1 || svc.lastRunNow[0] != deviceID || svc.lastApproved != 2 || svc.lastStartsAt != nil {
		t.Fatalf("runNow = %d %s", resp.Code, resp.Body.String())
	}

	// Scheduled one-off run
	scheduledAt := now.Add(2 * time.Hour)
	schedBody := `{"deviceIds":["` + deviceID + `"],"approvedRevision":2,"startsAt":"` + scheduledAt.Format(time.RFC3339Nano) + `"}`
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodPost, "/api/v1/scripts/"+scriptID+"/runs", schedBody))
	if resp.Code != http.StatusCreated || svc.lastStartsAt == nil || !svc.lastStartsAt.Equal(scheduledAt) {
		t.Fatalf("scheduleRun = %d %s", resp.Code, resp.Body.String())
	}
	for _, bad := range []string{
		`{"deviceIds":["` + deviceID + `"],"approvedRevision":2,"startsAt":"not-a-time"}`,
		`{"deviceIds":["` + deviceID + `"],"approvedRevision":2,"startsAt":""}`,
	} {
		resp = httptest.NewRecorder()
		router.ServeHTTP(resp, ownerScriptRequest(http.MethodPost, "/api/v1/scripts/"+scriptID+"/runs", bad))
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("scheduleRun with %s = %d, want 400", bad, resp.Code)
		}
	}

	// List pending scheduled runs
	const requestID = "77777777-7777-4777-8777-777777777777"
	svc.scheduledRuns = []managedscript.ScheduledRun{{
		ID: requestID, DeviceID: deviceID, DeviceName: "Studio Mac", ScriptID: scriptID, ScriptName: "Check disk",
		ScriptRevision: 1, RequestedAt: now, StartsAt: scheduledAt, ExpiresAt: scheduledAt.Add(24 * time.Hour),
	}}
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodGet, "/api/v1/scripts/"+scriptID+"/scheduled-runs?limit=20&after="+scheduledAt.Format(time.RFC3339Nano)+"&afterId="+requestID, ""))
	if resp.Code != http.StatusOK || svc.lastSchedFilter.ScriptID != scriptID || svc.lastSchedFilter.Limit != 20 || svc.lastSchedFilter.AfterID != requestID || !strings.Contains(resp.Body.String(), `"Studio Mac"`) {
		t.Fatalf("scheduledRuns = %d %+v %s", resp.Code, svc.lastSchedFilter, resp.Body.String())
	}
	for _, badQuery := range []string{"?limit=0", "?after=" + scheduledAt.Format(time.RFC3339Nano), "?afterId=" + requestID, "?unknown=1"} {
		resp = httptest.NewRecorder()
		router.ServeHTTP(resp, ownerScriptRequest(http.MethodGet, "/api/v1/scripts/"+scriptID+"/scheduled-runs"+badQuery, ""))
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("scheduledRuns %s = %d, want 400", badQuery, resp.Code)
		}
	}

	// Cancel scheduled run
	for _, bad := range []string{"null", `{"reason":"nope"}`} {
		resp = httptest.NewRecorder()
		router.ServeHTTP(resp, ownerScriptRequest(http.MethodPost, "/api/v1/scripts/"+scriptID+"/scheduled-runs/"+requestID+"/cancel", bad))
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("cancel with %s = %d, want 400", bad, resp.Code)
		}
	}
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodPost, "/api/v1/scripts/"+scriptID+"/scheduled-runs/"+requestID+"/cancel", `{}`))
	if resp.Code != http.StatusNoContent || svc.cancelledScriptID != scriptID || svc.cancelledReqID != requestID {
		t.Fatalf("cancel = %d script=%q req=%q", resp.Code, svc.cancelledScriptID, svc.cancelledReqID)
	}

	// Runs with failed=true filter on script and device
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodGet, "/api/v1/scripts/"+scriptID+"/runs?failed=true&limit=25", ""))
	if resp.Code != http.StatusOK || !svc.lastFilter.FailedOnly || svc.lastFilter.ScriptID != scriptID || svc.lastFilter.Limit != 25 || !strings.Contains(resp.Body.String(), `"deviceName":"Studio Mac"`) || !strings.Contains(resp.Body.String(), `"endedAt":`) {
		t.Fatalf("script runs = %d %+v %s", resp.Code, svc.lastFilter, resp.Body.String())
	}
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/script-runs?failed=true", ""))
	if resp.Code != http.StatusOK || !svc.lastFilter.FailedOnly || svc.lastFilter.DeviceID != deviceID {
		t.Fatalf("device runs = %d %+v", resp.Code, svc.lastFilter)
	}

	// A waiting script has not run. It leads the first page only, and is no failure.
	for query, waits := range map[string]bool{"": true, "?failed=true": false, "?before=2026-12-13T10:00:00Z": false} {
		for _, path := range []string{"/api/v1/scripts/" + scriptID + "/runs", "/api/v1/devices/" + deviceID + "/script-runs"} {
			resp = httptest.NewRecorder()
			router.ServeHTTP(resp, ownerScriptRequest(http.MethodGet, path+query, ""))
			if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "Waiting Mac") != waits || strings.Contains(resp.Body.String(), "Withdrawn Mac") != waits || !strings.Contains(resp.Body.String(), `"waitingForUser":[`) {
				t.Fatalf("GET %s%s = %d %s, want waiting scripts %t", path, query, resp.Code, resp.Body.String(), waits)
			}
		}
	}

	// Archive rejects null or trailing tokens, accepts exact {}
	for _, bad := range []string{"null", "{} {}", `{"extra":1}`} {
		resp = httptest.NewRecorder()
		router.ServeHTTP(resp, ownerScriptRequest(http.MethodPost, "/api/v1/scripts/"+scriptID+"/archive", bad))
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("archive with %q = %d, want 400", bad, resp.Code)
		}
	}
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, ownerScriptRequest(http.MethodPost, "/api/v1/scripts/"+scriptID+"/archive", `{}`))
	if resp.Code != http.StatusNoContent || svc.archivedID != scriptID {
		t.Fatalf("archive = %d id=%q", resp.Code, svc.archivedID)
	}
}

func TestManagedScriptRunCursorUsesBothReadRoutes(t *testing.T) {
	t.Parallel()
	const scriptID = "11111111-1111-4111-8111-111111111111"
	const deviceID = "22222222-2222-4222-8222-222222222222"
	const runID = "33333333-3333-4333-8333-333333333333"
	const before = "2026-12-13T10:00:00.123456Z"
	boundaryTime, err := time.Parse(time.RFC3339Nano, before)
	if err != nil {
		t.Fatal(err)
	}

	svc := &stubManagedScriptService{}
	router := mountTestManagedScriptRouter(t, svc, &stubAgentManagedScriptService{}, deviceID)
	for _, path := range []string{"/api/v1/scripts/" + scriptID + "/runs", "/api/v1/devices/" + deviceID + "/script-runs"} {
		for _, tc := range []struct {
			query    string
			runID    string
			deviceID string
			limit    int
		}{
			{query: "?before=" + before},
			{query: "?failed=true&limit=25&before=" + before + "&beforeRunId=" + runID + "&beforeDeviceId=" + deviceID, runID: runID, deviceID: deviceID, limit: 25},
		} {
			resp := httptest.NewRecorder()
			router.ServeHTTP(resp, ownerScriptRequest(http.MethodGet, path+tc.query, ""))
			got := svc.lastFilter
			if resp.Code != http.StatusOK || got.Before == nil || !got.Before.Equal(boundaryTime) || got.BeforeRunID != tc.runID || got.BeforeDeviceID != tc.deviceID || got.Limit != tc.limit || got.FailedOnly != (tc.limit != 0) {
				t.Fatalf("GET %s%s = %d %+v, want 200 and exact boundary and filters", path, tc.query, resp.Code, got)
			}
		}
		for _, query := range []string{
			"?before=" + before + "&beforeRunId=" + runID,
			"?beforeRunId=" + runID + "&beforeDeviceId=" + deviceID,
			"?before=" + before + "&beforeRunId=invalid&beforeDeviceId=" + deviceID,
		} {
			resp := httptest.NewRecorder()
			router.ServeHTTP(resp, ownerScriptRequest(http.MethodGet, path+query, ""))
			if resp.Code != http.StatusBadRequest {
				t.Fatalf("GET %s%s = %d, want 400", path, query, resp.Code)
			}
		}
	}
}

func TestManagedScriptAgentResultRouteEnforcesIngressBudgetAndStatusCodes(t *testing.T) {
	t.Parallel()
	const deviceID = "22222222-2222-4222-8222-222222222222"
	const runID = "66666666-6666-4666-8666-666666666666"
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	agentSvc := &stubAgentManagedScriptService{result: managedscript.Result{Status: "committed", RunID: runID, ReceivedAt: now}}
	router := mountTestManagedScriptRouter(t, &stubManagedScriptService{}, agentSvc, deviceID)

	bearer := "Bearer " + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x41}, 32))
	req := httptest.NewRequest(http.MethodPost, agentManagedScriptResultsPath, strings.NewReader(`{"ok":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", bearer)
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"committed"`) {
		t.Fatalf("agent accept = %d %s", resp.Code, resp.Body.String())
	}

	oversize := bytes.Repeat([]byte("a"), managedscript.Limits().Protocol.ResultIngressBytes+1)
	req = httptest.NewRequest(http.MethodPost, agentManagedScriptResultsPath, bytes.NewReader(oversize))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", bearer)
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, req)
	if resp.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize = %d, want 413", resp.Code)
	}
}

func TestManagedScriptOpenAPIMatchesDraftRequestSchemas(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addManagedScriptOpenAPI(document, &ManagedScriptRoutesConfig{}, &AgentManagedScriptRoutesConfig{})
	rendered, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Paths map[string]map[string]struct {
			RequestBody *struct {
				Content map[string]struct {
					Schema struct {
						Required   []string `json:"required"`
						Properties map[string]struct {
							Enum []string `json:"enum"`
						} `json:"properties"`
						If   any `json:"if"`
						Then any `json:"then"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(rendered, &parsed); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/scripts", "/api/v1/scripts/{scriptId}/revisions"} {
		schema := parsed.Paths[path]["post"].RequestBody.Content["application/json"].Schema
		contexts := schema.Properties["executionContext"].Enum
		if !slices.Equal(contexts, []string{"root", "signed-in-user"}) || schema.If != nil || schema.Then != nil {
			t.Fatalf("%s must document root first and then the signed-in user, with parameters", path)
		}
	}
	revisionsRequired := parsed.Paths["/api/v1/scripts/{scriptId}/revisions"]["post"].RequestBody.Content["application/json"].Schema.Required
	if slices.Contains(revisionsRequired, "name") {
		t.Fatalf("revisions OpenAPI must not require unknown field name: %v", revisionsRequired)
	}
	for _, required := range []string{"interpreter", "executionContext", "body", "timeoutMilliseconds", "outputBytesPerStream"} {
		if !slices.Contains(revisionsRequired, required) {
			t.Fatalf("revisions OpenAPI missing required %q: %v", required, revisionsRequired)
		}
	}
	createRequired := parsed.Paths["/api/v1/scripts"]["post"].RequestBody.Content["application/json"].Schema.Required
	for _, required := range []string{"name", "interpreter", "executionContext", "body", "timeoutMilliseconds", "outputBytesPerStream"} {
		if !slices.Contains(createRequired, required) {
			t.Fatalf("create OpenAPI missing required %q: %v", required, createRequired)
		}
	}
}
