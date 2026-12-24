package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

type postureRouteService struct {
	err            error
	fleets         []posture.FleetQuery
	devices        []string
	grants         []posture.GrantRequest
	revokes        [][2]string
	fleet          posture.FleetView
	toggles        []postureToggle
	delays         []int
	macDelays      []int
	cohorts        []posture.CohortGrantRequest
	cohortRevokes  []string
	policyRequests []posture.CheckPolicyRequest
	// limits are the periods the device read was judged under.
	limits posture.Limits
}

type postureToggle struct {
	policy, rule string
	off          bool
}

func (s *postureRouteService) FleetPage(_ context.Context, _ auth.Session, query posture.FleetQuery) (posture.FleetView, error) {
	s.fleets = append(s.fleets, query)
	return s.fleet, s.err
}
func (s *postureRouteService) Device(_ context.Context, _ auth.Session, enrolment string) (posture.DeviceView, error) {
	s.devices = append(s.devices, enrolment)
	return posture.DeviceView{AsOf: postureRouteNow, Limits: s.limits, Device: posture.Device{EnrolmentID: enrolment, Platform: "macos", Verdict: posture.Verdict{State: posture.StateUnknown, Rules: []posture.RuleResult{}}}, Policy: posture.MacOSPolicy, Exceptions: []posture.ExceptionRecord{}}, s.err
}
func (s *postureRouteService) Grant(_ context.Context, session auth.Session, request posture.GrantRequest) (posture.ExceptionRecord, error) {
	s.grants = append(s.grants, request)
	return posture.ExceptionRecord{ID: uuid.NewString(), PolicyID: "macos", RuleID: request.RuleID, GrantedBy: session.UserID, GrantedAt: postureRouteNow, ExpiresAt: request.ExpiresAt, State: "active"}, s.err
}
func (s *postureRouteService) Revoke(_ context.Context, session auth.Session, enrolment, exception string) (posture.ExceptionRecord, error) {
	s.revokes = append(s.revokes, [2]string{enrolment, exception})
	by := session.UserID
	return posture.ExceptionRecord{ID: exception, PolicyID: "macos", RuleID: "firewall", GrantedBy: by, GrantedAt: postureRouteNow, ExpiresAt: postureRouteNow.Add(time.Hour), RevokedBy: &by, RevokedAt: &postureRouteNow, State: "revoked"}, s.err
}

func (s *postureRouteService) SetRuleSwitch(_ context.Context, session auth.Session, policyID, ruleID string, switchedOff bool) (posture.RuleSwitch, error) {
	s.toggles = append(s.toggles, postureToggle{policyID, ruleID, switchedOff})
	return posture.RuleSwitch{PolicyID: policyID, RuleID: ruleID, SwitchedOff: switchedOff, ChangedBy: session.UserID, ChangedAt: postureRouteNow}, s.err
}

func (s *postureRouteService) SetIOSUpdateDelay(_ context.Context, session auth.Session, delayDays int) (posture.IOSUpdateDelaySetting, error) {
	s.delays = append(s.delays, delayDays)
	by := session.UserID
	return posture.IOSUpdateDelaySetting{DelayDays: &delayDays, ChangedBy: &by, ChangedAt: &postureRouteNow, MaximumDays: 90}, s.err
}

func (s *postureRouteService) SetMacOSUpdateDelay(_ context.Context, session auth.Session, delayDays int) (posture.UpdateDelaySetting, error) {
	s.macDelays = append(s.macDelays, delayDays)
	by := session.UserID
	return posture.UpdateDelaySetting{DelayDays: &delayDays, ChangedBy: &by, ChangedAt: &postureRouteNow, MaximumDays: 90}, s.err
}

func (s *postureRouteService) PreviewCohort(_ context.Context, _ auth.Session, group string) (posture.CohortPreview, error) {
	return posture.CohortPreview{GroupID: group, GroupRevision: 1, MemberCount: 2}, s.err
}

func (s *postureRouteService) GrantCohort(_ context.Context, session auth.Session, request posture.CohortGrantRequest) (posture.CohortExceptionRecord, error) {
	s.cohorts = append(s.cohorts, request)
	return posture.CohortExceptionRecord{ID: uuid.NewString(), GroupID: request.GroupID, GroupName: "Servers", PolicyID: request.PolicyID, RuleID: request.RuleID, GrantedBy: session.UserID, GrantedAt: postureRouteNow, ExpiresAt: request.ExpiresAt, State: "active"}, s.err
}

func (s *postureRouteService) RevokeCohort(_ context.Context, session auth.Session, exception string) (posture.CohortExceptionRecord, error) {
	s.cohortRevokes = append(s.cohortRevokes, exception)
	by := session.UserID
	return posture.CohortExceptionRecord{ID: exception, GroupID: uuid.NewString(), GroupName: "Servers", PolicyID: "macos", RuleID: "firewall", GrantedBy: by, GrantedAt: postureRouteNow, ExpiresAt: postureRouteNow.Add(time.Hour), RevokedBy: &by, RevokedAt: &postureRouteNow, State: "revoked"}, s.err
}

var postureRouteNow = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

func postureRouter(t *testing.T, service *postureRouteService, responseBytes uint64) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	user, session := uuid.NewString(), uuid.NewString()
	if err := MountPostureRoutes(router, PostureRoutesConfig{
		ExpectedOrigin: ownerEnrollmentTestOrigin, Service: service, ResponseBytes: responseBytes,
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{ID: session, UserID: user, Scope: auth.GeneralSession}, nil
		}),
	}); err != nil {
		t.Fatal(err)
	}
	return router
}

// Both reads state the periods their verdicts were judged under, whatever the
// limits file's shipped defaults are.
func TestPostureReadsStateThePeriodsTheyWereJudgedUnder(t *testing.T) {
	t.Parallel()
	edited := posture.Limits{FactMaxAge: 6 * time.Hour, OfflineNonCompliant: 2 * 24 * time.Hour}
	service := &postureRouteService{limits: edited, fleet: posture.FleetView{AsOf: postureRouteNow, Complete: true, Limits: edited, Devices: []posture.Device{}}}
	router := postureRouter(t, service, 0)
	for _, path := range []string{postureDevicesPath, postureDevicesPath + "/" + uuid.NewString()} {
		response := updateLatestServe(router, updateLatestRequest(http.MethodGet, path, "", true))
		var body map[string]json.RawMessage
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil {
			t.Fatalf("GET %s: %d %s", path, response.Code, response.Body.String())
		}
		for key, want := range map[string]string{"factMaxAgeSeconds": "21600", "offlineNonCompliantSeconds": "172800", "exceptionMaximumSeconds": "7776000"} {
			if string(body[key]) != want {
				t.Fatalf("%s %s = %s, want %s", path, key, body[key], want)
			}
		}
	}
}

func TestPostureFleetReadEchoesTheLimitsAndRequiresTheOwnerGETContract(t *testing.T) {
	t.Parallel()
	service := &postureRouteService{fleet: posture.FleetView{AsOf: postureRouteNow, Complete: true, Limits: posture.Limits{FactMaxAge: 24 * time.Hour, OfflineNonCompliant: 7 * 24 * time.Hour}, Policies: []posture.Policy{posture.MacOSPolicy}, CheckPolicies: []posture.AppliedPolicy{}, IOSUpdateDelay: posture.IOSUpdateDelaySetting{MaximumDays: 90}, MacOSUpdateDelay: posture.UpdateDelaySetting{MaximumDays: 90}, Devices: []posture.Device{}, CohortExceptions: []posture.CohortExceptionRecord{}}}
	router := postureRouter(t, service, 0)
	if r := updateLatestServe(router, updateLatestRequest(http.MethodGet, postureDevicesPath, "", false)); r.Code != http.StatusUnauthorized || len(service.fleets) != 0 {
		t.Fatalf("GET without the CSRF header: %d", r.Code)
	}
	response := updateLatestServe(router, updateLatestRequest(http.MethodGet, postureDevicesPath, "", true))
	var body map[string]json.RawMessage
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &body) != nil {
		t.Fatalf("GET: %d %s", response.Code, response.Body.String())
	}
	for key, want := range map[string]string{"schemaVersion": "1", "complete": "true", "factMaxAgeSeconds": "86400", "offlineNonCompliantSeconds": "604800", "exceptionMaximumSeconds": "7776000"} {
		if string(body[key]) != want {
			t.Fatalf("%s = %s, want %s", key, body[key], want)
		}
	}
	// The setting is read with the fleet: unset until an Owner sets it.
	// The cohort exception history is read with the fleet too.
	if len(body) != 15 || string(body["nextCursor"]) != "null" || string(body["exceptions"]) != "[]" || string(body["checkPolicies"]) != "[]" || !bytes.Contains(body["iosUpdateDelay"], []byte(`"delayDays":null`)) || !bytes.Contains(body["macosUpdateDelay"], []byte(`"delayDays":null`)) || string(body["cohortExceptions"]) != "[]" {
		t.Fatalf("fleet keys = %d: %s", len(body), response.Body.String())
	}
	for name, mutate := range map[string]func(*http.Request){
		"query":            func(r *http.Request) { r.URL.RawQuery = "state=stale" },
		"cursor":           func(r *http.Request) { r.URL.RawQuery = "cursor=NOT-A-UUID" },
		"invalid endpoint": func(r *http.Request) { r.URL.RawQuery = "deviceId=bad" },
		"empty enrolment":  func(r *http.Request) { r.URL.RawQuery = "enrolmentId=" },
		"mixed over bound": func(r *http.Request) {
			r.URL.RawQuery = strings.Repeat("deviceId="+uuid.NewString()+"&", 1000) + "enrolmentId=" + uuid.NewString()
		},
		"empty cursor": func(r *http.Request) { r.URL.RawQuery = "cursor=" },
		"two cursors": func(r *http.Request) {
			r.URL.RawQuery = "cursor=" + uuid.NewString() + "&cursor=" + uuid.NewString()
		},
		"zero limit":      func(r *http.Request) { r.URL.RawQuery = "limit=0" },
		"limit over":      func(r *http.Request) { r.URL.RawQuery = "limit=1001" },
		"padded limit":    func(r *http.Request) { r.URL.RawQuery = "limit=01" },
		"content type":    func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
		"idempotency key": func(r *http.Request) { r.Header.Set("Idempotency-Key", "synthetic-key-000001") },
		"cross site":      func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"foreign origin":  func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
	} {
		request := updateLatestRequest(http.MethodGet, postureDevicesPath, "", true)
		mutate(request)
		if r := updateLatestServe(router, request); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	after := uuid.NewString()
	if r := updateLatestServe(router, updateLatestRequest(http.MethodGet, postureDevicesPath+"?cursor="+after+"&limit=1000", "", true)); r.Code != http.StatusOK {
		t.Fatalf("a later page: %d", r.Code)
	}
	if !slices.Equal(service.fleets, []posture.FleetQuery{{}, {Cursor: after, Limit: 1000}}) {
		t.Fatalf("fleet reads = %+v", service.fleets)
	}
	// A body over the response bound with no device to leave out is refused.
	small := postureRouter(t, service, 16)
	if r := updateLatestServe(small, updateLatestRequest(http.MethodGet, postureDevicesPath, "", true)); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("an over-bound body: %d", r.Code)
	}
}

// A page over the response bound lists fewer devices and says where the next
// page starts; it is not a 503.
func TestPostureFleetPageOverTheResponseBoundIsShortened(t *testing.T) {
	t.Parallel()
	view := posture.FleetView{AsOf: postureRouteNow, Complete: true, Policies: []posture.Policy{posture.MacOSPolicy}, CohortExceptions: []posture.CohortExceptionRecord{}}
	for i := range 8 {
		view.Devices = append(view.Devices, posture.Device{EnrolmentID: fmt.Sprintf("%08d-0000-4000-8000-000000000000", i+1), Platform: "macos", Verdict: posture.Verdict{State: posture.StateUnknown, PolicyID: "macos"}})
	}
	read := func(responseBytes uint64) (*httptest.ResponseRecorder, []string, *string) {
		t.Helper()
		response := updateLatestServe(postureRouter(t, &postureRouteService{fleet: view}, responseBytes), updateLatestRequest(http.MethodGet, postureDevicesPath, "", true))
		var body struct {
			Devices    []struct{ EnrolmentID string }
			NextCursor *string
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		ids := []string{}
		for _, device := range body.Devices {
			ids = append(ids, device.EnrolmentID)
		}
		return response, ids, body.NextCursor
	}
	whole, ids, cursor := read(0)
	if whole.Code != http.StatusOK || len(ids) != 8 || cursor != nil {
		t.Fatalf("whole page: %d, %d devices, cursor %v", whole.Code, len(ids), cursor)
	}
	short, some, cursor := read(uint64(whole.Body.Len()) - 100) // #nosec G115 -- a body length is never negative.
	if short.Code != http.StatusOK || len(some) == 0 || len(some) >= 8 || cursor == nil || *cursor != some[len(some)-1] || !slices.Equal(some, ids[:len(some)]) {
		t.Fatalf("over the bound: %d, %d devices, cursor %v", short.Code, len(some), cursor)
	}
}

func TestPostureDeviceReadMapsServiceFailures(t *testing.T) {
	t.Parallel()
	enrolment := uuid.NewString()
	for err, status := range map[error]int{nil: http.StatusOK, posture.ErrNotFound: http.StatusNotFound, posture.ErrForbidden: http.StatusForbidden, posture.ErrUnavailable: http.StatusServiceUnavailable, errors.New("other"): http.StatusServiceUnavailable} {
		service := &postureRouteService{err: err}
		if r := updateLatestServe(postureRouter(t, service, 0), updateLatestRequest(http.MethodGet, "/api/v1/posture/devices/"+enrolment, "", true)); r.Code != status || len(service.devices) != 1 || service.devices[0] != enrolment {
			t.Errorf("%v: %d %s", err, r.Code, r.Body.String())
		}
	}
	service := &postureRouteService{}
	if r := updateLatestServe(postureRouter(t, service, 0), updateLatestRequest(http.MethodGet, "/api/v1/posture/devices/NOT-A-UUID", "", true)); r.Code != http.StatusBadRequest || len(service.devices) != 0 {
		t.Fatalf("a malformed device id: %d", r.Code)
	}
}

func TestPostureGrantAcceptsOnlyAWholeSecondUTCExpiryAndNoIdempotencyKey(t *testing.T) {
	t.Parallel()
	enrolment := uuid.NewString()
	path := "/api/v1/posture/devices/" + enrolment + "/exceptions"
	service := &postureRouteService{}
	router := postureRouter(t, service, 0)
	response := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, `{"ruleId":"storage-encryption","expiresAt":"2026-12-01T23:59:59Z"}`, true))
	var body struct {
		SchemaVersion int                     `json:"schemaVersion"`
		Exception     posture.ExceptionRecord `json:"exception"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.SchemaVersion != 1 || body.Exception.RuleID != "storage-encryption" {
		t.Fatalf("grant: %d %s", response.Code, response.Body.String())
	}
	if len(service.grants) != 1 || service.grants[0].EnrolmentID != enrolment || !service.grants[0].ExpiresAt.Equal(time.Date(2026, 12, 1, 23, 59, 59, 0, time.UTC)) {
		t.Fatalf("grant request = %+v", service.grants)
	}
	for name, raw := range map[string]string{
		"offset":       `{"ruleId":"firewall","expiresAt":"2026-12-01T23:59:59+01:00"}`,
		"fraction":     `{"ruleId":"firewall","expiresAt":"2026-12-01T23:59:59.5Z"}`,
		"date only":    `{"ruleId":"firewall","expiresAt":"2026-12-01"}`,
		"missing rule": `{"expiresAt":"2026-12-01T23:59:59Z"}`,
		"reason text":  `{"ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z","reason":"server"}`,
		"number rule":  `{"ruleId":7,"expiresAt":"2026-12-01T23:59:59Z"}`,
	} {
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, raw, true)); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	keyed := updateLatestRequest(http.MethodPost, path, `{"ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z"}`, true)
	keyed.Header.Set("Idempotency-Key", "synthetic-grant-key-0001")
	if r := updateLatestServe(router, keyed); r.Code != http.StatusBadRequest {
		t.Fatalf("an Idempotency-Key: %d", r.Code)
	}
	if len(service.grants) != 1 {
		t.Fatalf("invalid requests reached the service: %d", len(service.grants))
	}
	for err, status := range map[error]int{posture.ErrInvalidInput: http.StatusBadRequest, posture.ErrForbidden: http.StatusForbidden, posture.ErrNotFound: http.StatusNotFound, posture.ErrConflict: http.StatusConflict, posture.ErrRuleNotApplicable: http.StatusConflict} {
		failing := &postureRouteService{err: err}
		if r := updateLatestServe(postureRouter(t, failing, 0), updateLatestRequest(http.MethodPost, path, `{"ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z"}`, true)); r.Code != status {
			t.Errorf("%v: %d", err, r.Code)
		}
	}
	// A not-applicable refusal carries the same closed body as any conflict: it
	// names no rule, device or reason text.
	conflict := updateLatestServe(postureRouter(t, &postureRouteService{err: posture.ErrConflict}, 0), updateLatestRequest(http.MethodPost, path, `{"ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z"}`, true))
	inapplicable := updateLatestServe(postureRouter(t, &postureRouteService{err: posture.ErrRuleNotApplicable}, 0), updateLatestRequest(http.MethodPost, path, `{"ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z"}`, true))
	closedBody := func(raw []byte) map[string]any {
		var body map[string]any
		if json.Unmarshal(raw, &body) != nil {
			t.Fatalf("unreadable error body %s", raw)
		}
		delete(body, "requestId")
		return body
	}
	if inapplicable.Code != http.StatusConflict || !reflect.DeepEqual(closedBody(inapplicable.Body.Bytes()), closedBody(conflict.Body.Bytes())) || bytes.Contains(inapplicable.Body.Bytes(), []byte("applicable")) {
		t.Errorf("not-applicable grant body = %d %s, want the closed conflict body %s", inapplicable.Code, inapplicable.Body.String(), conflict.Body.String())
	}
}

func TestPostureRevokeTakesAnEmptyBodyAndBothIdentifiers(t *testing.T) {
	t.Parallel()
	enrolment, exception := uuid.NewString(), uuid.NewString()
	path := "/api/v1/posture/devices/" + enrolment + "/exceptions/" + exception + "/revoke"
	service := &postureRouteService{}
	router := postureRouter(t, service, 0)
	if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, `{}`, true)); r.Code != http.StatusOK || len(service.revokes) != 1 || service.revokes[0] != [2]string{enrolment, exception} {
		t.Fatalf("revoke: %d %s", r.Code, r.Body.String())
	}
	if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, `{"reason":"x"}`, true)); r.Code != http.StatusBadRequest {
		t.Fatalf("a revoke body with fields: %d", r.Code)
	}
	if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, "/api/v1/posture/devices/"+enrolment+"/exceptions/x/revoke", `{}`, true)); r.Code != http.StatusBadRequest {
		t.Fatalf("a malformed exception id: %d", r.Code)
	}
	if r := updateLatestServe(postureRouter(t, &postureRouteService{err: posture.ErrConflict}, 0), updateLatestRequest(http.MethodPost, path, `{}`, true)); r.Code != http.StatusConflict {
		t.Fatalf("a second revoke: %d", r.Code)
	}
	if len(service.revokes) != 1 {
		t.Fatalf("invalid revokes reached the service: %d", len(service.revokes))
	}
}

func TestPostureCohortGrantAndRevokeTakeOnlyTheClosedFields(t *testing.T) {
	t.Parallel()
	group := uuid.NewString()
	path := "/api/v1/posture/cohort-exceptions"
	service := &postureRouteService{}
	router := postureRouter(t, service, 0)
	valid := `{"groupId":"` + group + `","groupRevision":1,"policyId":"macos","ruleId":"storage-encryption","expiresAt":"2026-12-01T23:59:59Z"}`
	response := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, valid, true))
	var body struct {
		SchemaVersion int                           `json:"schemaVersion"`
		Exception     posture.CohortExceptionRecord `json:"exception"`
	}
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.SchemaVersion != 1 || body.Exception.GroupID != group {
		t.Fatalf("cohort grant: %d %s", response.Code, response.Body.String())
	}
	if want := []posture.CohortGrantRequest{{GroupID: group, GroupRevision: 1, PolicyID: "macos", RuleID: "storage-encryption", ExpiresAt: time.Date(2026, 12, 1, 23, 59, 59, 0, time.UTC)}}; !reflect.DeepEqual(service.cohorts, want) {
		t.Fatalf("cohort grant request = %+v", service.cohorts)
	}
	for name, raw := range map[string]string{
		"missing revision":  strings.Replace(valid, `"groupRevision":1,`, "", 1),
		"zero revision":     strings.Replace(valid, `"groupRevision":1`, `"groupRevision":0`, 1),
		"fraction revision": strings.Replace(valid, `"groupRevision":1`, `"groupRevision":1.5`, 1),
		"missing group":     `{"groupRevision":1,"policyId":"macos","ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z"}`,
		"missing policy":    `{"groupRevision":1,"groupId":"` + group + `","ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z"}`,
		"bad group":         `{"groupRevision":1,"groupId":"servers","policyId":"macos","ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z"}`,
		"upper group":       `{"groupRevision":1,"groupId":"` + strings.ToUpper(group) + `","policyId":"macos","ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z"}`,
		"bad policy":        `{"groupRevision":1,"groupId":"` + group + `","policyId":"MacOS","ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z"}`,
		"offset":            `{"groupRevision":1,"groupId":"` + group + `","policyId":"macos","ruleId":"firewall","expiresAt":"2026-12-01T23:59:59+01:00"}`,
		"reason text":       `{"groupRevision":1,"groupId":"` + group + `","policyId":"macos","ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z","reason":"servers"}`,
		"enrolment":         `{"groupRevision":1,"groupId":"` + group + `","enrolmentId":"` + group + `","policyId":"macos","ruleId":"firewall","expiresAt":"2026-12-01T23:59:59Z"}`,
	} {
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, raw, true)); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	keyed := updateLatestRequest(http.MethodPost, path, valid, true)
	keyed.Header.Set("Idempotency-Key", "synthetic-grant-key-0001")
	if r := updateLatestServe(router, keyed); r.Code != http.StatusBadRequest {
		t.Fatalf("an Idempotency-Key: %d", r.Code)
	}
	if len(service.cohorts) != 1 {
		t.Fatalf("invalid requests reached the service: %d", len(service.cohorts))
	}
	for err, status := range map[error]int{posture.ErrInvalidInput: http.StatusBadRequest, posture.ErrForbidden: http.StatusForbidden, posture.ErrNotFound: http.StatusNotFound, posture.ErrConflict: http.StatusConflict, posture.ErrUnavailable: http.StatusServiceUnavailable} {
		if r := updateLatestServe(postureRouter(t, &postureRouteService{err: err}, 0), updateLatestRequest(http.MethodPost, path, valid, true)); r.Code != status {
			t.Errorf("%v: %d", err, r.Code)
		}
	}

	exception := uuid.NewString()
	revoke := path + "/" + exception + "/revoke"
	if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, revoke, `{}`, true)); r.Code != http.StatusOK || !reflect.DeepEqual(service.cohortRevokes, []string{exception}) {
		t.Fatalf("cohort revoke: %d %s", r.Code, r.Body.String())
	}
	if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, revoke, `{"reason":"x"}`, true)); r.Code != http.StatusBadRequest {
		t.Fatalf("a cohort revoke body with fields: %d", r.Code)
	}
	if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, path+"/x/revoke", `{}`, true)); r.Code != http.StatusBadRequest {
		t.Fatalf("a malformed cohort exception id: %d", r.Code)
	}
	if r := updateLatestServe(postureRouter(t, &postureRouteService{err: posture.ErrConflict}, 0), updateLatestRequest(http.MethodPost, revoke, `{}`, true)); r.Code != http.StatusConflict {
		t.Fatalf("a second cohort revoke: %d", r.Code)
	}
	if len(service.cohortRevokes) != 1 {
		t.Fatalf("invalid cohort revokes reached the service: %d", len(service.cohortRevokes))
	}
}

// The console fixtures are the exact wire bodies these routes produce: each
// decodes into the route's own shape with no unknown key and re-encodes to the
// same bytes.
func TestPostureConsoleFixturesAreTheRouteWireShape(t *testing.T) {
	t.Parallel()
	type fleetBody struct {
		SchemaVersion int `json:"schemaVersion"`
		posture.FleetResponse
		postureBounds
	}
	type deviceBody struct {
		SchemaVersion int `json:"schemaVersion"`
		posture.DeviceView
		postureBounds
	}
	type exceptionBody struct {
		SchemaVersion int                     `json:"schemaVersion"`
		Exception     posture.ExceptionRecord `json:"exception"`
	}
	type delayBody struct {
		SchemaVersion  int                           `json:"schemaVersion"`
		IOSUpdateDelay posture.IOSUpdateDelaySetting `json:"iosUpdateDelay"`
	}
	type macDelayBody struct {
		SchemaVersion    int                        `json:"schemaVersion"`
		MacOSUpdateDelay posture.UpdateDelaySetting `json:"macosUpdateDelay"`
	}
	for name, target := range map[string]func() any{
		"ios-update-delay":   func() any { return &delayBody{} },
		"macos-update-delay": func() any { return &macDelayBody{} },
		"fleet":              func() any { return &fleetBody{} },
		"device":             func() any { return &deviceBody{} },
		"device-excepted":    func() any { return &deviceBody{} },
		"grant":              func() any { return &exceptionBody{} },
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "features", "mdm-posture", name+".fixture.json")) // #nosec G304 -- fixed committed fixture names.
		if err != nil {
			t.Fatal(err)
		}
		value := target()
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(value); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		encoded, err := json.MarshalIndent(value, "", "  ")
		if err != nil || !bytes.Equal(append(encoded, '\n'), raw) {
			t.Fatalf("%s fixture is not the route's wire shape", name)
		}
	}
}

func TestPostureRuleSwitchTakesOnlyTheBooleanAndMapsServiceFailures(t *testing.T) {
	t.Parallel()
	path := "/api/v1/posture/policies/macos/rules/password-required/switch"
	service := &postureRouteService{}
	router := postureRouter(t, service, 0)
	for _, off := range []bool{true, false} {
		body := `{"switchedOff":false}`
		if off {
			body = `{"switchedOff":true}`
		}
		response := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, body, true))
		var decoded struct {
			SchemaVersion int                `json:"schemaVersion"`
			Switch        posture.RuleSwitch `json:"switch"`
		}
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &decoded) != nil || decoded.SchemaVersion != 1 || decoded.Switch.SwitchedOff != off || decoded.Switch.RuleID != "password-required" {
			t.Fatalf("switch %v: %d %s", off, response.Code, response.Body.String())
		}
	}
	if want := []postureToggle{{"macos", "password-required", true}, {"macos", "password-required", false}}; !reflect.DeepEqual(service.toggles, want) {
		t.Fatalf("toggles = %+v", service.toggles)
	}
	for name, raw := range map[string]string{
		"missing":     `{}`,
		"string":      `{"switchedOff":"true"}`,
		"number":      `{"switchedOff":1}`,
		"null":        `{"switchedOff":null}`,
		"reason text": `{"switchedOff":true,"reason":"not collected"}`,
		"device":      `{"switchedOff":true,"enrolmentId":"11111111-1111-4111-8111-111111111111"}`,
	} {
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, raw, true)); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	for name, target := range map[string]string{
		"upper policy": "/api/v1/posture/policies/MacOS/rules/firewall/switch",
		"rule text":    "/api/v1/posture/policies/macos/rules/Fire%20wall/switch",
	} {
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, target, `{"switchedOff":true}`, true)); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	keyed := updateLatestRequest(http.MethodPost, path, `{"switchedOff":true}`, true)
	keyed.Header.Set("Idempotency-Key", "synthetic-switch-key-001")
	if r := updateLatestServe(router, keyed); r.Code != http.StatusBadRequest {
		t.Fatalf("an Idempotency-Key: %d", r.Code)
	}
	if len(service.toggles) != 2 {
		t.Fatalf("invalid switch requests reached the service: %d", len(service.toggles))
	}
	for err, status := range map[error]int{posture.ErrInvalidInput: http.StatusBadRequest, posture.ErrForbidden: http.StatusForbidden, posture.ErrNotFound: http.StatusNotFound, posture.ErrConflict: http.StatusConflict, posture.ErrUnavailable: http.StatusServiceUnavailable} {
		failing := &postureRouteService{err: err}
		if r := updateLatestServe(postureRouter(t, failing, 0), updateLatestRequest(http.MethodPost, path, `{"switchedOff":true}`, true)); r.Code != status {
			t.Errorf("%v: %d", err, r.Code)
		}
	}
}

func TestPostureIOSUpdateDelayTakesOnlyAWholeNumberOfDaysAndMapsServiceFailures(t *testing.T) {
	t.Parallel()
	path := "/api/v1/posture/ios-update-delay"
	service := &postureRouteService{}
	router := postureRouter(t, service, 0)
	for _, days := range []string{"0", "7", "90"} {
		response := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, `{"delayDays":`+days+`}`, true))
		var decoded struct {
			SchemaVersion  int                           `json:"schemaVersion"`
			IOSUpdateDelay posture.IOSUpdateDelaySetting `json:"iosUpdateDelay"`
		}
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &decoded) != nil || decoded.SchemaVersion != 1 ||
			decoded.IOSUpdateDelay.DelayDays == nil || fmt.Sprint(*decoded.IOSUpdateDelay.DelayDays) != days || decoded.IOSUpdateDelay.MaximumDays != 90 {
			t.Fatalf("delay %s: %d %s", days, response.Code, response.Body.String())
		}
	}
	if want := []int{0, 7, 90}; !reflect.DeepEqual(service.delays, want) {
		t.Fatalf("delays = %+v", service.delays)
	}
	for name, raw := range map[string]string{
		"missing":        `{}`,
		"string":         `{"delayDays":"7"}`,
		"null":           `{"delayDays":null}`,
		"fraction":       `{"delayDays":7.5}`,
		"exponent":       `{"delayDays":1e1}`,
		"huge":           `{"delayDays":99999999999999999999}`,
		"negative":       `{"delayDays":-1}`,
		"past the bound": `{"delayDays":91}`,
		"boolean":        `{"delayDays":true}`,
		"extra":          `{"delayDays":7,"reason":"patch window"}`,
		"device scope":   `{"delayDays":7,"enrolmentId":"11111111-1111-4111-8111-111111111111"}`,
	} {
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, raw, true)); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	keyed := updateLatestRequest(http.MethodPost, path, `{"delayDays":7}`, true)
	keyed.Header.Set("Idempotency-Key", "synthetic-delay-key-001")
	if r := updateLatestServe(router, keyed); r.Code != http.StatusBadRequest {
		t.Fatalf("an Idempotency-Key: %d", r.Code)
	}
	if len(service.delays) != 3 {
		t.Fatalf("invalid delay requests reached the service: %v", service.delays)
	}
	for err, status := range map[error]int{posture.ErrInvalidInput: http.StatusBadRequest, posture.ErrForbidden: http.StatusForbidden, posture.ErrConflict: http.StatusConflict, posture.ErrUnavailable: http.StatusServiceUnavailable} {
		failing := &postureRouteService{err: err}
		if r := updateLatestServe(postureRouter(t, failing, 0), updateLatestRequest(http.MethodPost, path, `{"delayDays":7}`, true)); r.Code != status {
			t.Errorf("%v: %d", err, r.Code)
		}
	}
}

func TestPostureMacOSUpdateDelayTakesOnlyAWholeNumberOfDaysAndMapsServiceFailures(t *testing.T) {
	t.Parallel()
	path := "/api/v1/posture/macos-update-delay"
	service := &postureRouteService{}
	router := postureRouter(t, service, 0)
	for _, days := range []string{"0", "7", "90"} {
		response := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, `{"delayDays":`+days+`}`, true))
		var decoded struct {
			SchemaVersion    int                        `json:"schemaVersion"`
			MacOSUpdateDelay posture.UpdateDelaySetting `json:"macosUpdateDelay"`
		}
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &decoded) != nil || decoded.SchemaVersion != 1 ||
			decoded.MacOSUpdateDelay.DelayDays == nil || fmt.Sprint(*decoded.MacOSUpdateDelay.DelayDays) != days || decoded.MacOSUpdateDelay.MaximumDays != 90 {
			t.Fatalf("delay %s: %d %s", days, response.Code, response.Body.String())
		}
	}
	// The iOS setting is never touched by the macOS route.
	if len(service.delays) != 0 {
		t.Fatalf("the macOS route set the iOS delay: %v", service.delays)
	}
	if want := []int{0, 7, 90}; !reflect.DeepEqual(service.macDelays, want) {
		t.Fatalf("delays = %+v", service.macDelays)
	}
	for name, raw := range map[string]string{
		"missing":        `{}`,
		"string":         `{"delayDays":"7"}`,
		"null":           `{"delayDays":null}`,
		"fraction":       `{"delayDays":7.5}`,
		"exponent":       `{"delayDays":1e1}`,
		"huge":           `{"delayDays":99999999999999999999}`,
		"negative":       `{"delayDays":-1}`,
		"past the bound": `{"delayDays":91}`,
		"boolean":        `{"delayDays":true}`,
		"extra":          `{"delayDays":7,"reason":"patch window"}`,
		"device scope":   `{"delayDays":7,"enrolmentId":"11111111-1111-4111-8111-111111111111"}`,
	} {
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, path, raw, true)); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	keyed := updateLatestRequest(http.MethodPost, path, `{"delayDays":7}`, true)
	keyed.Header.Set("Idempotency-Key", "synthetic-delay-key-001")
	if r := updateLatestServe(router, keyed); r.Code != http.StatusBadRequest {
		t.Fatalf("an Idempotency-Key: %d", r.Code)
	}
	if len(service.macDelays) != 3 {
		t.Fatalf("invalid delay requests reached the service: %v", service.macDelays)
	}
	for err, status := range map[error]int{posture.ErrInvalidInput: http.StatusBadRequest, posture.ErrForbidden: http.StatusForbidden, posture.ErrConflict: http.StatusConflict, posture.ErrUnavailable: http.StatusServiceUnavailable} {
		failing := &postureRouteService{err: err}
		if r := updateLatestServe(postureRouter(t, failing, 0), updateLatestRequest(http.MethodPost, path, `{"delayDays":7}`, true)); r.Code != status {
			t.Errorf("%v: %d", err, r.Code)
		}
	}
}
