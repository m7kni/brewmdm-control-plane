package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

type deviceGroupAgentRolloutStub struct {
	deviceGroupRuleServiceStub
	err    error
	reads  int
	saves  int
	caller auth.Session
	seen   struct {
		group    string
		enabled  bool
		target   *string
		expected uint64
	}
}

func (stub *deviceGroupAgentRolloutStub) ReadAgentRollout(_ context.Context, session auth.Session, group string) (groups.AgentRolloutView, error) {
	stub.reads++
	stub.caller = session
	return groups.AgentRolloutView{GroupID: group, Install: groups.AgentRolloutInstall{HomebrewInstallerApproved: true}}, stub.err
}

func (stub *deviceGroupAgentRolloutStub) SaveAgentRollout(_ context.Context, session auth.Session, group string, enabled bool, target *string, expected uint64) (groups.AgentRolloutChange, error) {
	stub.saves++
	stub.caller = session
	stub.seen.group, stub.seen.enabled, stub.seen.target, stub.seen.expected = group, enabled, target, expected
	return groups.AgentRolloutChange{AgentRolloutView: groups.AgentRolloutView{GroupID: group, Enabled: enabled, TargetGroupID: target, Revision: expected + 1}, Changed: true}, stub.err
}

func TestDeviceGroupAgentRolloutRoutesTakeAClosedBodyAndMapRefusals(t *testing.T) {
	t.Parallel()
	const origin = "https://control.example.test"
	const target = "123e4567-e89b-42d3-a456-426614174097"
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	stub := &deviceGroupAgentRolloutStub{}
	mount := func(service DeviceGroupService) chi.Router {
		router := chi.NewRouter()
		if err := MountDeviceGroupRoutes(router, DeviceGroupRoutesConfig{
			Sessions: ownerWaveTwoSessionsStub{session: session}, Service: service, ExpectedOrigin: origin,
			IngressBytes: 4096, CursorUTF8Bytes: 4096, ResponseBytes: 4096, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100,
		}); err != nil {
			t.Fatal(err)
		}
		return router
	}
	router := mount(stub)
	path := "/api/v1/device-groups/" + deviceGroupRouteTestID + "/agent-rollout"
	send := func(t *testing.T, handler http.Handler, method, body string, alter func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		var request *http.Request
		if method == http.MethodGet {
			request = httptest.NewRequest(method, path, nil)
			addOwnerWaveTwoCredentials(request)
		} else {
			request = httptest.NewRequest(method, path, strings.NewReader(body))
			addDeviceGroupRuleCredentials(request)
		}
		if alter != nil {
			alter(request)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	on := `{"enabled":true,"targetGroupId":"` + target + `","expectedRevision":0}`
	for _, item := range []struct {
		name  string
		body  string
		alter func(*http.Request)
		want  int
	}{
		{"unauthenticated", on, func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusUnauthorized},
		{"idempotency key", on, func(r *http.Request) { r.Header.Set("Idempotency-Key", "fixture-idempotency-key") }, http.StatusBadRequest},
		{"foreign origin", on, func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, http.StatusBadRequest},
		{"missing revision", `{"enabled":false,"targetGroupId":null}`, nil, http.StatusBadRequest},
		{"missing target", `{"enabled":false,"expectedRevision":0}`, nil, http.StatusBadRequest},
		{"extra member", `{"enabled":false,"targetGroupId":null,"expectedRevision":0,"placement":"lab"}`, nil, http.StatusBadRequest},
		{"null switch", `{"enabled":null,"targetGroupId":null,"expectedRevision":0}`, nil, http.StatusBadRequest},
		{"quoted switch", `{"enabled":"true","targetGroupId":"` + target + `","expectedRevision":0}`, nil, http.StatusBadRequest},
		{"on without a target", `{"enabled":true,"targetGroupId":null,"expectedRevision":0}`, nil, http.StatusBadRequest},
		{"off with a target", `{"enabled":false,"targetGroupId":"` + target + `","expectedRevision":0}`, nil, http.StatusBadRequest},
		{"target not a UUID", `{"enabled":true,"targetGroupId":"lab","expectedRevision":0}`, nil, http.StatusBadRequest},
		{"quoted revision", `{"enabled":false,"targetGroupId":null,"expectedRevision":"1"}`, nil, http.StatusBadRequest},
		{"negative revision", `{"enabled":false,"targetGroupId":null,"expectedRevision":-1}`, nil, http.StatusBadRequest},
		{"trailing value", on + `{}`, nil, http.StatusBadRequest},
	} {
		t.Run(item.name, func(t *testing.T) {
			if response := send(t, router, http.MethodPut, item.body, item.alter); response.Code != item.want || stub.saves != 0 {
				t.Fatalf("status=%d saves=%d body=%s", response.Code, stub.saves, response.Body)
			}
		})
	}

	response := send(t, router, http.MethodPut, `{"enabled":true,"targetGroupId":"`+target+`","expectedRevision":7}`, nil)
	var body map[string]any
	if response.Code != http.StatusOK || stub.saves != 1 || stub.caller.ID != session.ID || stub.seen.group != deviceGroupRouteTestID || !stub.seen.enabled || stub.seen.target == nil || *stub.seen.target != target || stub.seen.expected != 7 ||
		json.Unmarshal(response.Body.Bytes(), &body) != nil || body["revision"] != float64(8) || body["enabled"] != true || body["targetGroupId"] != target || body["changed"] != true || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("turn on: status=%d saves=%d seen=%+v body=%s", response.Code, stub.saves, stub.seen, response.Body)
	}
	if response := send(t, router, http.MethodPut, `{"enabled":false,"targetGroupId":null,"expectedRevision":8}`, nil); response.Code != http.StatusOK || stub.saves != 2 || stub.seen.enabled || stub.seen.target != nil || stub.seen.expected != 8 {
		t.Fatalf("turn off: status=%d saves=%d seen=%+v body=%s", response.Code, stub.saves, stub.seen, response.Body)
	}

	response = send(t, router, http.MethodGet, "", nil)
	body = nil
	if response.Code != http.StatusOK || stub.reads != 1 || json.Unmarshal(response.Body.Bytes(), &body) != nil || body["groupId"] != deviceGroupRouteTestID || body["enabled"] != false || body["revision"] != float64(0) ||
		body["install"].(map[string]any)["homebrewInstallerApproved"] != true || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("read: status=%d reads=%d body=%s", response.Code, stub.reads, response.Body)
	}
	if response := send(t, router, http.MethodGet, "", func(r *http.Request) { r.URL.RawQuery = "search=lab" }); response.Code != http.StatusBadRequest || stub.reads != 1 {
		t.Fatalf("read with a query: status=%d reads=%d", response.Code, stub.reads)
	}

	for _, item := range []struct {
		err  error
		want int
		code string
	}{
		{groups.ErrForbidden, http.StatusForbidden, ""},
		{groups.ErrNotFound, http.StatusNotFound, ""},
		{groups.ErrAgentRolloutChanged, http.StatusConflict, "agent-rollout-changed"},
		{groups.ErrAgentRolloutTarget, http.StatusUnprocessableEntity, "agent-rollout-target-unavailable"},
		{groups.ErrUnavailable, http.StatusServiceUnavailable, ""},
	} {
		stub.err = item.err
		for _, method := range []string{http.MethodPut, http.MethodGet} {
			response := send(t, router, method, on, nil)
			var refusal map[string]any
			_ = json.Unmarshal(response.Body.Bytes(), &refusal)
			if response.Code != item.want || item.code != "" && refusal["error"] != item.code {
				t.Errorf("%s %v: status=%d body=%s", method, item.err, response.Code, response.Body)
			}
		}
	}

	// A group service without the setting answers unavailable, not a panic.
	bare := mount(deviceGroupRuleServiceStub{})
	for _, method := range []string{http.MethodPut, http.MethodGet} {
		if response := send(t, bare, method, on, nil); response.Code != http.StatusServiceUnavailable {
			t.Errorf("%s without the setting: status=%d body=%s", method, response.Code, response.Body)
		}
	}
}

// Deleting the group an enabled rollout adds its agents to is refused as a
// group in use, and says why.
func TestDeviceGroupDeleteFailureNamesAnAgentRolloutTarget(t *testing.T) {
	t.Parallel()
	response := httptest.NewRecorder()
	writeDeviceGroupFailure(response, groups.ErrGroupReceivesAgentRollout)
	var body map[string]any
	if response.Code != http.StatusConflict || json.Unmarshal(response.Body.Bytes(), &body) != nil || body["error"] != "group-in-use" {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
	if cause, _ := body["cause"].(string); !strings.Contains(cause, "automatic agent rollout") {
		t.Fatalf("cause = %q, want the rollout named", cause)
	}
}

// Saving a rule that would take a rollout's new agents into a group that
// receives a secret is refused with its own code, and says why.
func TestDeviceGroupRuleFailureNamesAnAgentRolloutTarget(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	mountDeviceGroupRuleTestRoutes(t, router, deviceGroupRuleServiceStub{setRule: func(groups.SetRuleInput) error { return groups.ErrRuleTakesInAgentRollout }})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/device-groups/"+deviceGroupRouteTestID+"/rule", strings.NewReader(`{"predicate":{"fact":"device_group","op":"present","value":"123e4567-e89b-42d3-a456-426614174099"}}`))
	addDeviceGroupRuleCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	var body map[string]any
	if response.Code != http.StatusConflict || json.Unmarshal(response.Body.Bytes(), &body) != nil || body["error"] != "agent-rollout-target" {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
	if cause, _ := body["cause"].(string); !strings.Contains(cause, "automatic agent rollout") {
		t.Fatalf("cause = %q, want the rollout named", cause)
	}
}
