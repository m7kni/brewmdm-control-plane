package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"
)

type agentRolloutDeliveriesStub struct {
	err                      error
	group, cursor, enrolment string
	calls                    int
}

func (stub *agentRolloutDeliveriesStub) ListDeliveries(_ context.Context, _ auth.Session, group, cursor string) (agentrollout.DeliveryPage, error) {
	stub.calls++
	stub.group, stub.cursor = group, cursor
	return agentrollout.DeliveryPage{Items: []agentrollout.DeliveryView{}}, stub.err
}

func (stub *agentRolloutDeliveriesStub) Retry(_ context.Context, _ auth.Session, enrolment string) (agentrollout.DeliveryView, error) {
	stub.calls++
	stub.enrolment = enrolment
	return agentrollout.DeliveryView{EnrolmentID: enrolment, Attempt: 2, OwnerRequested: true, State: agentrollout.StateQueued, CreatedAt: time.Unix(1, 0).UTC()}, stub.err
}

func TestAgentRolloutDeliveryRoutesListAndRetry(t *testing.T) {
	t.Parallel()
	const enrolment = "123e4567-e89b-42d3-a456-426614174098"
	const list = "/api/v1/device-groups/" + deviceGroupRouteTestID + "/agent-rollout/deliveries"
	const retry = "/api/v1/mdm/enrolments/" + enrolment + "/agent-rollout/retry"
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	send := func(t *testing.T, service AgentRolloutDeliveryService, method, path string, alter func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		router := chi.NewRouter()
		if err := MountDeviceGroupRoutes(router, DeviceGroupRoutesConfig{
			Sessions: ownerWaveTwoSessionsStub{session: session}, Service: deviceGroupRuleServiceStub{}, AgentRollouts: service, ExpectedOrigin: "https://control.example.test",
			IngressBytes: 4096, CursorUTF8Bytes: 4096, ResponseBytes: 4096, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100,
		}); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(method, path, nil)
		addOwnerWaveTwoCredentials(request)
		if method == http.MethodPost {
			request.Header.Set("Origin", "https://control.example.test")
		}
		if alter != nil {
			alter(request)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	stub := &agentRolloutDeliveriesStub{}
	if response := send(t, stub, http.MethodGet, list+"?cursor="+enrolment, nil); response.Code != http.StatusOK || stub.group != deviceGroupRouteTestID || stub.cursor != enrolment ||
		strings.TrimSpace(response.Body.String()) != `{"items":[],"nextCursor":null}` || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("list: status=%d stub=%+v body=%s", response.Code, stub, response.Body)
	}
	if response := send(t, stub, http.MethodPost, retry, nil); response.Code != http.StatusAccepted || stub.enrolment != enrolment || !strings.Contains(response.Body.String(), `"state":"queued"`) {
		t.Fatalf("retry: status=%d stub=%+v body=%s", response.Code, stub, response.Body)
	}

	calls := stub.calls
	for _, item := range []struct {
		name, method, path string
		alter              func(*http.Request)
		want               int
	}{
		{"search", http.MethodGet, list + "?search=lab", nil, http.StatusBadRequest},
		{"cursor not a UUID", http.MethodGet, list + "?cursor=lab", nil, http.StatusBadRequest},
		{"signed-out retry", http.MethodPost, retry, func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusUnauthorized},
		{"foreign origin", http.MethodPost, retry, func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, http.StatusBadRequest},
		{"enrolment not a UUID", http.MethodPost, "/api/v1/mdm/enrolments/lab/agent-rollout/retry", nil, http.StatusBadRequest},
	} {
		if response := send(t, stub, item.method, item.path, item.alter); response.Code != item.want || stub.calls != calls {
			t.Errorf("%s: status=%d calls=%d body=%s", item.name, response.Code, stub.calls, response.Body)
		}
	}
	for _, item := range []struct {
		err  error
		want int
		code string
	}{
		{agentrollout.ErrInProgress, http.StatusConflict, "agent-rollout-in-progress"},
		{agentrollout.ErrNotEligible, http.StatusConflict, "agent-rollout-not-eligible"},
		{groups.ErrForbidden, http.StatusForbidden, ""},
		{groups.ErrNotFound, http.StatusNotFound, ""},
	} {
		if response := send(t, &agentRolloutDeliveriesStub{err: item.err}, http.MethodPost, retry, nil); response.Code != item.want || !strings.Contains(response.Body.String(), item.code) {
			t.Errorf("%v: status=%d body=%s", item.err, response.Code, response.Body)
		}
	}
	for method, path := range map[string]string{http.MethodGet: list, http.MethodPost: retry} {
		if response := send(t, nil, method, path, nil); response.Code != http.StatusServiceUnavailable {
			t.Errorf("%s without the service: status=%d", method, response.Code)
		}
	}
}
