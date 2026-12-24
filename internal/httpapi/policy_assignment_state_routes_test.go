package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/policyassignmentstate"
)

type policyAssignmentStateStub struct {
	result policyassignmentstate.Response
	ids    []string
	calls  int
}

func (stub *policyAssignmentStateStub) Read(_ context.Context, _ auth.Session, ids []string) (policyassignmentstate.Response, error) {
	stub.calls++
	stub.ids = append([]string(nil), ids...)
	return stub.result, nil
}

func TestPolicyAssignmentStateRouteDefaultFleetRequestShape(t *testing.T) {
	t.Parallel()
	stub := &policyAssignmentStateStub{result: policyassignmentstate.Response{Items: []policyassignmentstate.Item{}}}
	session := auth.Session{ID: "33333333-3333-4333-8333-333333333333", UserID: "44444444-4444-4444-8444-444444444444", Scope: authz.GeneralSession}
	router := chi.NewRouter()
	if err := MountPolicyAssignmentStateRoutes(router, PolicyAssignmentStateRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Reader: stub, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/policy-assignment-state"
	request := httptest.NewRequest(http.MethodGet, path+"?", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	assertPublicFailure(t, response, http.StatusBadRequest, "invalid-request")
	if stub.calls != 0 {
		t.Fatal("bare query reached the reader")
	}

	request = httptest.NewRequest(http.MethodGet, path, nil)
	addOwnerWaveTwoCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "{\"items\":[],\"noPolicyAssignedCount\":0}\n" || stub.calls != 1 || len(stub.ids) != 0 {
		t.Fatalf("count-only response=%d %s, reader calls=%d ids=%v", response.Code, response.Body.String(), stub.calls, stub.ids)
	}
}

func TestPolicyAssignmentStateRouteReturnsPerEndpointStateAndFleetCount(t *testing.T) {
	t.Parallel()
	endpointID := "11111111-1111-4111-8111-111111111111"
	stub := &policyAssignmentStateStub{result: policyassignmentstate.Response{Items: []policyassignmentstate.Item{{EndpointID: endpointID, State: policyassignmentstate.NoPolicyAssigned}}, NoPolicyAssignedCount: 1}}
	router := chi.NewRouter()
	if err := MountPolicyAssignmentStateRoutes(router, PolicyAssignmentStateRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "33333333-3333-4333-8333-333333333333", UserID: "44444444-4444-4444-8444-444444444444", Scope: authz.GeneralSession}}, Reader: stub, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/policy-assignment-state?endpointId="+endpointID, nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "{\"items\":[{\"endpointId\":\""+endpointID+"\",\"state\":\"no-policy-assigned\"}],\"noPolicyAssignedCount\":1}\n" {
		t.Fatalf("response=%d %s", response.Code, response.Body.String())
	}
	if stub.calls != 1 || len(stub.ids) != 1 || stub.ids[0] != endpointID {
		t.Fatalf("calls=%d ids=%#v", stub.calls, stub.ids)
	}
	for _, path := range []string{"/api/v1/policy-assignment-state?unexpected=true", "/api/v1/policy-assignment-state?endpointId=not-a-uuid"} {
		request = httptest.NewRequest(http.MethodGet, path, nil)
		addOwnerWaveTwoCredentials(request)
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || stub.calls != 1 {
			t.Fatalf("path=%s response=%d calls=%d", path, response.Code, stub.calls)
		}
	}
}
