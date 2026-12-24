package httpapi

import (
	"bytes"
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

const (
	deviceGroupRouteTestID       = "123e4567-e89b-42d3-a456-426614174099"
	deviceGroupRouteTestEndpoint = "123e4567-e89b-42d3-a456-426614174098"
)

type deviceGroupReviseStub struct {
	deviceGroupRuleServiceStub
	err          error
	creates      int
	revises      int
	expected     uint64
	fingerprints [][]byte
}

func (stub *deviceGroupReviseStub) Create(context.Context, groups.CreateInput) (groups.MutationResult, error) {
	stub.creates++
	return groups.MutationResult{}, groups.ErrUnavailable
}

func (stub *deviceGroupReviseStub) ReviseAt(_ context.Context, input groups.ReviseInput, expected uint64) (groups.MutationResult, error) {
	stub.revises++
	stub.expected = expected
	stub.fingerprints = append(stub.fingerprints, bytes.Clone(input.RequestFingerprint))
	if stub.err != nil {
		return groups.MutationResult{}, stub.err
	}
	return groups.MutationResult{Group: groups.Group{ID: input.GroupID}, Revision: groups.Revision{GroupID: input.GroupID}}, nil
}

func deviceGroupRouteRequest(t *testing.T, service DeviceGroupService, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	router := chi.NewRouter()
	if err := MountDeviceGroupRoutes(router, DeviceGroupRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}}, Service: service, ExpectedOrigin: "https://control.example.test",
		IngressBytes: 4096, CursorUTF8Bytes: 4096, ResponseBytes: 4096, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	addDeviceGroupRuleCredentials(request)
	request.Header.Set("Idempotency-Key", "device-group-route-test-key")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func deviceGroupReviseBody(expected string) string {
	body := `{"name":"Lab","endpointIds":["` + deviceGroupRouteTestEndpoint + `"]`
	if expected != "" {
		body += `,"expectedRevision":` + expected
	}
	return body + "}"
}

func TestDeviceGroupReviseRouteAnswersStaleRevisionWithConflict(t *testing.T) {
	t.Parallel()
	stub := &deviceGroupReviseStub{err: groups.ErrStaleRevision}
	response := deviceGroupRouteRequest(t, stub, "/api/v1/device-groups/"+deviceGroupRouteTestID+"/revisions", deviceGroupReviseBody("4"))
	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "stale-group-revision" || body["cause"] != staleDeviceGroupRevisionMessage || body["retryable"] != false {
		t.Fatalf("body = %s", response.Body.String())
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if stub.expected != 4 {
		t.Fatalf("expected revision passed to the service = %d, want 4", stub.expected)
	}
}

func TestDeviceGroupReviseRouteTreatsAbsentAndZeroAsUnconditional(t *testing.T) {
	t.Parallel()
	stub := &deviceGroupReviseStub{}
	path := "/api/v1/device-groups/" + deviceGroupRouteTestID + "/revisions"
	for _, expected := range []string{"", "0"} {
		if response := deviceGroupRouteRequest(t, stub, path, deviceGroupReviseBody(expected)); response.Code != http.StatusOK {
			t.Fatalf("expected %q: status = %d, body = %s", expected, response.Code, response.Body.String())
		}
		if stub.expected != 0 {
			t.Fatalf("expected %q reached the service as %d", expected, stub.expected)
		}
	}
	if response := deviceGroupRouteRequest(t, stub, path, deviceGroupReviseBody("3")); response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if !bytes.Equal(stub.fingerprints[0], stub.fingerprints[1]) {
		t.Fatal("absent and 0 must share one request fingerprint")
	}
	if bytes.Equal(stub.fingerprints[0], stub.fingerprints[2]) {
		t.Fatal("a supplied expected revision must change the request fingerprint")
	}
}

func TestDeviceGroupReviseRouteRefusesMalformedExpectedRevision(t *testing.T) {
	t.Parallel()
	for _, expected := range []string{"-1", "1.5", "1e2", `"2"`, "null", "true", "9007199254740992"} {
		stub := &deviceGroupReviseStub{}
		response := deviceGroupRouteRequest(t, stub, "/api/v1/device-groups/"+deviceGroupRouteTestID+"/revisions", deviceGroupReviseBody(expected))
		if response.Code != http.StatusBadRequest || stub.revises != 0 {
			t.Fatalf("expected %s: status = %d, service calls = %d", expected, response.Code, stub.revises)
		}
	}
}

func TestDeviceGroupReviseRouteAcceptsMDMMemberChanges(t *testing.T) {
	t.Parallel()
	stub := &deviceGroupReviseStub{}
	path := "/api/v1/device-groups/" + deviceGroupRouteTestID + "/revisions"
	prefix := `{"name":"Lab","endpointIds":[],"expectedRevision":1`
	for _, field := range []string{"", `,"enrolmentIds":[]`, `,"enrolmentIds":["` + deviceGroupRouteTestEndpoint + `"]`} {
		response := deviceGroupRouteRequest(t, stub, path, prefix+field+"}")
		if response.Code != http.StatusOK {
			t.Fatalf("revision with %q: status = %d, want 200", field, response.Code)
		}
	}
	for i, fingerprint := range stub.fingerprints {
		for _, previous := range stub.fingerprints[:i] {
			if bytes.Equal(fingerprint, previous) {
				t.Fatal("carry, clear and replace must have distinct receipt fingerprints")
			}
		}
	}
	for _, body := range []string{
		prefix + `,"enrolmentIds":null}`,
		`{"name":"Lab","endpointIds":[],"enrolmentIds":[]}`,
		`{"name":"Lab","endpointIds":[],"enrolmentIds":[],"expectedRevision":0}`,
	} {
		response := deviceGroupRouteRequest(t, stub, path, body)
		if response.Code != http.StatusBadRequest || stub.revises != 3 {
			t.Fatalf("invalid roster request %s: status = %d, service calls = %d", body, response.Code, stub.revises)
		}
	}
}

func TestDeviceGroupCreateRouteRefusesExpectedRevision(t *testing.T) {
	t.Parallel()
	for _, expected := range []string{"0", "1"} {
		stub := &deviceGroupReviseStub{}
		response := deviceGroupRouteRequest(t, stub, "/api/v1/device-groups", deviceGroupReviseBody(expected))
		if response.Code != http.StatusBadRequest || stub.creates != 0 {
			t.Fatalf("expected %s: status = %d, service calls = %d", expected, response.Code, stub.creates)
		}
	}
}
