package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/tap"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type tapReadsStub struct{ page ownerread.ObservedTapPage }

func (stub tapReadsStub) Taps(context.Context, auth.Session) (ownerread.ObservedTapPage, error) {
	return stub.page, nil
}

type tapOperationCreatorFunc func(context.Context, tap.AuthorInput) (tap.Operation, error)

func (fn tapOperationCreatorFunc) Create(ctx context.Context, input tap.AuthorInput) (tap.Operation, error) {
	return fn(ctx, input)
}

func TestTapRoutesNormalizeNilObservedTaps(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	if err := MountTapRoutes(router, TapRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}},
		Reads:    tapReadsStub{page: ownerread.ObservedTapPage{Truncated: false}}, Operations: tapOperationCreatorFunc(func(context.Context, tap.AuthorInput) (tap.Operation, error) {
			return tap.Operation{}, tap.ErrUnavailable
		}), ExpectedOrigin: "https://control.example.test", IngressBytes: 4096, MaximumTargets: 16, ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/taps", nil)
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Origin", "https://control.example.test")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "{\"items\":[],\"truncated\":false}\n" {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
}

func TestTapRoutesAuthorDeviceAndImmutableGroupTargetsWithoutCredentials(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	var inputs []tap.AuthorInput
	operations := tapOperationCreatorFunc(func(_ context.Context, input tap.AuthorInput) (tap.Operation, error) {
		inputs = append(inputs, input)
		endpointID := "123e4567-e89b-42d3-a456-426614174031"
		var group *tap.GroupProvenance
		if input.TargetGroup != nil {
			endpointID = "123e4567-e89b-42d3-a456-426614174033"
			group = &tap.GroupProvenance{GroupID: input.TargetGroup.GroupID, Revision: input.TargetGroup.Revision, Name: "group", MembershipDigest: testTapHTTPDigest(0x41)}
		}
		return tap.Operation{
			ID: "123e4567-e89b-42d3-a456-426614174030", TapName: input.TapName, GitRemoteURL: input.GitRemoteURL,
			ConnectionTrust: tap.ConnectionTrust, CredentialHandoff: tap.CredentialHandoff,
			Targets: []protocol.OperationTargetSnapshotEntryV1{{
				TargetBinding:  protocol.TargetBindingV1{EndpointID: endpointID, DeviceKeyID: "123e4567-e89b-42d3-a456-426614174034", DeviceKeyFingerprint: testTapHTTPDigest(0x42), AuthorityVersion: 1},
				PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: testTapHTTPDigest(0x43)},
			}}, Group: group, CreatedAt: time.Date(2026, time.August, 13, 1, 0, 0, 0, time.UTC),
		}, nil
	})
	router := chi.NewRouter()
	if err := MountTapRoutes(router, TapRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: tapReadsStub{}, Operations: operations,
		ExpectedOrigin: "https://control.example.test", IngressBytes: 4096, MaximumTargets: 16, ResponseBytes: 8192,
	}); err != nil {
		t.Fatal(err)
	}

	requests := []string{
		`{"schemaVersion":1,"tap":{"name":"owner/tools","gitRemoteURL":"https://git.example.com/owner/tools.git"},"targetEndpointIds":["123e4567-e89b-42d3-a456-426614174031"]}`,
		`{"schemaVersion":1,"tap":{"name":"owner/group-tools","gitRemoteURL":"https://git.example.com/owner/group-tools.git"},"targetGroup":{"groupId":"123e4567-e89b-42d3-a456-426614174032","revision":7}}`,
	}
	for index, body := range requests {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/tap-operations", strings.NewReader(body))
		addOwnerWaveTwoCredentials(request)
		request.Header.Set("Origin", "https://control.example.test")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", "tap-operation-key-"+string(rune('a'+index)))
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusCreated || response.Header().Get("Cache-Control") != "no-store" || !bytes.Contains(response.Body.Bytes(), []byte(`"credentialHandoff":"none"`)) {
			t.Fatalf("request %d response=%d headers=%v body=%s", index, response.Code, response.Header(), response.Body.String())
		}
	}
	if len(inputs) != 2 || inputs[0].OwnerUserID != session.UserID || inputs[0].SessionID != session.ID || len(inputs[0].TargetEndpointIDs) != 1 || inputs[0].TargetGroup != nil || inputs[1].TargetGroup == nil || inputs[1].TargetGroup.Revision != 7 {
		t.Fatalf("authoring inputs = %#v", inputs)
	}
	for _, input := range inputs {
		if len(input.IdempotencyDigest) != 32 || len(input.RequestFingerprint) != 32 {
			t.Fatalf("unbounded authoring digests: %#v", input)
		}
	}
}

// Tap dispatch is off, so a composition with no tap authoring refuses the
// request and keeps the read route.
func TestTapRoutesRefuseOperationsWhenAuthoringIsOff(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	if err := MountTapRoutes(router, TapRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}},
		Reads:    tapReadsStub{}, ExpectedOrigin: "https://control.example.test", IngressBytes: 4096, MaximumTargets: 16, ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/tap-operations", strings.NewReader(`{"schemaVersion":1,"tap":{"name":"owner/tools","gitRemoteURL":"https://git.example.com/owner/tools.git"},"targetEndpointIds":["123e4567-e89b-42d3-a456-426614174031"]}`))
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Origin", "https://control.example.test")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "tap-operation-key-off")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error":"tap-operations-off"`) || !strings.Contains(response.Body.String(), "Brewfile") {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
}

func testTapHTTPDigest(value byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}

func TestTapRoutesRejectCredentialAndAmbiguousTargetBeforeAuthoring(t *testing.T) {
	t.Parallel()
	calls := 0
	router := chi.NewRouter()
	if err := MountTapRoutes(router, TapRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}},
		Reads:    tapReadsStub{}, Operations: tapOperationCreatorFunc(func(context.Context, tap.AuthorInput) (tap.Operation, error) { calls++; return tap.Operation{}, nil }),
		ExpectedOrigin: "https://control.example.test", IngressBytes: 4096, MaximumTargets: 1, ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"schemaVersion":1,"tap":{"name":"owner/tools","gitRemoteURL":"https://git.example.com/owner/tools.git","credentialHandoff":"none"},"targetEndpointIds":["123e4567-e89b-42d3-a456-426614174031"]}`,
		`{"schemaVersion":1,"tap":{"name":"owner/tools","gitRemoteURL":"https://git.example.com/owner/tools.git"},"targetEndpointIds":["123e4567-e89b-42d3-a456-426614174031"],"targetGroup":{"groupId":"123e4567-e89b-42d3-a456-426614174032","revision":1}}`,
		`{"schemaVersion":1,"tap":{"name":"owner/tools","gitRemoteURL":"https://git.example.com/owner/tools.git"},"targetEndpointIds":["123e4567-e89b-42d3-a456-426614174031","123e4567-e89b-42d3-a456-426614174033"]}`,
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/tap-operations", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "https://control.example.test")
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Idempotency-Key", "tap-operation-key")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid authoring body = %d %s", response.Code, response.Body.String())
		}
	}
	if calls != 0 {
		t.Fatalf("invalid input reached authoring %d times", calls)
	}
}

func TestTapOpenAPIIncludesMountedClosedAuthoringContract(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addTapOpenAPI(document)
	paths := document["paths"].(map[string]any)
	operation, ok := paths["/api/v1/tap-operations"].(map[string]any)["post"].(map[string]any)
	if !ok {
		t.Fatal("tap operation OpenAPI route is absent")
	}
	responses := operation["responses"].(map[string]any)
	for _, status := range []string{"201", "400", "401", "403", "404", "409", "503"} {
		if responses[status] == nil {
			t.Fatalf("tap operation OpenAPI lacks %s response", status)
		}
	}
	_, schemas := openAPIComponents(document)
	request := schemas["TapOperationCreateV1"].(map[string]any)
	if request["additionalProperties"] != false || len(request["oneOf"].([]map[string]any)) != 2 {
		t.Fatalf("tap authoring request is not closed and exclusive: %#v", request)
	}
	response := schemas["TapOperationV1"].(map[string]any)
	if response["additionalProperties"] != false {
		t.Fatalf("tap authoring response is not closed: %#v", response)
	}
}
