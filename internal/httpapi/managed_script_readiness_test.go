package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
)

const (
	readinessOrigin      = "https://readiness.example.test"
	readinessInstance    = "11111111-1111-4111-8111-111111111111"
	readinessDevice      = "22222222-2222-4222-8222-222222222222"
	readinessGeneration  = "33333333-3333-4333-8333-333333333333"
	readinessInspection  = "44444444-4444-4444-8444-444444444444"
	readinessPublication = "55555555-5555-4555-8555-555555555555"
	readinessPair        = `"instanceId":"` + readinessInstance + `","deviceId":"` + readinessDevice + `","bindingGeneration":"` + readinessGeneration + `"`
	readinessInspect     = `{"scriptReadiness":{` + readinessPair + `,"operation":"inspect"}}`
	readinessAck         = `{"scriptReadiness":{` + readinessPair + `,"operation":"acknowledge","inspectionId":"` + readinessInspection + `","publicationId":"` + readinessPublication + `"}}`
	readinessRefuse      = `{"scriptReadiness":{` + readinessPair + `,"operation":"refuse","reason":"history-invalid"}}`
)

type scriptReadinessProbe func(endpoint.SessionTokenDigest, managedscript.ReadinessInput) (managedscript.ReadinessResult, error)

func (probe scriptReadinessProbe) ReconcileScriptReadiness(_ context.Context, digest endpoint.SessionTokenDigest, input managedscript.ReadinessInput) (managedscript.ReadinessResult, error) {
	return probe(digest, input)
}

func mountScriptReadinessFixture(t *testing.T, repository AgentManagedScriptReadinessRepository, legacy AgentManagedScriptService, authority AgentSessionAuthorizer) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountAgentManagedScriptRoutes(router, &AgentManagedScriptRoutesConfig{
		Authority: authority, Service: legacy, Readiness: repository, AgentOrigin: readinessOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	gated, err := ComposeDeviceHostGate(router, readinessOrigin, readinessOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return gated
}

func newScriptReadinessFixtureRequest(method, body string) *http.Request {
	request := httptest.NewRequest(method, readinessOrigin+agentManagedScriptResultsPath, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x41}, 32)))
	return request
}

func TestManagedScriptReadinessMountedCommittedDisposition(t *testing.T) {
	t.Parallel()
	inspection := uuid.MustParse(readinessInspection)
	publication := uuid.MustParse(readinessPublication)
	for _, tc := range []struct {
		name, request, operation, reason string
		result                           managedscript.ReadinessResult
		want                             string
	}{
		{"pending inspect", readinessInspect, "inspect", "", managedscript.ReadinessResult{State: "pending", InspectionID: inspection},
			`,"state":"pending","inspectionId":"` + readinessInspection + `"`},
		{"eligible inspect with transient hold", readinessInspect, "inspect", "", managedscript.ReadinessResult{State: "eligible", InspectionID: inspection, PublicationID: publication, Reason: "storage-unavailable"},
			`,"state":"eligible","inspectionId":"` + readinessInspection + `","publicationId":"` + readinessPublication + `","reason":"storage-unavailable"`},
		{"unknown inspect", readinessInspect, "inspect", "", managedscript.ReadinessResult{State: "unknown"}, `,"state":"unknown"`},
		{"committed ack", readinessAck, "acknowledge", "", managedscript.ReadinessResult{State: "eligible", PublicationID: publication},
			`,"state":"eligible","publicationId":"` + readinessPublication + `"`},
		{"publication mismatch commits refusal", readinessAck, "acknowledge", "", managedscript.ReadinessResult{State: "refused", Reason: "history-invalid"},
			`,"state":"refused","reason":"history-invalid"`},
		{"terminal refusal", readinessRefuse, "refuse", "history-invalid", managedscript.ReadinessResult{State: "refused", Reason: "history-invalid"},
			`,"state":"refused","reason":"history-invalid"`},
		{"terminal refusal without metadata", readinessRefuse, "refuse", "history-invalid", managedscript.ReadinessResult{State: "unknown"}, `,"state":"unknown"`},
		{"transient refusal", strings.Replace(readinessRefuse, "history-invalid", "storage-unavailable", 1), "refuse", "storage-unavailable",
			managedscript.ReadinessResult{State: "eligible", PublicationID: publication, Reason: "storage-unavailable"},
			`,"state":"eligible","publicationId":"` + readinessPublication + `","reason":"storage-unavailable"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacy := &stubAgentManagedScriptService{}
			calls := 0
			repository := scriptReadinessProbe(func(digest endpoint.SessionTokenDigest, input managedscript.ReadinessInput) (managedscript.ReadinessResult, error) {
				calls++
				wantDigest := sha256.Sum256(bytes.Repeat([]byte{0x41}, 32))
				want := managedscript.ReadinessInput{
					AgentOrigin: readinessOrigin, InstanceID: uuid.MustParse(readinessInstance), DeviceID: uuid.MustParse(readinessDevice),
					BindingGeneration: uuid.MustParse(readinessGeneration), Operation: tc.operation, Reason: tc.reason,
				}
				if tc.operation == "acknowledge" {
					want.InspectionID, want.PublicationID = inspection, publication
				}
				if input != want || !bytes.Equal(digest, wantDigest[:]) {
					t.Fatal("repository did not receive the exact fields, bound origin and active session digest")
				}
				return tc.result, nil
			})
			router := mountScriptReadinessFixture(t, repository, legacy, stubManagedScriptAgentAuthority{deviceID: readinessDevice})
			request := newScriptReadinessFixtureRequest(http.MethodPost, tc.request)
			request.Header.Set("Origin", "https://other.example.test")
			request.ContentLength = -1
			request.TransferEncoding = []string{"chunked"}
			resp := httptest.NewRecorder()
			router.ServeHTTP(resp, request)
			if resp.Code != http.StatusOK || resp.Header().Get("Cache-Control") != "no-store" || calls != 1 || legacy.raw != nil {
				t.Fatalf("status = %d; readiness calls = %d; legacy called = %t", resp.Code, calls, legacy.raw != nil)
			}
			var got, want map[string]map[string]string
			if err := json.Unmarshal(resp.Body.Bytes(), &got); err != nil {
				t.Fatal("expected the closed readiness response")
			}
			if err := json.Unmarshal([]byte(`{"scriptReadiness":{`+readinessPair+tc.want+`}}`), &want); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || !maps.Equal(got["scriptReadiness"], want["scriptReadiness"]) {
				t.Fatal("committed response did not match the closed wire shape")
			}
		})
	}
}

func TestManagedScriptReadinessMountedRejectsInvalidAlternative(t *testing.T) {
	t.Parallel()
	legacy := &stubAgentManagedScriptService{}
	repository := scriptReadinessProbe(func(endpoint.SessionTokenDigest, managedscript.ReadinessInput) (managedscript.ReadinessResult, error) {
		t.Error("invalid readiness report reached repository")
		return managedscript.ReadinessResult{}, managedscript.ErrUnavailable
	})
	router := mountScriptReadinessFixture(t, repository, legacy, stubManagedScriptAgentAuthority{deviceID: readinessDevice})
	for _, tc := range []struct{ name, body string }{
		{"mixed", `{"schemaId":"run-fixture",` + readinessInspect[1:]},
		{"mixed reverse", readinessInspect[:len(readinessInspect)-1] + `,"schemaId":"run-fixture"}`},
		{"duplicate outer", readinessInspect[:len(readinessInspect)-1] + `,"scriptReadiness":null}`},
		{"duplicate inner", `{"scriptReadiness":{` + readinessPair + `,"operation":"inspect","operation":"inspect"}}`},
		{"escaped outer", strings.Replace(readinessInspect, "scriptReadiness", `script\u0052eadiness`, 1)},
		{"mis-cased outer", strings.Replace(readinessInspect, "scriptReadiness", "ScriptReadiness", 1)},
		{"escaped inner", strings.Replace(readinessInspect, "instanceId", `instance\u0049d`, 1)},
		{"BOM", "\xef\xbb\xbf" + readinessInspect},
		{"invalid UTF-8", strings.Replace(readinessInspect, "inspect", "i\xff", 1)},
		{"trailing JSON", readinessInspect + ` {}`},
		{"null object", `{"scriptReadiness":null}`},
		{"unknown inner", `{"scriptReadiness":{` + readinessPair + `,"operation":"inspect","origin":"https://other.example.test"}}`},
		{"null UUID", strings.Replace(readinessInspect, `"`+readinessDevice+`"`, "null", 1)},
		{"wrong type", strings.Replace(readinessInspect, `"inspect"`, "1", 1)},
		{"nil UUID", strings.Replace(readinessAck, readinessPublication, uuid.Nil.String(), 1)},
		{"non-canonical UUID", strings.Replace(readinessAck, readinessPublication, "55555555555545558555555555555555", 1)},
		{"inspect with publication", strings.Replace(readinessInspect, `"inspect"`, `"inspect","publicationId":"`+readinessPublication+`"`, 1)},
		{"ack without publication", `{"scriptReadiness":{` + readinessPair + `,"operation":"acknowledge","inspectionId":"` + readinessInspection + `"}}`},
		{"ack without inspection", `{"scriptReadiness":{` + readinessPair + `,"operation":"acknowledge","publicationId":"` + readinessPublication + `"}}`},
		{"refuse without reason", `{"scriptReadiness":{` + readinessPair + `,"operation":"refuse"}}`},
		{"refuse with unknown reason", strings.Replace(readinessRefuse, "history-invalid", "other", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertReadinessMaskedFailure(t, router, newScriptReadinessFixtureRequest(http.MethodPost, tc.body), http.StatusBadRequest, "invalid-request")
			if legacy.raw != nil {
				t.Fatal("invalid readiness report fell back to run ingest")
			}
		})
	}
}

func TestManagedScriptReadinessMountedIngressOrderAndMasks(t *testing.T) {
	t.Parallel()
	legacy := &stubAgentManagedScriptService{}
	for _, tc := range []struct {
		name       string
		change     func(*http.Request)
		authority  error
		repository error
		result     managedscript.ReadinessResult
		calls      int
		status     int
		mask       string
	}{
		{name: "duplicate content type", change: func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }, status: 400, mask: "invalid-request"},
		{name: "empty encoding", change: func(r *http.Request) { r.Header.Set("Content-Encoding", "") }, status: 400, mask: "invalid-request"},
		{name: "empty idempotency key", change: func(r *http.Request) { r.Header.Set("Idempotency-Key", "") }, status: 400, mask: "invalid-request"},
		{name: "trailer", change: func(r *http.Request) { r.Trailer = http.Header{"X-Fixture": nil} }, status: 400, mask: "invalid-request"},
		{name: "missing bearer before reading", change: func(r *http.Request) { r.Header.Del("Authorization"); failReadinessBody(r) }, status: 401, mask: "unauthorized"},
		{name: "duplicate bearer", change: func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) }, status: 401, mask: "unauthorized"},
		{name: "revoked before reading", change: failReadinessBody, authority: ErrAgentSessionUnauthorized, status: 401, mask: "unauthorized"},
		{name: "read failure", change: failReadinessBody, status: 503, mask: "unavailable"},
		{name: "transaction authority mismatch", repository: managedscript.ErrUnauthorized, calls: 1, status: 401, mask: "unauthorized"},
		{name: "stale fence", repository: managedscript.ErrConflict, calls: 1, status: 409, mask: "invalid-state"},
		{name: "commit failure", repository: managedscript.ErrUnavailable, calls: 1, status: 503, mask: "unavailable"},
		{name: "missing committed publication", result: managedscript.ReadinessResult{State: "eligible"}, calls: 1, status: 503, mask: "unavailable"},
		{name: "different committed publication", result: managedscript.ReadinessResult{State: "eligible", PublicationID: uuid.MustParse(readinessDevice)}, calls: 1, status: 503, mask: "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			repository := scriptReadinessProbe(func(endpoint.SessionTokenDigest, managedscript.ReadinessInput) (managedscript.ReadinessResult, error) {
				calls++
				if tc.repository != nil {
					return tc.result, fmt.Errorf("synthetic diagnostic: %w", tc.repository)
				}
				return tc.result, nil
			})
			router := mountScriptReadinessFixture(t, repository, legacy, stubManagedScriptAgentAuthority{deviceID: readinessDevice, err: tc.authority})
			request := newScriptReadinessFixtureRequest(http.MethodPost, readinessAck)
			if tc.change != nil {
				tc.change(request)
			}
			assertReadinessMaskedFailure(t, router, request, tc.status, tc.mask)
			if calls != tc.calls || legacy.raw != nil {
				t.Fatalf("readiness calls = %d, want %d; legacy called = %t", calls, tc.calls, legacy.raw != nil)
			}
		})
	}
	resp := httptest.NewRecorder()
	repository := scriptReadinessProbe(func(endpoint.SessionTokenDigest, managedscript.ReadinessInput) (managedscript.ReadinessResult, error) {
		t.Error("non-POST reached the readiness repository")
		return managedscript.ReadinessResult{}, managedscript.ErrUnavailable
	})
	router := mountScriptReadinessFixture(t, repository, legacy, stubManagedScriptAgentAuthority{deviceID: readinessDevice})
	router.ServeHTTP(resp, newScriptReadinessFixtureRequest(http.MethodGet, readinessInspect))
	if resp.Code != http.StatusNotFound || resp.Header().Get("Cache-Control") != "no-store" || legacy.raw != nil {
		t.Fatal("non-POST must still be refused by the device host gate")
	}
}

func TestManagedScriptReadinessMountedRejectsTransientReplyToTerminalRefusal(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"history-missing", "history-invalid"} {
		for _, result := range []managedscript.ReadinessResult{
			{State: "pending", Reason: "storage-unavailable"},
			{State: "eligible", Reason: "storage-unavailable", PublicationID: uuid.MustParse(readinessPublication)},
		} {
			t.Run(reason+"/"+result.State, func(t *testing.T) {
				legacy := &stubAgentManagedScriptService{}
				calls := 0
				repository := scriptReadinessProbe(func(_ endpoint.SessionTokenDigest, input managedscript.ReadinessInput) (managedscript.ReadinessResult, error) {
					calls++
					if input.Operation != "refuse" || input.Reason != reason {
						t.Fatal("terminal refusal did not reach the readiness repository")
					}
					return result, nil
				})
				router := mountScriptReadinessFixture(t, repository, legacy, stubManagedScriptAgentAuthority{deviceID: readinessDevice})
				request := newScriptReadinessFixtureRequest(http.MethodPost, strings.Replace(readinessRefuse, "history-invalid", reason, 1))
				// The fixed failure has no readiness IDs, disposition or reason.
				assertReadinessMaskedFailure(t, router, request, http.StatusServiceUnavailable, "unavailable")
				if calls != 1 || legacy.raw != nil {
					t.Fatalf("readiness calls = %d, want 1; legacy called = %t", calls, legacy.raw != nil)
				}
			})
		}
	}
}

func failReadinessBody(request *http.Request) {
	request.Body = io.NopCloser(iotest.ErrReader(errors.New("synthetic diagnostic")))
}

func assertReadinessMaskedFailure(t *testing.T, router http.Handler, request *http.Request, status int, code string) {
	t.Helper()
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, request)
	if resp.Code != status || resp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d, want %d with no-store", resp.Code, status)
	}
	var body map[string]any
	if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
		t.Fatal("expected a masked JSON failure")
	}
	cause := map[string]string{
		"invalid-request": "The request could not be validated.", "unauthorized": "Authentication is required.",
		"invalid-state": "The request conflicts with current state.", "unavailable": "A required service is unavailable.",
	}[code]
	requestID := resp.Header().Get(requestIDHeader)
	if len(body) != 4 || body["error"] != code || body["cause"] != cause || body["retryable"] != (status == http.StatusServiceUnavailable) || requestID == "" || body["requestId"] != requestID {
		t.Fatalf("did not receive the fixed %s failure", code)
	}
}

func TestManagedScriptReadinessMountedPreservesLegacyResultBytes(t *testing.T) {
	t.Parallel()
	const legacyWire = " \n" + `{"schemaId":"urn:brewmdm:protocol:managed-script-result:v1","instanceId":"11111111-1111-4111-8111-111111111111","deviceId":"22222222-2222-4222-8222-222222222222","effectiveRevision":1,"scriptId":"33333333-3333-4333-8333-333333333333","scriptRevision":1,"runId":"44444444-4444-4444-8444-444444444444","purpose":"admin","startedAt":1800000000,"durationMilliseconds":100,"outcome":{"kind":"exited","exitCode":0},"stdout":{"maskedText":"scriptReadiness\n","truncated":false},"stderr":{"maskedText":"","truncated":false}}` + "\n "
	repository := scriptReadinessProbe(func(endpoint.SessionTokenDigest, managedscript.ReadinessInput) (managedscript.ReadinessResult, error) {
		t.Error("legacy result reached readiness repository")
		return managedscript.ReadinessResult{}, managedscript.ErrUnavailable
	})
	for _, tc := range []struct {
		status    int
		runStatus string
		err       error
	}{
		{http.StatusOK, "committed", nil}, {http.StatusOK, "replayed", nil},
		{http.StatusBadRequest, "", managedscript.ErrInvalid}, {http.StatusUnauthorized, "", managedscript.ErrUnauthorized},
		{http.StatusConflict, "", managedscript.ErrConflict}, {http.StatusServiceUnavailable, "", managedscript.ErrUnavailable},
	} {
		legacy := &stubAgentManagedScriptService{result: managedscript.Result{
			Status: tc.runStatus, RunID: readinessInspection, ReceivedAt: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		}, err: tc.err}
		var previous *httptest.ResponseRecorder
		for _, port := range []AgentManagedScriptReadinessRepository{nil, repository} {
			router := mountScriptReadinessFixture(t, port, legacy, stubManagedScriptAgentAuthority{deviceID: readinessDevice})
			resp := httptest.NewRecorder()
			resp.Header().Set(requestIDHeader, readinessGeneration)
			router.ServeHTTP(resp, newScriptReadinessFixtureRequest(http.MethodPost, legacyWire))
			if resp.Code != tc.status || resp.Header().Get("Cache-Control") != "no-store" || string(legacy.raw) != legacyWire {
				t.Fatalf("legacy status = %d, want %d with no-store and untouched ingress bytes", resp.Code, tc.status)
			}
			if previous != nil && (!bytes.Equal(resp.Body.Bytes(), previous.Body.Bytes()) || resp.Header().Get("Content-Type") != previous.Header().Get("Content-Type")) {
				t.Fatalf("readiness changed the legacy %d response", tc.status)
			}
			legacy.raw = nil
			other := newScriptReadinessFixtureRequest(http.MethodPost, legacyWire)
			other.Host = "console.example.test"
			console := httptest.NewRecorder()
			console.Header().Set(requestIDHeader, readinessGeneration)
			router.ServeHTTP(console, other)
			if console.Code != tc.status || !bytes.Equal(console.Body.Bytes(), resp.Body.Bytes()) || string(legacy.raw) != legacyWire {
				t.Fatalf("legacy result on console host changed for status %d", tc.status)
			}
			legacy.raw = nil
			previous = resp
		}
	}
}
