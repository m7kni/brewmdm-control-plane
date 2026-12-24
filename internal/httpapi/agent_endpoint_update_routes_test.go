package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

func TestAgentEndpointUpdateResolveUsesStrictRequestAndAuthenticationPrecedence(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		configure  func(*http.Request)
		wantStatus int
		wantAuth   int
	}{
		{name: "content type before bearer", configure: func(request *http.Request) { request.Header.Set("Content-Type", "application/json") }, wantStatus: http.StatusBadRequest},
		{name: "content encoding before bearer", configure: func(request *http.Request) { request.Header.Set("Content-Encoding", "br") }, wantStatus: http.StatusBadRequest},
		{name: "idempotency key before bearer", configure: func(request *http.Request) { request.Header.Set("Idempotency-Key", "not-permitted") }, wantStatus: http.StatusBadRequest},
		{name: "query before bearer", configure: func(request *http.Request) { request.URL.RawQuery = "deviceId=caller-supplied" }, wantStatus: http.StatusBadRequest},
		{name: "empty query before bearer", configure: func(request *http.Request) { request.URL.ForceQuery = true }, wantStatus: http.StatusBadRequest},
		{name: "missing bearer", configure: func(*http.Request) {}, wantStatus: http.StatusUnauthorized},
		{name: "authority before body", configure: func(request *http.Request) { request.Header.Set("Authorization", endpointUpdateBearer()) }, wantStatus: http.StatusUnauthorized, wantAuth: 1},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			authority := &endpointUpdateAuthority{err: ErrAgentSessionUnauthorized}
			resolver := &endpointUpdateResolver{}
			router := endpointUpdateRouter(t, authority, resolver)
			body := &readTrap{}
			request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-update/resolve", body)
			test.configure(request)
			response := httptest.NewRecorder()

			router.ServeHTTP(response, request)

			if response.Code != test.wantStatus || authority.calls != test.wantAuth || resolver.calls != 0 {
				t.Fatalf("status=%d authority=%d resolver=%d body=%s", response.Code, authority.calls, resolver.calls, response.Body.String())
			}
			if test.wantAuth == 1 && body.read {
				t.Fatal("body read before failed authority")
			}
		})
	}
}

func TestAgentEndpointUpdateResolveRejectsBodyAfterAuthority(t *testing.T) {
	t.Parallel()
	authority := &endpointUpdateAuthority{}
	resolver := &endpointUpdateResolver{}
	router := endpointUpdateRouter(t, authority, resolver)
	request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-update/resolve", bytes.NewBufferString("unexpected"))
	request.Header.Set("Authorization", endpointUpdateBearer())
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	if response.Code != http.StatusBadRequest || authority.calls != 1 || resolver.calls != 0 {
		t.Fatalf("status=%d authority=%d resolver=%d body=%s", response.Code, authority.calls, resolver.calls, response.Body.String())
	}
}

func TestAgentEndpointUpdateResolveReturnsExactAssignedAndUnassignedResponses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		resolution update.Resolution
		want       string
	}{
		{
			name:       "unassigned",
			resolution: update.Resolution{PollAfterSeconds: endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds},
			want:       endpointUpdateUnassignedResponse(),
		},
		{
			name: "assigned only returns resolver manifest",
			resolution: update.Resolution{Assigned: true, PollAfterSeconds: endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds,
				Manifest: update.SignedManifest(endpointUpdateValidManifest())},
			want: endpointUpdateAssignedResponse(endpointUpdateValidManifest()),
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			resolver := &endpointUpdateResolver{resolution: test.resolution}
			router := endpointUpdateRouter(t, &endpointUpdateAuthority{}, resolver)
			request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-update/resolve", nil)
			request.Header.Set("Authorization", endpointUpdateBearer())
			response := httptest.NewRecorder()

			router.ServeHTTP(response, request)

			if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != test.want || resolver.calls != 1 {
				t.Fatalf("status=%d headers=%v calls=%d body=%s", response.Code, response.Header(), resolver.calls, response.Body.String())
			}
		})
	}
}

func TestAgentEndpointUpdateResolveReturnsExactRollbackAssignment(t *testing.T) {
	t.Parallel()
	directive := endpointUpdateValidRollbackDirective()
	manifest := endpointUpdateValidManifest()
	resolver := &endpointUpdateResolver{resolution: update.Resolution{
		RollbackDirective:           update.SignedRollbackDirective(directive),
		RollbackDestinationManifest: update.SignedManifest(manifest),
		PollAfterSeconds:            endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds,
	}}
	router := endpointUpdateRouter(t, &endpointUpdateAuthority{}, resolver)
	request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-update/resolve", nil)
	request.Header.Set("Authorization", endpointUpdateBearer())
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	want := fmt.Sprintf(`{"assignment":null,"pollAfterSeconds":%d,"rollbackAssignment":{"destinationManifest":%s,"directive":%s}}`+"\n", endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds, manifest, directive)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != want {
		t.Fatalf("status=%d headers=%v body=%s want=%s", response.Code, response.Header(), response.Body.String(), want)
	}
}

func TestAgentEndpointUpdateResolvePassesOnlyBearerDigestAndRejectsInvalidServiceResults(t *testing.T) {
	t.Parallel()
	token := endpointUpdateToken()
	wantDigest := sha256.Sum256(token)
	resolver := &endpointUpdateResolver{resolution: update.Resolution{PollAfterSeconds: endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds}}
	router := endpointUpdateRouter(t, &endpointUpdateAuthority{}, resolver)
	request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-update/resolve", nil)
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	if response.Code != http.StatusOK || !bytes.Equal(resolver.digest, wantDigest[:]) {
		t.Fatalf("status=%d digest=%x want=%x", response.Code, resolver.digest, wantDigest)
	}
	for _, result := range []update.Resolution{
		{Assigned: true, PollAfterSeconds: endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds, Manifest: update.SignedManifest(`[]`)},
		{PollAfterSeconds: endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds - 1},
	} {
		resolver.resolution = result
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		assertPublicFailure(t, response, http.StatusServiceUnavailable, "unavailable")
	}
}

func TestAgentEndpointUpdateResolveMapsFixedServiceErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err    error
		code   int
		public string
	}{
		{err: update.ErrUnauthorized, code: http.StatusUnauthorized, public: "unauthorized"},
		{err: update.ErrInvalidInput, code: http.StatusBadRequest, public: "invalid-request"},
		{err: update.ErrConflict, code: http.StatusConflict, public: "endpoint-update-conflict"},
		{err: errors.New("private storage failure"), code: http.StatusServiceUnavailable, public: "unavailable"},
	}
	for _, test := range tests {
		test := test
		t.Run(test.public, func(t *testing.T) {
			t.Parallel()
			router := endpointUpdateRouter(t, &endpointUpdateAuthority{}, &endpointUpdateResolver{err: test.err})
			request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-update/resolve", nil)
			request.Header.Set("Authorization", endpointUpdateBearer())
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.code {
				t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
			}
			assertPublicFailure(t, response, test.code, test.public)
		})
	}
}

func TestAgentEndpointUpdateReportsClosedTerminalOutcome(t *testing.T) {
	t.Parallel()
	service := &endpointUpdateResolver{}
	router := endpointUpdateRouter(t, &endpointUpdateAuthority{}, service)
	manifestID := "44444444-4444-4444-8444-444444444444"
	// `failure` is required and explicitly null on `applied`, never omitted, and
	// a `failed` must name the stage and cause that produced it -- see
	// brewmdm/protocol docs/protocol-batch-2026-08-10.md and control-plane#57.
	// Carrying the reason onto the assignment row is separate lane work.
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-update/outcomes", bytes.NewBufferString(`{"manifestId":"`+manifestID+`","outcome":"failed","failure":{"stage":"apply","cause":"installer-failed"}}`))
	request.Header.Set("Authorization", endpointUpdateBearer())
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	wantReport := update.TerminalOutcomeReport{ManifestID: manifestID, Outcome: update.TerminalOutcomeFailed, Failure: &endpointupdate.FailureV1{Stage: endpointupdate.FailureStageV1Apply, Cause: endpointupdate.FailureCauseV1InstallerFailed}}
	if response.Code != http.StatusNoContent || response.Header().Get("Cache-Control") != "no-store" || service.reportCalls != 1 || service.report.ManifestID != wantReport.ManifestID || service.report.Outcome != wantReport.Outcome || service.report.Failure == nil || *service.report.Failure != *wantReport.Failure {
		t.Fatalf("response=%d headers=%v calls=%d report=%#v body=%s", response.Code, response.Header(), service.reportCalls, service.report, response.Body.String())
	}
}

func TestAgentEndpointUpdateRecordsRefusalAndMapsConflict(t *testing.T) {
	t.Parallel()
	manifestID := "66666666-6666-4666-8666-666666666666"
	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{name: "receipt", want: http.StatusNoContent},
		{name: "conflict", err: update.ErrConflict, want: http.StatusConflict},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			service := &endpointUpdateResolver{err: test.err}
			router := endpointUpdateRouter(t, &endpointUpdateAuthority{}, service)
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-update/refusals", bytes.NewBufferString(`{"manifestId":"`+manifestID+`","stage":"admission","cause":"signature-mismatch"}`))
			request.Header.Set("Authorization", endpointUpdateBearer())
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()

			router.ServeHTTP(response, request)

			if response.Code != test.want || service.refusalCalls != 1 || service.refusal != (update.RefusalReport{ManifestID: manifestID, Stage: endpointupdate.FailureStageV1Admission, Cause: endpointupdate.FailureCauseV1SignatureMismatch}) {
				t.Fatalf("response=%d calls=%d report=%#v body=%s", response.Code, service.refusalCalls, service.refusal, response.Body.String())
			}
		})
	}
}

func TestAgentEndpointUpdateRecordsClosedStageReceipt(t *testing.T) {
	t.Parallel()
	service := &endpointUpdateResolver{}
	router := endpointUpdateRouter(t, &endpointUpdateAuthority{}, service)
	manifestID := "55555555-5555-4555-8555-555555555555"
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-update/stages", bytes.NewBufferString(`{"manifestId":"`+manifestID+`"}`))
	request.Header.Set("Authorization", endpointUpdateBearer())
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	if response.Code != http.StatusNoContent || response.Header().Get("Cache-Control") != "no-store" || service.stageCalls != 1 || service.stage != (update.StageReport{ManifestID: manifestID}) {
		t.Fatalf("response=%d headers=%v calls=%d report=%#v body=%s", response.Code, response.Header(), service.stageCalls, service.stage, response.Body.String())
	}
}

type endpointUpdateAuthority struct {
	calls int
	err   error
}

func (authority *endpointUpdateAuthority) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	authority.calls++
	return "11111111-1111-4111-8111-111111111111", authority.err
}

type endpointUpdateResolver struct {
	calls        int
	reportCalls  int
	stageCalls   int
	refusalCalls int
	digest       endpoint.SessionTokenDigest
	resolution   update.Resolution
	report       update.TerminalOutcomeReport
	stage        update.StageReport
	refusal      update.RefusalReport
	err          error
}

func (resolver *endpointUpdateResolver) Resolve(_ context.Context, digest endpoint.SessionTokenDigest) (update.Resolution, error) {
	resolver.calls++
	resolver.digest = append(endpoint.SessionTokenDigest(nil), digest...)
	return resolver.resolution, resolver.err
}

func (resolver *endpointUpdateResolver) ReportTerminalOutcome(_ context.Context, digest endpoint.SessionTokenDigest, report update.TerminalOutcomeReport) error {
	resolver.reportCalls++
	resolver.digest = append(endpoint.SessionTokenDigest(nil), digest...)
	resolver.report = report
	return resolver.err
}

func (resolver *endpointUpdateResolver) ReportStaged(_ context.Context, digest endpoint.SessionTokenDigest, report update.StageReport) error {
	resolver.stageCalls++
	resolver.digest = append(endpoint.SessionTokenDigest(nil), digest...)
	resolver.stage = report
	return resolver.err
}

func (resolver *endpointUpdateResolver) ReportRefusal(_ context.Context, digest endpoint.SessionTokenDigest, report update.RefusalReport) error {
	resolver.refusalCalls++
	resolver.digest = append(endpoint.SessionTokenDigest(nil), digest...)
	resolver.refusal = report
	return resolver.err
}

type endpointUpdateTestService interface {
	AgentEndpointUpdateResolver
	AgentEndpointUpdateStager
	AgentEndpointUpdateReporter
}

func endpointUpdateRouter(t *testing.T, authority AgentSessionAuthorizer, resolver endpointUpdateTestService) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := MountAgentEndpointUpdateRoutes(router, AgentEndpointUpdateRoutesConfig{Authority: authority, Resolver: resolver, Stager: resolver, Reporter: resolver}); err != nil {
		t.Fatal(err)
	}
	return router
}

func endpointUpdateToken() []byte {
	return bytes.Repeat([]byte{0x5a}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
}

func endpointUpdateBearer() string {
	return "Bearer " + base64.RawURLEncoding.EncodeToString(endpointUpdateToken())
}

func endpointUpdateUnassignedResponse() string {
	return fmt.Sprintf(`{"assignment":null,"pollAfterSeconds":%d,"rollbackAssignment":null}`+"\n", endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds)
}

func endpointUpdateAssignedResponse(manifest string) string {
	return fmt.Sprintf(`{"assignment":{"manifest":%s},"pollAfterSeconds":%d,"rollbackAssignment":null}`+"\n", manifest, endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds)
}

func endpointUpdateValidManifest() string {
	return `{"schemaId":"urn:brewmdm:protocol:endpoint-update-manifest:v1","protocolVersion":1,"projectTrustRootId":"brewmdm-staging-project-release-2026-08-v1","packageIdentifier":"uk.brewmdm.agent","developerTeamIdentifier":"EXAMPLE001","compatibility":{"minimumAgentVersion":"0.2.0","maximumAgentVersion":"0.3.0","minimumMacOSVersion":"26.0","maximumMacOSVersion":"27.99"},"channel":"stable","rolloutRing":"canary","issuedAt":1786089600,"expiresAt":1786694400,"manifestId":"0a0b0c0d-0e0f-4011-8012-131415161718","releaseVersion":"0.3.0","packageSizeBytes":31,"packageSha256":"pgK8k9q4cSVXyQ7Ku8lYYAH4WTvM3tyfoq0HTVaAa1w","rollbackFloor":300,"signature":"DZSNX_ZM13stURaWuGiVQGdplthUK0ofx-5NmBEnVXAIfsvpVPxbH3dZJWo-qxKEN4Iz7lZ_ck3xBGknx-ne6g"}`
}

func endpointUpdateValidRollbackDirective() string {
	return `{"schemaId":"urn:brewmdm:protocol:rollback-directive:v1","protocolVersion":1,"directiveId":"1a1b1c1d-1e1f-4011-8012-131415161718","rollbackTrustRootId":"brewmdm-staging-rollback-2026-08-v1","fromManifestDigest":"57C423mu1CJ7yJAOFBDOOnEFMQRH_LyS9qwPq4JwVtM","toManifestDigest":"HFI-1mN2yYgPzy4LriRDOlpcUSaIJy7CF-d_t6L88XI","rollbackFloor":300,"issuedAt":1786089700,"expiresAt":1786694400,"signature":"Tj39mT-WMyNO2_GI5gIaVnBpGjfh1Dd4vq1IU75frvBKcvv2ZFfdXHGuWV1SROpCfgv1dewcAFCOJotRHWREaw"}`
}
