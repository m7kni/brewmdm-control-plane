package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func TestCatalogueBrowserRoutesRequirePairedProofAndDelegateRoleAuthority(t *testing.T) {
	t.Parallel()
	sessions := &catalogueRouteSessions{}
	service := &catalogueRouteService{catalogueErr: catalogue.ErrForbidden}
	router := chi.NewRouter()
	if err := MountCatalogueBrowserRoutes(router, CatalogueBrowserRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://console.example.test", JustificationUTF8Bytes: 20, RejectionReasonUTF8Bytes: 20, CursorUTF8Bytes: 128}); err != nil {
		t.Fatal(err)
	}
	request := catalogueBrowserRequest(t, http.MethodGet, "/api/v1/catalogue", nil, false)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if sessions.calls != 1 {
		t.Fatalf("session calls=%d", sessions.calls)
	}
	if service.catalogueCalls != 1 {
		t.Fatalf("catalogue calls=%d", service.catalogueCalls)
	}

	request = catalogueBrowserRequest(t, http.MethodGet, "/api/v1/catalogue", nil, true)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("mismatched proof status=%d", response.Code)
	}
	if sessions.calls != 1 || service.catalogueCalls != 1 {
		t.Fatalf("unpaired request reached authority")
	}
}

func TestCatalogueBrowserRoutesCreateUsesGeneratedBoundAndIdempotencyDigest(t *testing.T) {
	t.Parallel()
	service := &catalogueRouteService{created: catalogue.Request{ID: "11111111-1111-4111-8111-111111111111", State: catalogue.RequestPending}}
	router := chi.NewRouter()
	if err := MountCatalogueBrowserRoutes(router, CatalogueBrowserRoutesConfig{Sessions: &catalogueRouteSessions{}, Service: service, ExpectedOrigin: "https://console.example.test", JustificationUTF8Bytes: 7, RejectionReasonUTF8Bytes: 20, CursorUTF8Bytes: 128}); err != nil {
		t.Fatal(err)
	}
	tooLong := catalogueBrowserRequest(t, http.MethodPost, "/api/v1/catalogue/requests", []byte(`{"kind":"formula","identity":"homebrew/core/jq","justification":"eight!!!"}`), false)
	tooLong.Header.Set("Idempotency-Key", "key-1")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, tooLong)
	if response.Code != http.StatusBadRequest || service.createCalls != 0 {
		t.Fatalf("long request status=%d calls=%d", response.Code, service.createCalls)
	}
	valid := catalogueBrowserRequest(t, http.MethodPost, "/api/v1/catalogue/requests", []byte(`{"kind":"formula","identity":"homebrew/core/jq","justification":"needed"}`), false)
	valid.Header.Set("Idempotency-Key", "key-1")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, valid)
	if response.Code != http.StatusCreated || service.createCalls != 1 {
		t.Fatalf("valid status=%d calls=%d body=%s", response.Code, service.createCalls, response.Body.String())
	}
	if len(service.mutation.IdempotencyDigest) != 32 || len(service.mutation.RequestFingerprint) != 32 {
		t.Fatalf("mutation=%#v", service.mutation)
	}
}

func TestCatalogueBrowserRoutesProjectExactRequestContractAndGeneratedLimits(t *testing.T) {
	t.Parallel()
	deviceID := "44444444-4444-4444-8444-444444444444"
	localUID := uint64(501)
	auditSessionID := int64(9)
	createdAt := time.Unix(1_786_096_800, 0).UTC()
	service := &catalogueRouteService{listed: []catalogue.Request{{
		ID: "11111111-1111-4111-8111-111111111111", Kind: "formula", Identity: "homebrew/core/jq",
		Creator:       catalogue.Creator{Kind: "device-self-service", DeviceID: &deviceID, LocalUID: &localUID, AuditSessionID: &auditSessionID},
		Justification: "needed", State: catalogue.RequestPending, CreatedAt: createdAt, StateChangedAt: createdAt,
	}}}
	router := chi.NewRouter()
	if err := MountCatalogueBrowserRoutes(router, CatalogueBrowserRoutesConfig{Sessions: &catalogueRouteSessions{}, Service: service, ExpectedOrigin: "https://console.example.test", JustificationUTF8Bytes: 120, RejectionReasonUTF8Bytes: 80, CursorUTF8Bytes: 128}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, catalogueBrowserRequest(t, http.MethodGet, "/api/v1/catalogue/requests", nil, false))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var actual any
	if err := json.Unmarshal(response.Body.Bytes(), &actual); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	want := map[string]any{
		"items": []any{map[string]any{
			"requestId": "11111111-1111-4111-8111-111111111111", "kind": "formula", "identity": "homebrew/core/jq",
			"globalPopularity": nil,
			"creator":          map[string]any{"kind": "device-self-service", "deviceId": deviceID, "localUser": map[string]any{"kind": "local-macos-user", "uid": float64(501), "auditSessionId": float64(9)}},
			"justification":    "needed", "state": "pending", "createdAt": float64(createdAt.Unix()), "stateChangedAt": float64(createdAt.Unix()),
			"stateChangedByUserId": nil, "rejectionReason": nil, "proposedPolicyRevisionId": nil, "activatedPolicyRevision": nil,
		}},
		"nextCursor": nil,
		"limits":     map[string]any{"justificationUtf8BytesMaximum": float64(120), "rejectionReasonUtf8BytesMaximum": float64(80)},
	}
	if !reflect.DeepEqual(actual, want) {
		t.Fatalf("response=%#v want=%#v", actual, want)
	}
}

func TestCatalogueBrowserRoutesExposeAuthenticatedAvailabilityReadback(t *testing.T) {
	t.Parallel()
	baseline := catalogue.BaselineSnapshot{ID: "11111111-1111-4111-8111-111111111111", GeneratorFormat: "test-baseline-v1", GeneratedAt: time.Unix(1_786_096_800, 0).UTC(), SourceAsOf: time.Unix(1_786_096_700, 0).UTC(), PayloadDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", FreshnessState: "fresh", Complete: true, ActivatedAt: time.Unix(1_786_096_900, 0).UTC()}
	availability := &catalogueAvailabilityRouteService{baseline: baseline, disagreements: []catalogue.Disagreement{{ID: "22222222-2222-4222-8222-222222222222", DeviceID: "33333333-3333-4333-8333-333333333333", PackageKind: "formula", PackageIdentity: "homebrew/core/jq", Platform: "macos", Architecture: "arm64", EndpointObservationID: "44444444-4444-4444-8444-444444444444", BaselineSnapshotID: baseline.ID, DetectedAt: baseline.ActivatedAt}}}
	router := chi.NewRouter()
	if err := MountCatalogueBrowserRoutes(router, CatalogueBrowserRoutesConfig{Sessions: &catalogueRouteSessions{}, Service: &catalogueRouteService{}, Availability: availability, ExpectedOrigin: "https://console.example.test", JustificationUTF8Bytes: 20, RejectionReasonUTF8Bytes: 20, CursorUTF8Bytes: 128, AvailabilityPageItems: 10}); err != nil {
		t.Fatal(err)
	}

	response := httptest.NewRecorder()
	router.ServeHTTP(response, catalogueBrowserRequest(t, http.MethodGet, "/api/v1/catalogue/availability/baseline", nil, false))
	if response.Code != http.StatusOK {
		t.Fatalf("baseline status=%d body=%s", response.Code, response.Body.String())
	}
	var baselineResponse catalogue.BaselineSnapshot
	if err := json.Unmarshal(response.Body.Bytes(), &baselineResponse); err != nil || baselineResponse.ID != baseline.ID {
		t.Fatalf("baseline response=%#v err=%v", baselineResponse, err)
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, catalogueBrowserRequest(t, http.MethodGet, "/api/v1/catalogue/availability/disagreements?limit=1", nil, false))
	if response.Code != http.StatusOK {
		t.Fatalf("disagreements status=%d body=%s", response.Code, response.Body.String())
	}
	var disagreementResponse struct {
		Items []catalogue.Disagreement `json:"items"`
		Limit int32                    `json:"limit"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &disagreementResponse); err != nil || len(disagreementResponse.Items) != 1 || disagreementResponse.Items[0].ID != availability.disagreements[0].ID || disagreementResponse.Limit != 1 {
		t.Fatalf("disagreements response=%#v err=%v", disagreementResponse, err)
	}
	if availability.baselineCalls != 1 || availability.disagreementCalls != 1 || availability.lastLimit != 1 {
		t.Fatalf("availability calls baseline=%d disagreements=%d limit=%d", availability.baselineCalls, availability.disagreementCalls, availability.lastLimit)
	}

	availability.baselineErr = catalogue.ErrAvailabilityMissing
	response = httptest.NewRecorder()
	router.ServeHTTP(response, catalogueBrowserRequest(t, http.MethodGet, "/api/v1/catalogue/availability/baseline", nil, false))
	assertPublicFailure(t, response, http.StatusNotFound, "not-found")
}

func TestCatalogueBrowserRoutesParseClosedListGrammarAndRejectInvalidQuery(t *testing.T) {
	t.Parallel()
	service := &catalogueRouteService{}
	router := chi.NewRouter()
	if err := MountCatalogueBrowserRoutes(router, CatalogueBrowserRoutesConfig{Sessions: &catalogueRouteSessions{}, Service: service, ExpectedOrigin: "https://console.example.test", JustificationUTF8Bytes: 120, RejectionReasonUTF8Bytes: 80, CursorUTF8Bytes: 32}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, catalogueBrowserRequest(t, http.MethodGet, "/api/v1/catalogue/requests?search=homebrew%2Fcore&state=pending&kind=formula&creatorKind=console-user&sort=identity&direction=desc&cursor=cursor", nil, false))
	if response.Code != http.StatusOK {
		t.Fatalf("valid list status=%d body=%s", response.Code, response.Body.String())
	}
	if service.requestQuery != (catalogue.BrowserRequestListQuery{Search: "homebrew/core", State: catalogue.RequestPending, Kind: "formula", CreatorKind: "console-user", Sort: catalogue.BrowserRequestSortIdentity, Direction: catalogue.BrowserSortDescending, Cursor: "cursor"}) {
		t.Fatalf("request query = %#v", service.requestQuery)
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, catalogueBrowserRequest(t, http.MethodGet, "/api/v1/catalogue/requests?sort=unknown", nil, false))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown sort status=%d", response.Code)
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, catalogueBrowserRequest(t, http.MethodGet, "/api/v1/catalogue?required=yes", nil, false))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid boolean status=%d", response.Code)
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, catalogueBrowserRequest(t, http.MethodGet, "/api/v1/catalogue?search=terminal&kind=formula&required=true&selfInstallable=false&sort=identity&direction=desc", nil, false))
	if response.Code != http.StatusOK {
		t.Fatalf("valid catalogue status=%d body=%s", response.Code, response.Body.String())
	}
	if service.catalogueQuery.Kind != "formula" || service.catalogueQuery.Required == nil || !*service.catalogueQuery.Required || service.catalogueQuery.SelfInstallable == nil || *service.catalogueQuery.SelfInstallable || service.catalogueQuery.Sort != catalogue.BrowserCatalogueSortIdentity || service.catalogueQuery.Direction != catalogue.BrowserSortDescending {
		t.Fatalf("catalogue query = %#v", service.catalogueQuery)
	}
}

func TestCatalogueBrowserRoutesRebaseRequiresStrictEmptyBodyAndIdempotency(t *testing.T) {
	t.Parallel()
	const reqID = "11111111-1111-4111-8111-111111111111"
	const proposalID = "22222222-2222-4222-8222-222222222222"
	const userID = "33333333-3333-4333-8333-333333333333"
	now := time.Unix(1_786_096_800, 0).UTC()
	approver := userID
	prop := proposalID
	service := &catalogueRouteService{rebased: catalogue.Request{
		ID: reqID, Kind: "formula", Identity: "homebrew/core/jq",
		Creator: catalogue.Creator{Kind: "console-user", UserID: &approver}, Justification: "needed",
		State: catalogue.RequestApproved, CreatedAt: now, StateChangedAt: now,
		StateChangedByUserID: &approver, ProposedPolicyRevisionID: &prop,
	}}
	router := chi.NewRouter()
	if err := MountCatalogueBrowserRoutes(router, CatalogueBrowserRoutesConfig{Sessions: &catalogueRouteSessions{}, Service: service, ExpectedOrigin: "https://console.example.test", JustificationUTF8Bytes: 120, RejectionReasonUTF8Bytes: 80, CursorUTF8Bytes: 128}); err != nil {
		t.Fatal(err)
	}
	extraField := catalogueBrowserRequest(t, http.MethodPost, "/api/v1/catalogue/requests/"+reqID+"/rebase", []byte(`{"unexpected":true}`), false)
	extraField.Header.Set("Idempotency-Key", "rebase-key-1")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, extraField)
	if response.Code != http.StatusBadRequest || service.rebaseCalls != 0 {
		t.Fatalf("extra field status=%d calls=%d", response.Code, service.rebaseCalls)
	}
	valid := catalogueBrowserRequest(t, http.MethodPost, "/api/v1/catalogue/requests/"+reqID+"/rebase", []byte(`{}`), false)
	valid.Header.Set("Idempotency-Key", "rebase-key-1")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, valid)
	if response.Code != http.StatusOK || service.rebaseCalls != 1 || service.mutation.RequestID != reqID || len(service.mutation.IdempotencyDigest) != 32 || len(service.mutation.RequestFingerprint) != 32 {
		t.Fatalf("valid rebase status=%d calls=%d mutation=%#v body=%s", response.Code, service.rebaseCalls, service.mutation, response.Body.String())
	}
}

type catalogueRouteSessions struct{ calls int }

func (value *catalogueRouteSessions) AuthorizeSession(_ context.Context, _, _ []byte, scope authz.SessionScope) (auth.Session, error) {
	value.calls++
	return auth.Session{ID: "22222222-2222-4222-8222-222222222222", UserID: "33333333-3333-4333-8333-333333333333", Scope: scope}, nil
}

type catalogueRouteService struct {
	catalogueErr                             error
	catalogueCalls, createCalls, rebaseCalls int
	mutation                                 CatalogueRequestMutation
	created, rebased                         catalogue.Request
	listed                                   []catalogue.Request
	catalogueQuery                           catalogue.BrowserCatalogueListQuery
	requestQuery                             catalogue.BrowserRequestListQuery
}

type catalogueAvailabilityRouteService struct {
	baseline                         catalogue.BaselineSnapshot
	disagreements                    []catalogue.Disagreement
	baselineErr                      error
	baselineCalls, disagreementCalls int
	lastLimit                        int32
}

func (value *catalogueAvailabilityRouteService) CurrentBaseline(context.Context, auth.Session) (catalogue.BaselineSnapshot, error) {
	value.baselineCalls++
	return value.baseline, value.baselineErr
}

func (value *catalogueAvailabilityRouteService) ListDisagreements(_ context.Context, _ auth.Session, limit int32) ([]catalogue.Disagreement, error) {
	value.disagreementCalls++
	value.lastLimit = limit
	return value.disagreements, nil
}

func (*catalogueAvailabilityRouteService) PackageAvailability(context.Context, auth.Session, string, string) ([]catalogue.AvailabilityValue, error) {
	return nil, catalogue.ErrUnavailable
}

func (value *catalogueRouteService) Catalogue(_ context.Context, _ auth.Session, query catalogue.BrowserCatalogueListQuery) (catalogue.BrowserCataloguePage, error) {
	value.catalogueCalls++
	value.catalogueQuery = query
	return catalogue.BrowserCataloguePage{Items: []catalogue.Entry{}}, value.catalogueErr
}
func (value *catalogueRouteService) ListRequests(_ context.Context, _ auth.Session, query catalogue.BrowserRequestListQuery) (catalogue.BrowserRequestPage, error) {
	value.requestQuery = query
	return catalogue.BrowserRequestPage{Items: value.listed}, nil
}
func (*catalogueRouteService) ReadPolicyProposal(context.Context, auth.Session, string) (catalogue.BrowserPolicyProposal, error) {
	return catalogue.BrowserPolicyProposal{}, catalogue.ErrNotFound
}
func (value *catalogueRouteService) CreateRequest(_ context.Context, _ auth.Session, mutation CatalogueRequestMutation) (catalogue.Request, error) {
	value.createCalls++
	value.mutation = mutation
	return value.created, nil
}
func (value *catalogueRouteService) ApproveRequest(context.Context, auth.Session, CatalogueRequestMutation) (catalogue.Request, error) {
	return catalogue.Request{}, nil
}
func (value *catalogueRouteService) RebaseRequest(_ context.Context, _ auth.Session, mutation CatalogueRequestMutation) (catalogue.Request, error) {
	value.rebaseCalls++
	value.mutation = mutation
	return value.rebased, nil
}
func (value *catalogueRouteService) RejectRequest(context.Context, auth.Session, CatalogueRequestMutation) (catalogue.Request, error) {
	return catalogue.Request{}, nil
}
func (value *catalogueRouteService) WithdrawRequest(context.Context, auth.Session, CatalogueRequestMutation) (catalogue.Request, error) {
	return catalogue.Request{}, nil
}

func catalogueBrowserRequest(t *testing.T, method, target string, body []byte, mismatchedCSRF bool) *http.Request {
	t.Helper()
	session := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	request := httptest.NewRequest(method, target, bytes.NewReader(body))
	request.Header.Set("Origin", "https://console.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(session), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	//nolint:gosec // The production CSRF cookie is deliberately script-readable.
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrf), Path: "/", Secure: true, SameSite: http.SameSiteStrictMode})
	presented := csrf
	if mismatchedCSRF {
		presented = bytes.Repeat([]byte{0x33}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	}
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(presented))
	return request
}

func TestCatalogueBrowserPresentation(t *testing.T) {
	router := chi.NewRouter()
	if err := MountCatalogueBrowserRoutes(router, CatalogueBrowserRoutesConfig{Sessions: &catalogueRouteSessions{}, Service: &catalogueRouteService{}, ExpectedOrigin: "https://console.example.test", JustificationUTF8Bytes: 20, RejectionReasonUTF8Bytes: 20, CursorUTF8Bytes: 128}); err != nil {
		t.Fatal(err)
	}
	post := func(body string, want int) {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, catalogueBrowserRequest(t, http.MethodPost, "/api/v1/catalogue/presentation", []byte(body), false))
		if response.Code != want || want == http.StatusOK && !bytes.Contains(response.Body.Bytes(), []byte(`"category":"Design"`)) {
			t.Fatalf("presentation status=%d body=%s", response.Code, response.Body)
		}
	}
	post(`{"kind":"cask","identity":"homebrew/cask/draw","category":"Design"}`, http.StatusOK)
	post(`{"kind":"cask","identity":"homebrew/cask/draw","required":true}`, http.StatusBadRequest)
}

func (*catalogueRouteService) SetPresentation(_ context.Context, _ auth.Session, kind, identity, description, category, _ string) (catalogue.Presentation, error) {
	if kind != "cask" || identity != "homebrew/cask/draw" {
		return catalogue.Presentation{}, catalogue.ErrInvalidRequest
	}
	return catalogue.Presentation{Description: description, Category: category}, nil
}
