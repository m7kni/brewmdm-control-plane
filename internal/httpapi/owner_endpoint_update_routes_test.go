package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

const ownerEndpointUpdateTestOrigin = "https://control.example.test"

type ownerEndpointUpdateSessionFunc func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)

func (fn ownerEndpointUpdateSessionFunc) AuthorizeSession(ctx context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (auth.Session, error) {
	return fn(ctx, sessionToken, csrfToken, scope)
}

type ownerEndpointUpdateServiceStub struct {
	assign   func(context.Context, auth.Session, string, update.Ring) error
	create   func(context.Context, auth.Session, update.Variant, update.RingManifests) (update.Release, error)
	rollback func(context.Context, auth.Session, update.SignedRollbackDirective) error
	promote  func(context.Context, auth.Session, string) (update.Release, error)
	halt     func(context.Context, auth.Session, string) (update.Release, error)
	list     func(context.Context, auth.Session, update.ReleaseQuery) (update.ReleasePage, error)
	read     func(context.Context, auth.Session, string) (update.ReleaseDetail, error)
	device   func(context.Context, auth.Session, string) (*update.DeviceUpdateAssignment, error)
}

func (stub ownerEndpointUpdateServiceStub) GetDeviceUpdateAssignment(ctx context.Context, session auth.Session, deviceID string) (*update.DeviceUpdateAssignment, error) {
	if stub.device == nil {
		return nil, errors.New("unexpected GetDeviceUpdateAssignment")
	}
	return stub.device(ctx, session, deviceID)
}

func (stub ownerEndpointUpdateServiceStub) StoreRollbackDirective(ctx context.Context, session auth.Session, directive update.SignedRollbackDirective) error {
	if stub.rollback == nil {
		return errors.New("unexpected StoreRollbackDirective")
	}
	return stub.rollback(ctx, session, directive)
}

func (stub ownerEndpointUpdateServiceStub) AssignRing(ctx context.Context, session auth.Session, deviceID string, ring update.Ring) error {
	return stub.assign(ctx, session, deviceID, ring)
}
func (stub ownerEndpointUpdateServiceStub) CreateRelease(ctx context.Context, session auth.Session, variant update.Variant, manifests update.RingManifests) (update.Release, error) {
	return stub.create(ctx, session, variant, manifests)
}
func (stub ownerEndpointUpdateServiceStub) Promote(ctx context.Context, session auth.Session, releaseID string) (update.Release, error) {
	return stub.promote(ctx, session, releaseID)
}
func (stub ownerEndpointUpdateServiceStub) Halt(ctx context.Context, session auth.Session, releaseID string) (update.Release, error) {
	return stub.halt(ctx, session, releaseID)
}
func (stub ownerEndpointUpdateServiceStub) ListReleases(ctx context.Context, session auth.Session, query update.ReleaseQuery) (update.ReleasePage, error) {
	if stub.list == nil {
		return update.ReleasePage{}, errors.New("unexpected ListReleases")
	}
	return stub.list(ctx, session, query)
}
func (stub ownerEndpointUpdateServiceStub) GetRelease(ctx context.Context, session auth.Session, releaseID string) (update.ReleaseDetail, error) {
	if stub.read == nil {
		return update.ReleaseDetail{}, errors.New("unexpected GetRelease")
	}
	return stub.read(ctx, session, releaseID)
}

func TestOwnerEndpointUpdateAssignRingUsesSessionBeforeServiceAuthority(t *testing.T) {
	t.Parallel()
	deviceID := "33333333-3333-4333-8333-333333333333"
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	calls := 0
	router := ownerEndpointUpdateTestRouter(t, OwnerEndpointUpdateRoutesConfig{
		Sessions: ownerEndpointUpdateSessionFunc(func(_ context.Context, _, _ []byte, scope authz.SessionScope) (auth.Session, error) {
			if scope != auth.GeneralSession {
				t.Fatalf("scope=%q", scope)
			}
			return session, nil
		}),
		Service: ownerEndpointUpdateServiceStub{
			assign: func(_ context.Context, got auth.Session, gotDeviceID string, ring update.Ring) error {
				calls++
				if got != session || gotDeviceID != deviceID || ring != update.RingEarly {
					t.Fatalf("session=%#v device=%q ring=%q", got, gotDeviceID, ring)
				}
				return nil
			},
			create:  unexpectedOwnerEndpointUpdateCreate,
			promote: unexpectedOwnerEndpointUpdateTransition,
			halt:    unexpectedOwnerEndpointUpdateTransition,
		},
		ExpectedOrigin: ownerEndpointUpdateTestOrigin,
	})

	request := ownerEndpointUpdateRequest(http.MethodPut, "/api/v1/devices/"+deviceID+"/update-ring", `{"ring":"early"}`)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" || calls != 1 {
		t.Fatalf("response=%d headers=%v calls=%d body=%s", response.Code, response.Header(), calls, response.Body.String())
	}
}

func TestOwnerEndpointUpdateReleaseRoutesUseExactBodiesAndClosedResponse(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	releaseID := "44444444-4444-4444-8444-444444444444"
	fixture := ownerEndpointUpdateReleaseFixture(releaseID, "1.2.3", update.StateActive, update.StatePending, update.StatePending)
	createCalls, promoteCalls, haltCalls := 0, 0, 0
	router := ownerEndpointUpdateTestRouter(t, OwnerEndpointUpdateRoutesConfig{
		Sessions: ownerEndpointUpdateSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }),
		Service: ownerEndpointUpdateServiceStub{
			assign: unexpectedOwnerEndpointUpdateAssign,
			create: func(_ context.Context, got auth.Session, variant update.Variant, manifests update.RingManifests) (update.Release, error) {
				createCalls++
				if got != session || variant != update.VariantTest || !bytes.Equal(manifests.Canary, []byte(ownerEndpointUpdateManifest("canary"))) || !bytes.Equal(manifests.Early, []byte(ownerEndpointUpdateManifest("early"))) || !bytes.Equal(manifests.Broad, []byte(ownerEndpointUpdateManifest("broad"))) {
					t.Fatalf("session=%#v variant=%q manifests=%q %q %q", got, variant, manifests.Canary, manifests.Early, manifests.Broad)
				}
				return fixture, nil
			},
			promote: func(_ context.Context, got auth.Session, id string) (update.Release, error) {
				promoteCalls++
				if got != session || id != releaseID {
					t.Fatalf("session=%#v id=%q", got, id)
				}
				return fixture, nil
			},
			halt: func(_ context.Context, got auth.Session, id string) (update.Release, error) {
				haltCalls++
				if got != session || id != releaseID {
					t.Fatalf("session=%#v id=%q", got, id)
				}
				return fixture, nil
			},
		},
		ExpectedOrigin: ownerEndpointUpdateTestOrigin,
	})

	requests := []struct {
		method, path, body string
		status             int
	}{
		{http.MethodPost, "/api/v1/endpoint-update/releases", `{"endpointUpdateVariant":"test","manifests":{"canary":` + ownerEndpointUpdateManifest("canary") + `,"early":` + ownerEndpointUpdateManifest("early") + `,"broad":` + ownerEndpointUpdateManifest("broad") + `}}`, http.StatusCreated},
		{http.MethodPost, "/api/v1/endpoint-update/releases/" + releaseID + "/promote", `{}`, http.StatusOK},
		{http.MethodPost, "/api/v1/endpoint-update/releases/" + releaseID + "/halt", `{}`, http.StatusOK},
	}
	want := `{"release":{"id":"` + releaseID + `","version":"1.2.3","endpointUpdateVariant":"test","rings":{"canary":"active","early":"pending","broad":"pending"}}}` + "\n"
	for _, test := range requests {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, ownerEndpointUpdateRequest(test.method, test.path, test.body))
		if response.Code != test.status || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != want {
			t.Fatalf("%s %s: response=%d headers=%v body=%s", test.method, test.path, response.Code, response.Header(), response.Body.String())
		}
	}
	if createCalls != 1 || promoteCalls != 1 || haltCalls != 1 {
		t.Fatalf("calls create=%d promote=%d halt=%d", createCalls, promoteCalls, haltCalls)
	}
}

func TestOwnerEndpointUpdateStoresExactOfflineSignedRollbackDirective(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	directive := `{"schemaId":"urn:brewmdm:protocol:rollback-directive:v1","protocolVersion":1,"directiveId":"44444444-4444-4444-8444-444444444444","rollbackTrustRootId":"offline-root","fromManifestDigest":"from","toManifestDigest":"to","rollbackFloor":1,"issuedAt":1,"expiresAt":2,"signature":"signature"}`
	calls := 0
	router := ownerEndpointUpdateTestRouter(t, OwnerEndpointUpdateRoutesConfig{
		Sessions: ownerEndpointUpdateSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }),
		Service: ownerEndpointUpdateServiceStub{
			assign: unexpectedOwnerEndpointUpdateAssign, create: unexpectedOwnerEndpointUpdateCreate,
			promote: unexpectedOwnerEndpointUpdateTransition, halt: unexpectedOwnerEndpointUpdateTransition,
			rollback: func(_ context.Context, got auth.Session, raw update.SignedRollbackDirective) error {
				calls++
				if got != session || !bytes.Equal(raw, []byte(directive)) {
					t.Fatalf("session=%#v directive=%q", got, raw)
				}
				return nil
			},
		},
		ExpectedOrigin: ownerEndpointUpdateTestOrigin,
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, ownerEndpointUpdateRequest(http.MethodPost, "/api/v1/endpoint-update/rollback-directives", directive))
	if response.Code != http.StatusNoContent || response.Header().Get("Cache-Control") != "no-store" || response.Body.Len() != 0 || calls != 1 {
		t.Fatalf("response=%d headers=%v calls=%d body=%s", response.Code, response.Header(), calls, response.Body.String())
	}
}

func TestOwnerEndpointUpdateReadsStrictReleaseListAndDirectDetail(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	releaseID := "44444444-4444-4444-8444-444444444444"
	actorID := session.UserID
	createdAt := time.Date(2026, time.August, 8, 10, 0, 0, 123000000, time.UTC)
	ring := update.ReleaseRingSummary{
		State:                 update.StateHalted,
		Counts:                update.AssignmentCounts{Assigned: 1, Staged: 2, Applied: 3, Failed: 1},
		FailureRatio:          update.FailureRatio{BasisPoints: 2500, LimitBasisPoints: endpointupdate.EndpointUpdateRolloutV1AutomaticHaltFailureRatioBasisPoints, Denominator: endpointupdate.EndpointUpdateRolloutV1FailureRatioBasisPointsDenominator},
		TerminalFailureCauses: []update.FailureCauseCount{{Cause: endpointupdate.FailureCauseV1InstallerFailed, Count: 1}},
		LastRefusalCauses:     []update.FailureCauseCount{},
	}
	summary := update.ReleaseSummary{ID: releaseID, Version: "1.2.3", Variant: update.VariantTest, State: update.ReleaseStateHalted, CreatedAt: createdAt, Rings: update.ReleaseRingBreakdown{Canary: ring, Early: ring, Broad: ring}}
	detail := update.ReleaseDetail{ReleaseSummary: summary, TransitionHistory: []update.ReleaseTransition{{
		Ring: update.RingCanary, FromState: update.StateActive, ToState: update.StateHalted,
		Reason: endpointupdate.RolloutPromotionReasonV1ManualHalt, ActorUserID: &actorID, OccurredAt: createdAt.Add(time.Minute),
	}}}
	listCalls, readCalls := 0, 0
	router := ownerEndpointUpdateTestRouter(t, OwnerEndpointUpdateRoutesConfig{
		Sessions: ownerEndpointUpdateSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }),
		Service: ownerEndpointUpdateServiceStub{
			assign: unexpectedOwnerEndpointUpdateAssign, create: unexpectedOwnerEndpointUpdateCreate,
			promote: unexpectedOwnerEndpointUpdateTransition, halt: unexpectedOwnerEndpointUpdateTransition,
			list: func(_ context.Context, got auth.Session, query update.ReleaseQuery) (update.ReleasePage, error) {
				listCalls++
				if got != session || query != (update.ReleaseQuery{Search: "1.2", State: update.ReleaseStateHalted, Sort: update.ReleaseSortVersion, Direction: update.SortDescending, Cursor: "next"}) {
					t.Fatalf("session=%#v query=%#v", got, query)
				}
				return update.ReleasePage{Items: []update.ReleaseSummary{summary}}, nil
			},
			read: func(_ context.Context, got auth.Session, gotID string) (update.ReleaseDetail, error) {
				readCalls++
				if got != session || gotID != releaseID {
					t.Fatalf("session=%#v release=%q", got, gotID)
				}
				return detail, nil
			},
		},
		ExpectedOrigin: ownerEndpointUpdateTestOrigin,
	})

	listResponse := httptest.NewRecorder()
	router.ServeHTTP(listResponse, ownerEndpointUpdateGET("/api/v1/endpoint-update/releases?search=1.2&state=halted&sort=version&direction=desc&cursor=next"))
	if listResponse.Code != http.StatusOK || listResponse.Header().Get("Cache-Control") != "no-store" || listCalls != 1 || !bytes.Contains(listResponse.Body.Bytes(), []byte(`"nextCursor":null`)) || !bytes.Contains(listResponse.Body.Bytes(), []byte(`"assigned":1`)) {
		t.Fatalf("list response=%d headers=%v calls=%d body=%s", listResponse.Code, listResponse.Header(), listCalls, listResponse.Body.String())
	}
	detailResponse := httptest.NewRecorder()
	router.ServeHTTP(detailResponse, ownerEndpointUpdateGET("/api/v1/endpoint-update/releases/"+releaseID))
	if detailResponse.Code != http.StatusOK || readCalls != 1 || !bytes.Contains(detailResponse.Body.Bytes(), []byte(`"transitionHistory":[{"ring":"canary"`)) || !bytes.Contains(detailResponse.Body.Bytes(), []byte(`"createdAt":"2026-08-08T10:00:00.123Z"`)) {
		t.Fatalf("detail response=%d calls=%d body=%s", detailResponse.Code, readCalls, detailResponse.Body.String())
	}
}

func TestOwnerEndpointUpdateDeviceReadRejectsFailedAssignmentWithoutAttribution(t *testing.T) {
	t.Parallel()
	deviceID := "33333333-3333-4333-8333-333333333333"
	router := ownerEndpointUpdateTestRouter(t, OwnerEndpointUpdateRoutesConfig{
		Sessions: ownerEndpointUpdateSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
		}),
		Service: ownerEndpointUpdateServiceStub{
			device: func(context.Context, auth.Session, string) (*update.DeviceUpdateAssignment, error) {
				return &update.DeviceUpdateAssignment{
					ReleaseID: "44444444-4444-4444-8444-444444444444",
					Version:   "1.2.3",
					Ring:      update.RingCanary,
					State:     "failed",
				}, nil
			},
		},
		ExpectedOrigin: ownerEndpointUpdateTestOrigin,
	})

	response := httptest.NewRecorder()
	router.ServeHTTP(response, ownerEndpointUpdateGET("/api/v1/devices/"+deviceID+"/endpoint-update"))
	assertPublicFailure(t, response, http.StatusServiceUnavailable, "unavailable")
}

func TestOwnerEndpointUpdateDeviceReadCarriesRefusalAttribution(t *testing.T) {
	t.Parallel()
	deviceID := "33333333-3333-4333-8333-333333333333"
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	stage := endpointupdate.FailureStageV1Admission
	cause := endpointupdate.FailureCauseV1ManifestExpired
	router := ownerEndpointUpdateTestRouter(t, OwnerEndpointUpdateRoutesConfig{
		Sessions: ownerEndpointUpdateSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }),
		Service: ownerEndpointUpdateServiceStub{
			device: func(_ context.Context, got auth.Session, gotDeviceID string) (*update.DeviceUpdateAssignment, error) {
				if got != session || gotDeviceID != deviceID {
					t.Fatalf("session=%#v device=%q", got, gotDeviceID)
				}
				return &update.DeviceUpdateAssignment{
					ReleaseID:        "44444444-4444-4444-8444-444444444444",
					Version:          "1.2.3",
					Ring:             update.RingCanary,
					State:            "assigned",
					LastRefusalStage: &stage,
					LastRefusalCause: &cause,
					RefusalCount:     3,
				}, nil
			},
		},
		ExpectedOrigin: ownerEndpointUpdateTestOrigin,
	})

	response := httptest.NewRecorder()
	router.ServeHTTP(response, ownerEndpointUpdateGET("/api/v1/devices/"+deviceID+"/endpoint-update"))
	want := `{"assignment":{"releaseId":"44444444-4444-4444-8444-444444444444","version":"1.2.3","ring":"canary","state":"assigned","failureStage":null,"failureCause":null,"lastRefusalStage":"admission","lastRefusalCause":"manifest-expired","refusalCount":3}}` + "\n"
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != want {
		t.Fatalf("response=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
}

func TestOwnerEndpointUpdateReleaseReadRejectsIncompleteCauseBreakdown(t *testing.T) {
	t.Parallel()
	ring := update.ReleaseRingSummary{
		State:                 update.StateActive,
		Counts:                update.AssignmentCounts{Failed: 1},
		FailureRatio:          update.FailureRatio{BasisPoints: endpointupdate.EndpointUpdateRolloutV1FailureRatioBasisPointsDenominator, LimitBasisPoints: endpointupdate.EndpointUpdateRolloutV1AutomaticHaltFailureRatioBasisPoints, Denominator: endpointupdate.EndpointUpdateRolloutV1FailureRatioBasisPointsDenominator},
		TerminalFailureCauses: []update.FailureCauseCount{},
		LastRefusalCauses:     []update.FailureCauseCount{},
	}
	router := ownerEndpointUpdateTestRouter(t, OwnerEndpointUpdateRoutesConfig{
		Sessions: ownerEndpointUpdateSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
		}),
		Service: ownerEndpointUpdateServiceStub{
			list: func(context.Context, auth.Session, update.ReleaseQuery) (update.ReleasePage, error) {
				return update.ReleasePage{Items: []update.ReleaseSummary{{
					ID: "44444444-4444-4444-8444-444444444444", Version: "1.2.3", Variant: update.VariantTest,
					State: update.ReleaseStateActive, CreatedAt: time.Date(2026, time.August, 8, 10, 0, 0, 0, time.UTC),
					Rings: update.ReleaseRingBreakdown{Canary: ring, Early: ring, Broad: ring},
				}}}, nil
			},
		},
		ExpectedOrigin: ownerEndpointUpdateTestOrigin,
	})

	response := httptest.NewRecorder()
	router.ServeHTTP(response, ownerEndpointUpdateGET("/api/v1/endpoint-update/releases"))
	assertPublicFailure(t, response, http.StatusServiceUnavailable, "unavailable")
}

func TestOwnerEndpointUpdateReadRejectsOpenQueryAndMapsMissingRelease(t *testing.T) {
	t.Parallel()
	authCalls, readCalls := 0, 0
	router := ownerEndpointUpdateTestRouter(t, OwnerEndpointUpdateRoutesConfig{
		Sessions: ownerEndpointUpdateSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			authCalls++
			return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
		}),
		Service: ownerEndpointUpdateServiceStub{
			assign: unexpectedOwnerEndpointUpdateAssign, create: unexpectedOwnerEndpointUpdateCreate,
			promote: unexpectedOwnerEndpointUpdateTransition, halt: unexpectedOwnerEndpointUpdateTransition,
			read: func(context.Context, auth.Session, string) (update.ReleaseDetail, error) {
				readCalls++
				return update.ReleaseDetail{}, update.ErrNotFound
			},
		},
		ExpectedOrigin: ownerEndpointUpdateTestOrigin,
	})
	invalid := httptest.NewRecorder()
	router.ServeHTTP(invalid, ownerEndpointUpdateGET("/api/v1/endpoint-update/releases?future=value"))
	if invalid.Code != http.StatusBadRequest || authCalls != 0 {
		t.Fatalf("invalid response=%d auth=%d body=%s", invalid.Code, authCalls, invalid.Body.String())
	}
	missing := httptest.NewRecorder()
	router.ServeHTTP(missing, ownerEndpointUpdateGET("/api/v1/endpoint-update/releases/44444444-4444-4444-8444-444444444444"))
	if missing.Code != http.StatusNotFound || authCalls != 1 || readCalls != 1 {
		t.Fatalf("missing response=%d auth=%d read=%d body=%s", missing.Code, authCalls, readCalls, missing.Body.String())
	}
	assertPublicFailure(t, missing, http.StatusNotFound, "not-found")
}

func TestOwnerEndpointUpdateRejectsSchemaBeforeSessionAndMapsServiceFailures(t *testing.T) {
	t.Parallel()
	validID := "33333333-3333-4333-8333-333333333333"
	for _, test := range []struct {
		name, body string
		configure  func(*http.Request)
		serviceErr error
		wantStatus int
		wantError  string
		wantAuth   int
		wantCall   int
		sessionErr bool
	}{
		{name: "unknown body field", body: `{"ring":"canary","extra":true}`, wantStatus: http.StatusBadRequest, wantError: "invalid-request"},
		{name: "invalid ring", body: `{"ring":"future"}`, wantStatus: http.StatusBadRequest, wantError: "invalid-request"},
		{name: "content encoding", body: `{"ring":"canary"}`, configure: func(request *http.Request) { request.Header.Set("Content-Encoding", "br") }, wantStatus: http.StatusBadRequest, wantError: "invalid-request"},
		{name: "session failure", body: `{"ring":"canary"}`, wantStatus: http.StatusUnauthorized, wantError: "unauthorized", wantAuth: 1, sessionErr: true},
		{name: "forbidden", body: `{"ring":"canary"}`, serviceErr: update.ErrForbidden, wantStatus: http.StatusForbidden, wantError: "forbidden", wantAuth: 1, wantCall: 1},
		{name: "conflict", body: `{"ring":"canary"}`, serviceErr: update.ErrConflict, wantStatus: http.StatusConflict, wantError: "invalid-state", wantAuth: 1, wantCall: 1},
		{name: "unavailable", body: `{"ring":"canary"}`, serviceErr: errors.New("storage detail"), wantStatus: http.StatusServiceUnavailable, wantError: "unavailable", wantAuth: 1, wantCall: 1},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			authCalls, serviceCalls := 0, 0
			router := ownerEndpointUpdateTestRouter(t, OwnerEndpointUpdateRoutesConfig{
				Sessions: ownerEndpointUpdateSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					authCalls++
					if test.sessionErr {
						return auth.Session{}, auth.ErrSessionUnavailable
					}
					return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
				}),
				Service: ownerEndpointUpdateServiceStub{
					assign:  func(context.Context, auth.Session, string, update.Ring) error { serviceCalls++; return test.serviceErr },
					create:  unexpectedOwnerEndpointUpdateCreate,
					promote: unexpectedOwnerEndpointUpdateTransition,
					halt:    unexpectedOwnerEndpointUpdateTransition,
				},
				ExpectedOrigin: ownerEndpointUpdateTestOrigin,
			})
			request := ownerEndpointUpdateRequest(http.MethodPut, "/api/v1/devices/"+validID+"/update-ring", test.body)
			if test.configure != nil {
				test.configure(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.wantStatus || authCalls != test.wantAuth || serviceCalls != test.wantCall || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response=%d body=%s auth=%d service=%d", response.Code, response.Body.String(), authCalls, serviceCalls)
			}
			assertPublicFailure(t, response, test.wantStatus, test.wantError)
		})
	}
}

func ownerEndpointUpdateTestRouter(t *testing.T, config OwnerEndpointUpdateRoutesConfig) http.Handler {
	t.Helper()
	if config.CursorUTF8Bytes == 0 {
		config.CursorUTF8Bytes = 4096
	}
	if config.ResponseBytes == 0 {
		config.ResponseBytes = 65536
	}
	router := chi.NewRouter()
	if err := MountOwnerEndpointUpdateRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	return router
}

func ownerEndpointUpdateGET(path string) *http.Request {
	request := ownerEndpointUpdateRequest(http.MethodGet, path, "")
	request.Body = nil
	request.Header.Del("Content-Type")
	return request
}

func ownerEndpointUpdateRequest(method, path, body string) *http.Request {
	request := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- paired CSRF cookie must remain browser-readable.
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEndpointUpdateTestOrigin)
	return request
}

func ownerEndpointUpdateManifest(ring string) string {
	return `{"schemaId":"urn:brewmdm:protocol:endpoint-update-manifest:v1","protocolVersion":1,"manifestId":"55555555-5555-4555-8555-555555555555","projectTrustRootId":"root","packageIdentifier":"com.example.agent","developerTeamIdentifier":"ABCDEFGHIJ","releaseVersion":"1.2.3","packageSizeBytes":1,"packageSha256":"digest","compatibility":{"minimumAgentVersion":"1","maximumAgentVersion":"2","minimumMacOSVersion":"13","maximumMacOSVersion":"15"},"channel":"stable","rolloutRing":"` + ring + `","rollbackFloor":1,"issuedAt":1,"expiresAt":2,"signature":"signature"}`
}

func ownerEndpointUpdateReleaseFixture(id, version string, canary, early, broad update.State) update.Release {
	return update.Release{ID: id, Version: version, Variant: update.VariantTest, Rollout: update.Rollout{Rings: update.RingStates{Canary: canary, Early: early, Broad: broad}}}
}

func unexpectedOwnerEndpointUpdateAssign(context.Context, auth.Session, string, update.Ring) error {
	return errors.New("unexpected AssignRing")
}
func unexpectedOwnerEndpointUpdateCreate(context.Context, auth.Session, update.Variant, update.RingManifests) (update.Release, error) {
	return update.Release{}, errors.New("unexpected CreateRelease")
}
func unexpectedOwnerEndpointUpdateTransition(context.Context, auth.Session, string) (update.Release, error) {
	return update.Release{}, errors.New("unexpected transition")
}
