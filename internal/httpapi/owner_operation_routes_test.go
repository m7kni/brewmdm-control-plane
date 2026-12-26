package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestOwnerOperationResponseBoundIncludesEmittedNewline(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	detail := ownerOperationDetailFixture()
	payload := map[string]OwnerOperationDetail{"operation": detail}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	service := ownerOperationServiceStub{
		create: func(context.Context, auth.Session, OwnerOperationCreate) (OwnerOperationDetail, error) {
			return detail, nil
		},
		list: func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error) {
			return OwnerOperationList{SchemaVersion: 1}, nil
		},
		read: func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
			return detail, nil
		},
		cancel: func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error) {
			return detail, nil
		},
	}
	config := OwnerOperationRoutesConfig{Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }), Service: service, ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: uint64(len(encoded))}
	router := ownerOperationTestRouter(t, config)
	request := ownerOperationRequest(http.MethodGet, "/api/v1/operations/44444444-4444-4444-8444-444444444444", "", bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)), bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("response at JSON-only budget = %d, want dependency failure", response.Code)
	}

	config.ResponseBytes++
	router = ownerOperationTestRouter(t, config)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), append(encoded, '\n')) {
		t.Fatalf("response at emitted budget = %d %q", response.Code, response.Body.Bytes())
	}
}

const ownerOperationTestOrigin = "https://control.example.test"

type ownerOperationSessionAuthorizerFunc func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)

func (fn ownerOperationSessionAuthorizerFunc) AuthorizeSession(ctx context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (auth.Session, error) {
	return fn(ctx, sessionToken, csrfToken, scope)
}

type ownerOperationServiceStub struct {
	create func(context.Context, auth.Session, OwnerOperationCreate) (OwnerOperationDetail, error)
	list   func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error)
	read   func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error)
	cancel func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error)
}

func (stub ownerOperationServiceStub) Create(ctx context.Context, session auth.Session, input OwnerOperationCreate) (OwnerOperationDetail, error) {
	return stub.create(ctx, session, input)
}
func (stub ownerOperationServiceStub) RemediateForbidden(ctx context.Context, session auth.Session, input OwnerOperationCreate) (OwnerOperationDetail, error) {
	return stub.create(ctx, session, input)
}
func (stub ownerOperationServiceStub) List(ctx context.Context, session auth.Session, filter OwnerOperationListFilter) (OwnerOperationList, error) {
	return stub.list(ctx, session, filter)
}
func (stub ownerOperationServiceStub) Read(ctx context.Context, session auth.Session, operationID string, filter OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
	return stub.read(ctx, session, operationID, filter)
}
func (stub ownerOperationServiceStub) Cancel(ctx context.Context, session auth.Session, input OwnerOperationCancel) (OwnerOperationDetail, error) {
	return stub.cancel(ctx, session, input)
}

func TestOwnerOperationCreateStrictlyDecodesAndReplaysIdempotently(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	var calls int
	var first OwnerOperationCreate
	service := ownerOperationServiceStub{
		create: func(_ context.Context, got auth.Session, input OwnerOperationCreate) (OwnerOperationDetail, error) {
			calls++
			if got != session {
				t.Fatalf("session = %#v", got)
			}
			if calls == 1 {
				first = input
			} else if !bytes.Equal(first.IdempotencyDigest, input.IdempotencyDigest) || !bytes.Equal(first.RequestFingerprint, input.RequestFingerprint) {
				t.Fatalf("replay did not preserve idempotency identity")
			}
			return ownerOperationDetailFixture(), nil
		},
		list: func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error) {
			return OwnerOperationList{}, errors.New("unexpected")
		},
		read: func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
		cancel: func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
	}
	router := ownerOperationTestRouter(t, OwnerOperationRoutesConfig{Sessions: ownerOperationSessionAuthorizerFunc(func(_ context.Context, gotSession, gotCSRF []byte, scope authz.SessionScope) (auth.Session, error) {
		if !bytes.Equal(gotSession, sessionToken) || !bytes.Equal(gotCSRF, csrfToken) || scope != auth.GeneralSession {
			t.Fatalf("browser credentials were not passed")
		}
		return session, nil
	}), Service: service, ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: 1 << 20})
	body := `{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":"homebrew/core/sl"}},"targetEndpointIds":["33333333-3333-4333-8333-333333333333"]}`
	for range 2 {
		request := ownerOperationRequest(http.MethodPost, "/api/v1/operations", body, sessionToken, csrfToken)
		request.Header.Set("Idempotency-Key", "create-key")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusCreated || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("create = %d %s", response.Code, response.Body.String())
		}
	}
	if calls != 2 || first.Command != "homebrew-install" || first.Target.Kind != "formula" || len(first.TargetEndpointIDs) != 1 {
		t.Fatalf("create input = %#v calls=%d", first, calls)
	}
}

func TestOwnerOperationCreateAcceptsExactlyOneFrozenTargetSelector(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x31}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x32}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	var got OwnerOperationCreate
	service := ownerOperationServiceStub{
		create: func(_ context.Context, _ auth.Session, input OwnerOperationCreate) (OwnerOperationDetail, error) {
			got = input
			return ownerOperationDetailFixture(), nil
		},
		list: func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error) {
			return OwnerOperationList{}, errors.New("unexpected")
		},
		read: func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
		cancel: func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
	}
	router := ownerOperationTestRouter(t, OwnerOperationRoutesConfig{Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }), Service: service, ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: 1 << 20})
	base := `"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":"homebrew/core/sl"}}`
	for _, test := range []struct {
		name, body string
		want       int
	}{
		{name: "exact group", body: `{` + base + `,"targetGroup":{"groupId":"33333333-3333-4333-8333-333333333333","revision":7}}`, want: http.StatusCreated},
		{name: "both selectors", body: `{` + base + `,"targetEndpointIds":["44444444-4444-4444-8444-444444444444"],"targetGroup":{"groupId":"33333333-3333-4333-8333-333333333333","revision":7}}`, want: http.StatusBadRequest},
		{name: "neither selector", body: `{` + base + `}`, want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := ownerOperationRequest(http.MethodPost, "/api/v1/operations", test.body, sessionToken, csrfToken)
			request.Header.Set("Idempotency-Key", "selector-key")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
			}
		})
	}
	if got.TargetGroup == nil || got.TargetGroup.GroupID != "33333333-3333-4333-8333-333333333333" || got.TargetGroup.Revision != 7 || len(got.TargetEndpointIDs) != 0 {
		t.Fatalf("group selector = %#v", got)
	}
}

func TestOwnerOperationListPassesEveryClosedFilterToTheService(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	called := false
	service := ownerOperationServiceStub{
		create: func(context.Context, auth.Session, OwnerOperationCreate) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
		list: func(_ context.Context, got auth.Session, filter OwnerOperationListFilter) (OwnerOperationList, error) {
			called = true
			from, _ := time.Parse(time.RFC3339, "2026-08-07T09:00:00Z")
			to, _ := time.Parse(time.RFC3339, "2026-08-08T09:00:00Z")
			if got != session || filter.State != "active" || filter.EndpointID != "33333333-3333-4333-8333-333333333333" || filter.Search != "homebrew/core/sl" || filter.Cursor != "44444444-4444-4444-8444-444444444444" || filter.From == nil || filter.To == nil || !filter.From.Equal(from) || !filter.To.Equal(to) {
				t.Fatalf("list filter = %#v session=%#v", filter, got)
			}
			return OwnerOperationList{SchemaVersion: 1, Items: []OwnerOperationSummary{}, NextCursor: nil}, nil
		},
		read: func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
		cancel: func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
	}
	router := ownerOperationTestRouter(t, OwnerOperationRoutesConfig{Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }), Service: service, ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: 1 << 20})
	request := ownerOperationRequest(http.MethodGet, "/api/v1/operations?state=active&endpointId=33333333-3333-4333-8333-333333333333&from=2026-08-07T09:00:00Z&to=2026-08-08T09:00:00Z&search=homebrew/core/sl&cursor=44444444-4444-4444-8444-444444444444", "", sessionToken, csrfToken)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called {
		t.Fatalf("list = %d called=%t body=%s", response.Code, called, response.Body.String())
	}
}

func TestOwnerOperationListUnavailableReturnsStructuredFailure(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	service := ownerOperationServiceStub{
		create: func(context.Context, auth.Session, OwnerOperationCreate) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected create")
		},
		list: func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error) {
			return OwnerOperationList{}, command.ErrUnavailable
		},
		read: func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected read")
		},
		cancel: func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected cancel")
		},
	}
	router := ownerOperationTestRouter(t, OwnerOperationRoutesConfig{
		Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }),
		Service:  service, ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128,
		PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: 1 << 20,
	})
	request := ownerOperationRequest(http.MethodGet, "/api/v1/operations", "", sessionToken, csrfToken)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	assertPublicFailure(t, response, http.StatusServiceUnavailable, "unavailable")
}

func TestOwnerOperationListRejectsInvalidFiltersBeforeAuthentication(t *testing.T) {
	t.Parallel()
	authCalls := 0
	router := ownerOperationTestRouter(t, OwnerOperationRoutesConfig{
		Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			authCalls++
			return auth.Session{}, nil
		}),
		Service: ownerOperationServiceStub{
			create: func(context.Context, auth.Session, OwnerOperationCreate) (OwnerOperationDetail, error) {
				return OwnerOperationDetail{}, nil
			},
			list: func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error) {
				return OwnerOperationList{}, nil
			},
			read: func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
				return OwnerOperationDetail{}, nil
			},
			cancel: func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error) {
				return OwnerOperationDetail{}, nil
			},
		},
		ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: 1 << 20,
	})
	for _, path := range []string{
		"/api/v1/operations?state=running",
		"/api/v1/operations?endpointId=not-a-uuid",
		"/api/v1/operations?from=2026-08-08T09:00:00Z&to=2026-08-07T09:00:00Z",
		"/api/v1/operations?unexpected=value",
	} {
		request := ownerOperationRequest(http.MethodGet, path, "", nil, nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d body=%s", path, response.Code, response.Body.String())
		}
	}
	if authCalls != 0 {
		t.Fatalf("invalid list filter reached authentication %d times", authCalls)
	}
}

func TestOwnerOperationCreateRejectsStrictJSONBeforeAuthentication(t *testing.T) {
	t.Parallel()
	authCalls, serviceCalls := 0, 0
	router := ownerOperationTestRouter(t, OwnerOperationRoutesConfig{
		Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			authCalls++
			return auth.Session{}, nil
		}),
		Service: ownerOperationServiceStub{create: func(context.Context, auth.Session, OwnerOperationCreate) (OwnerOperationDetail, error) {
			serviceCalls++
			return OwnerOperationDetail{}, nil
		}, list: func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error) {
			return OwnerOperationList{}, nil
		}, read: func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, nil
		}, cancel: func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, nil
		}},
		ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: 1 << 20,
	})
	for _, body := range []string{
		`{"schemaVersion":1,"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":"x"}},"targetEndpointIds":["33333333-3333-4333-8333-333333333333"]}`,
		`{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":"x","extra":true}},"targetEndpointIds":["33333333-3333-4333-8333-333333333333"]}`,
		`{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":"x"}},"targetEndpointIds":["33333333-3333-4333-8333-333333333333"]} {}`,
	} {
		request := ownerOperationRequest(http.MethodPost, "/api/v1/operations", body, nil, nil)
		request.Header.Set("Idempotency-Key", "create-key")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("strict body = %d %s", response.Code, response.Body.String())
		}
	}
	if authCalls != 0 || serviceCalls != 0 {
		t.Fatalf("invalid body reached auth=%d service=%d", authCalls, serviceCalls)
	}
}

func TestOwnerOperationCreateAcceptsOnlyExplicitCaskUpgradePolicy(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	created := make([]OwnerOperationCreate, 0, 1)
	service := ownerOperationServiceStub{
		create: func(_ context.Context, _ auth.Session, input OwnerOperationCreate) (OwnerOperationDetail, error) {
			created = append(created, input)
			return ownerOperationDetailFixture(), nil
		},
		list: func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error) {
			return OwnerOperationList{}, nil
		},
		read: func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, nil
		},
		cancel: func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, nil
		},
	}
	router := ownerOperationTestRouter(t, OwnerOperationRoutesConfig{Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }), Service: service, ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: 1 << 20})
	endpointID := "33333333-3333-4333-8333-333333333333"
	for _, test := range []struct {
		name, body string
		want       int
	}{
		{name: "cask upgrade has explicit policy", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-upgrade","target":{"kind":"cask","identity":"homebrew/cask/example"},"caskUpgradePolicy":"include-self-updating"},"targetEndpointIds":["` + endpointID + `"]}`, want: http.StatusCreated},
		{name: "cask upgrade lacks policy", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-upgrade","target":{"kind":"cask","identity":"homebrew/cask/example"}},"targetEndpointIds":["` + endpointID + `"]}`, want: http.StatusBadRequest},
		{name: "formula carries no cask policy", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-upgrade","target":{"kind":"formula","identity":"homebrew/core/tree"},"caskUpgradePolicy":"skip-self-updating"},"targetEndpointIds":["` + endpointID + `"]}`, want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := ownerOperationRequest(http.MethodPost, "/api/v1/operations", test.body, sessionToken, csrfToken)
			request.Header.Set("Idempotency-Key", "cask-upgrade-policy-key")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("create = %d, want %d: %s", response.Code, test.want, response.Body.String())
			}
		})
	}
	if len(created) != 1 {
		t.Fatalf("accepted creates = %d, want 1", len(created))
	}
	if created[0].CaskUpgradePolicy == nil || *created[0].CaskUpgradePolicy != protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating {
		t.Fatalf("accepted cask policy = %#v", created[0].CaskUpgradePolicy)
	}
}

func TestOwnerOperationDigestsPreserveNilPolicyBytesAndBindExplicitPolicy(t *testing.T) {
	t.Parallel()
	target := OwnerOperationPackage{Kind: "formula", Identity: "homebrew/core/tree"}
	endpointIDs := []string{"33333333-3333-4333-8333-333333333333"}
	_, got := ownerOperationDigests("create", "legacy-key", "homebrew-upgrade", target, nil, endpointIDs, nil, "")
	var legacy bytes.Buffer
	legacy.WriteString("brewmdm.owner-operation.create/v1\x00")
	legacy.WriteString("homebrew-upgrade")
	legacy.WriteByte(0)
	legacy.WriteString(target.Kind)
	legacy.WriteByte(0)
	legacy.WriteString(target.Identity)
	legacy.WriteByte(0)
	for _, endpointID := range endpointIDs {
		legacy.WriteString(endpointID)
		legacy.WriteByte(0)
	}
	want := sha256.Sum256(legacy.Bytes())
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("nil-policy fingerprint = %x, want legacy %x", got, want)
	}
	include := protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
	skip := protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating
	cask := OwnerOperationPackage{Kind: "cask", Identity: "homebrew/cask/example"}
	_, includeFingerprint := ownerOperationDigests("create", "policy-key", "homebrew-upgrade", cask, &include, endpointIDs, nil, "")
	_, skipFingerprint := ownerOperationDigests("create", "policy-key", "homebrew-upgrade", cask, &skip, endpointIDs, nil, "")
	if bytes.Equal(includeFingerprint, skipFingerprint) {
		t.Fatalf("explicit cask policies share fingerprint %x", includeFingerprint)
	}
}

func TestOwnerOperationIdempotencyConflictAndReadNonEnumeration(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	service := ownerOperationServiceStub{
		create: func(context.Context, auth.Session, OwnerOperationCreate) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, ErrOwnerOperationConflict
		},
		list: func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error) {
			return OwnerOperationList{}, nil
		},
		read: func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, ErrOwnerOperationNotFound
		},
		cancel: func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, nil
		},
	}
	router := ownerOperationTestRouter(t, OwnerOperationRoutesConfig{Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }), Service: service, ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: 1 << 20})
	create := ownerOperationRequest(http.MethodPost, "/api/v1/operations", `{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":"x"}},"targetEndpointIds":["33333333-3333-4333-8333-333333333333"]}`, sessionToken, csrfToken)
	create.Header.Set("Idempotency-Key", "same-key")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, create)
	if response.Code != http.StatusConflict {
		t.Fatalf("create conflict = %d", response.Code)
	}
	read := ownerOperationRequest(http.MethodGet, "/api/v1/operations/44444444-4444-4444-8444-444444444444", "", sessionToken, csrfToken)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, read)
	if response.Code != http.StatusNotFound {
		t.Fatalf("read non-enumeration = %d", response.Code)
	}
}

func TestOwnerOperationReadParsesBoundedTargetQuery(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	const operationID = "44444444-4444-4444-8444-444444444444"
	expected := OwnerOperationTargetListFilter{Search: "33333333", State: "queued", TerminalDisposition: "succeeded", Sort: "endpointId", Direction: "asc", Cursor: "opaque"}
	calls := 0
	service := ownerOperationServiceStub{
		create: func(context.Context, auth.Session, OwnerOperationCreate) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
		list: func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error) {
			return OwnerOperationList{}, errors.New("unexpected")
		},
		read: func(_ context.Context, gotSession auth.Session, gotOperationID string, gotFilter OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
			calls++
			if gotSession != session || gotOperationID != operationID || gotFilter != expected {
				t.Fatalf("read = session=%#v operation=%q filter=%#v", gotSession, gotOperationID, gotFilter)
			}
			return ownerOperationDetailFixture(), nil
		},
		cancel: func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
	}
	router := ownerOperationTestRouter(t, OwnerOperationRoutesConfig{Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }), Service: service, ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 32, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: 1 << 20})
	path := "/api/v1/operations/" + operationID
	request := ownerOperationRequest(http.MethodGet, path+"?search=33333333&state=queued&terminalDisposition=succeeded&sort=endpointId&direction=asc&cursor=opaque", "", sessionToken, csrfToken)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || calls != 1 {
		t.Fatalf("read target query = %d calls=%d body=%s", response.Code, calls, response.Body.String())
	}

	for _, query := range []string{
		"?search=%00",
		"?search=" + strings.Repeat("a", 33),
		"?cursor=" + strings.Repeat("a", 33),
		"?search=first&search=second",
		"?state=unknown",
		"?terminalDisposition=unknown",
		"?sort=endpointId",
	} {
		request := ownerOperationRequest(http.MethodGet, path+query, "", sessionToken, csrfToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid target query %q = %d body=%s", query, response.Code, response.Body.String())
		}
	}
	if calls != 1 {
		t.Fatalf("invalid target query reached service %d times", calls)
	}
}

func TestOwnerOperationCancelRequiresExactEmptyBodyAndIdempotencyKey(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	calls := 0
	service := ownerOperationServiceStub{
		create: func(context.Context, auth.Session, OwnerOperationCreate) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
		list: func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error) {
			return OwnerOperationList{}, errors.New("unexpected")
		},
		read: func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
		cancel: func(_ context.Context, got auth.Session, input OwnerOperationCancel) (OwnerOperationDetail, error) {
			calls++
			if got != session || input.OperationID != "44444444-4444-4444-8444-444444444444" || len(input.IdempotencyDigest) != 32 || len(input.RequestFingerprint) != 32 {
				t.Fatalf("cancel input = %#v session=%#v", input, got)
			}
			detail := ownerOperationDetailFixture()
			detail.State = "cancelled"
			detail.TargetCounts = OwnerOperationTargetCounts{Cancelled: 1}
			disposition := "cancelled"
			detail.Targets[0].State, detail.Targets[0].TerminalDisposition = "cancelled", &disposition
			return detail, nil
		},
	}
	router := ownerOperationTestRouter(t, OwnerOperationRoutesConfig{Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }), Service: service, ExpectedOrigin: ownerOperationTestOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: 1 << 20})
	path := "/api/v1/operations/44444444-4444-4444-8444-444444444444/cancel"
	for _, body := range []string{`{"unexpected":true}`, `{}` + ` {}`} {
		request := ownerOperationRequest(http.MethodPost, path, body, sessionToken, csrfToken)
		request.Header.Set("Idempotency-Key", "cancel-key")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("cancel strict body = %d %s", response.Code, response.Body.String())
		}
	}
	missingKey := ownerOperationRequest(http.MethodPost, path, `{}`, sessionToken, csrfToken)
	missingKeyResponse := httptest.NewRecorder()
	router.ServeHTTP(missingKeyResponse, missingKey)
	if missingKeyResponse.Code != http.StatusBadRequest {
		t.Fatalf("cancel without key = %d", missingKeyResponse.Code)
	}
	request := ownerOperationRequest(http.MethodPost, path, `{}`, sessionToken, csrfToken)
	request.Header.Set("Idempotency-Key", "cancel-key")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || calls != 1 {
		t.Fatalf("cancel = %d calls=%d body=%s", response.Code, calls, response.Body.String())
	}
}

func ownerOperationTestRouter(t *testing.T, config OwnerOperationRoutesConfig) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountOwnerOperationRoutes(router, config); err != nil {
		t.Fatalf("MountOwnerOperationRoutes() error = %v", err)
	}
	return router
}

func ownerOperationRequest(method, path, body string, sessionToken, csrfToken []byte) *http.Request {
	request := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if method == http.MethodPost || method == http.MethodPut {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerOperationTestOrigin)
	}
	if len(sessionToken) != 0 {
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(sessionToken), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrfToken))
	}
	return request
}

func ownerOperationDetailFixture() OwnerOperationDetail {
	creatorUserID := "22222222-2222-4222-8222-222222222222"
	return OwnerOperationDetail{OwnerOperationSummary: OwnerOperationSummary{SchemaVersion: 1, OperationID: "44444444-4444-4444-8444-444444444444", Operation: OwnerOperationCommand{Kind: "homebrew-install", Target: OwnerOperationPackage{Kind: "formula", Identity: "homebrew/core/sl"}}, CreatedAt: 1, Creator: protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: &creatorUserID}, TargetSnapshotDigest: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32)), State: "active", TargetCounts: OwnerOperationTargetCounts{Queued: 1}}, Targets: []OwnerOperationTarget{{EndpointID: "33333333-3333-4333-8333-333333333333", State: "queued", AttemptCount: 0}}}
}
