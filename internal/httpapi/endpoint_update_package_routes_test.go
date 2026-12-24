package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

const endpointUpdatePackageTestOrigin = "https://control.example.test"

type endpointUpdatePackageSessionFunc func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)

func (fn endpointUpdatePackageSessionFunc) AuthorizeSession(ctx context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (auth.Session, error) {
	return fn(ctx, sessionToken, csrfToken, scope)
}

type endpointUpdatePackageAuthorityFunc func(context.Context, endpoint.SessionTokenDigest) (string, error)

func (fn endpointUpdatePackageAuthorityFunc) Authorize(ctx context.Context, digest endpoint.SessionTokenDigest) (string, error) {
	return fn(ctx, digest)
}

type endpointUpdatePackageServiceStub struct {
	store func(context.Context, auth.Session, string, io.Reader) error
	open  func(context.Context, endpoint.SessionTokenDigest, string) (update.PackageDownload, error)
}

func (stub endpointUpdatePackageServiceStub) StorePackage(ctx context.Context, session auth.Session, manifestID string, body io.Reader) error {
	if stub.store == nil {
		return errors.New("unexpected StorePackage")
	}
	return stub.store(ctx, session, manifestID, body)
}

func (stub endpointUpdatePackageServiceStub) OpenPackage(ctx context.Context, digest endpoint.SessionTokenDigest, manifestID string) (update.PackageDownload, error) {
	if stub.open == nil {
		return update.PackageDownload{}, errors.New("unexpected OpenPackage")
	}
	return stub.open(ctx, digest, manifestID)
}

func TestEndpointUpdatePackageRoutesOwnerUploadAuthorizesBeforePassingTheRawStream(t *testing.T) {
	t.Parallel()
	const manifestID = "33333333-3333-4333-8333-333333333333"
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	var requestBody io.ReadCloser
	order := make([]string, 0, 2)
	router := endpointUpdatePackageTestRouter(t, EndpointUpdatePackageRoutesConfig{
		Sessions: endpointUpdatePackageSessionFunc(func(_ context.Context, _, _ []byte, scope authz.SessionScope) (auth.Session, error) {
			order = append(order, "session")
			if scope != auth.GeneralSession {
				t.Fatalf("scope=%q", scope)
			}
			return session, nil
		}),
		Authority: endpointUpdatePackageAuthorityFunc(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
			return "", errors.New("agent authority must not be called")
		}),
		Service: endpointUpdatePackageServiceStub{store: func(_ context.Context, got auth.Session, gotManifestID string, body io.Reader) error {
			order = append(order, "store")
			if got != session || gotManifestID != manifestID || body != requestBody {
				t.Fatalf("session=%#v manifest=%q body-is-request=%t", got, gotManifestID, body == requestBody)
			}
			payload, err := io.ReadAll(body)
			if err != nil || string(payload) != "package-bytes" {
				t.Fatalf("payload=%q err=%v", payload, err)
			}
			return nil
		}},
		ExpectedOrigin: endpointUpdatePackageTestOrigin,
	})
	request := endpointUpdatePackageOwnerRequest(http.MethodPut, "/api/v1/endpoint-update/packages/"+manifestID, bytes.NewBufferString("package-bytes"))
	requestBody = request.Body
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" || len(order) != 2 || order[0] != "session" || order[1] != "store" {
		t.Fatalf("response=%d headers=%v body=%q order=%v", response.Code, response.Header(), response.Body.String(), order)
	}
}

func TestEndpointUpdatePackageRoutesAgentDownloadAuthorizesThenStreamsExactLength(t *testing.T) {
	t.Parallel()
	const manifestID = "33333333-3333-4333-8333-333333333333"
	token := bytes.Repeat([]byte{0x44}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	wantDigest := sha256.Sum256(token)
	body := &endpointUpdatePackageReadCloser{Reader: bytes.NewBufferString("package-bytes")}
	order := make([]string, 0, 2)
	router := endpointUpdatePackageTestRouter(t, EndpointUpdatePackageRoutesConfig{
		Sessions: endpointUpdatePackageSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{}, errors.New("browser authority must not be called")
		}),
		Authority: endpointUpdatePackageAuthorityFunc(func(_ context.Context, digest endpoint.SessionTokenDigest) (string, error) {
			order = append(order, "authority")
			if !bytes.Equal(digest, wantDigest[:]) {
				t.Fatalf("digest=%x want=%x", digest, wantDigest)
			}
			return "11111111-1111-4111-8111-111111111111", nil
		}),
		Service: endpointUpdatePackageServiceStub{open: func(_ context.Context, digest endpoint.SessionTokenDigest, gotManifestID string) (update.PackageDownload, error) {
			order = append(order, "open")
			if !bytes.Equal(digest, wantDigest[:]) || gotManifestID != manifestID {
				t.Fatalf("digest=%x manifest=%q", digest, gotManifestID)
			}
			return update.PackageDownload{Body: body, Size: int64(len("package-bytes"))}, nil
		}},
		ExpectedOrigin: endpointUpdatePackageTestOrigin,
	})
	request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-update/packages/"+manifestID, nil)
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "package-bytes" || response.Header().Get("Content-Type") != "application/octet-stream" || response.Header().Get("Content-Length") != "13" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Encoding") != "" || response.Header().Get("Location") != "" || response.Header().Get("Accept-Ranges") != "" || !body.closed || len(order) != 2 || order[0] != "authority" || order[1] != "open" {
		t.Fatalf("response=%d headers=%v body=%q closed=%t order=%v", response.Code, response.Header(), response.Body.String(), body.closed, order)
	}
}

func TestEndpointUpdatePackageRoutesRejectInvalidRequestsBeforeAuthority(t *testing.T) {
	t.Parallel()
	const manifestID = "33333333-3333-4333-8333-333333333333"
	for _, test := range []struct {
		name   string
		method string
		path   string
		owner  bool
		mutate func(*http.Request)
		status int
	}{
		{name: "owner query", method: http.MethodPut, path: "/api/v1/endpoint-update/packages/" + manifestID + "?unexpected=1", owner: true, status: http.StatusBadRequest},
		{name: "owner content encoding", method: http.MethodPut, path: "/api/v1/endpoint-update/packages/" + manifestID, owner: true, mutate: func(r *http.Request) { r.Header.Set("Content-Encoding", "br") }, status: http.StatusBadRequest},
		{name: "owner idempotency", method: http.MethodPut, path: "/api/v1/endpoint-update/packages/" + manifestID, owner: true, mutate: func(r *http.Request) { r.Header.Set("Idempotency-Key", "no") }, status: http.StatusBadRequest},
		{name: "owner range", method: http.MethodPut, path: "/api/v1/endpoint-update/packages/" + manifestID, owner: true, mutate: func(r *http.Request) { r.Header.Set("Range", "bytes=0-1") }, status: http.StatusBadRequest},
		{name: "owner wrong media type", method: http.MethodPut, path: "/api/v1/endpoint-update/packages/" + manifestID, owner: true, mutate: func(r *http.Request) { r.Header.Set("Content-Type", "application/octet-stream; charset=binary") }, status: http.StatusBadRequest},
		{name: "owner invalid manifest", method: http.MethodPut, path: "/api/v1/endpoint-update/packages/not-a-uuid", owner: true, status: http.StatusBadRequest},
		{name: "agent query", method: http.MethodGet, path: "/agent/v1/endpoint-update/packages/" + manifestID + "?unexpected=1", status: http.StatusBadRequest},
		{name: "agent content type", method: http.MethodGet, path: "/agent/v1/endpoint-update/packages/" + manifestID, mutate: func(r *http.Request) { r.Header.Set("Content-Type", "application/octet-stream") }, status: http.StatusBadRequest},
		{name: "agent content encoding", method: http.MethodGet, path: "/agent/v1/endpoint-update/packages/" + manifestID, mutate: func(r *http.Request) { r.Header.Set("Content-Encoding", "br") }, status: http.StatusBadRequest},
		{name: "agent idempotency", method: http.MethodGet, path: "/agent/v1/endpoint-update/packages/" + manifestID, mutate: func(r *http.Request) { r.Header.Set("Idempotency-Key", "no") }, status: http.StatusBadRequest},
		{name: "agent range", method: http.MethodGet, path: "/agent/v1/endpoint-update/packages/" + manifestID, mutate: func(r *http.Request) { r.Header.Set("Range", "bytes=0-1") }, status: http.StatusBadRequest},
		{name: "agent invalid manifest", method: http.MethodGet, path: "/agent/v1/endpoint-update/packages/not-a-uuid", status: http.StatusBadRequest},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			router := endpointUpdatePackageTestRouter(t, EndpointUpdatePackageRoutesConfig{
				Sessions: endpointUpdatePackageSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					calls++
					return auth.Session{}, nil
				}),
				Authority: endpointUpdatePackageAuthorityFunc(func(context.Context, endpoint.SessionTokenDigest) (string, error) { calls++; return "", nil }),
				Service:   endpointUpdatePackageServiceStub{}, ExpectedOrigin: endpointUpdatePackageTestOrigin,
			})
			var request *http.Request
			if test.owner {
				request = endpointUpdatePackageOwnerRequest(test.method, test.path, bytes.NewBufferString("package-bytes"))
			} else {
				request = httptest.NewRequest(test.method, test.path, nil)
			}
			if test.mutate != nil {
				test.mutate(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.status || response.Header().Get("Cache-Control") != "no-store" || calls != 0 {
				t.Fatalf("response=%d headers=%v body=%q authority-calls=%d", response.Code, response.Header(), response.Body.String(), calls)
			}
			assertPublicFailure(t, response, test.status, "invalid-request")
		})
	}
}

func TestEndpointUpdatePackageRoutesMapAuthorityAndServiceFailuresClosed(t *testing.T) {
	t.Parallel()
	const manifestID = "33333333-3333-4333-8333-333333333333"
	for _, test := range []struct {
		name       string
		authority  error
		serviceErr error
		status     int
		public     string
		opens      int
	}{
		{name: "invalid bearer", status: http.StatusUnauthorized, public: "unauthorized"},
		{name: "unauthorized authority", authority: ErrAgentSessionUnauthorized, status: http.StatusUnauthorized, public: "unauthorized"},
		{name: "unavailable authority", authority: errors.New("database detail"), status: http.StatusServiceUnavailable, public: "unavailable"},
		{name: "unauthorized service", serviceErr: update.ErrUnauthorized, status: http.StatusUnauthorized, public: "unauthorized", opens: 1},
		{name: "forbidden package", serviceErr: update.ErrForbidden, status: http.StatusForbidden, public: "forbidden", opens: 1},
		{name: "unavailable service", serviceErr: errors.New("storage detail"), status: http.StatusServiceUnavailable, public: "unavailable", opens: 1},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			opens := 0
			router := endpointUpdatePackageTestRouter(t, EndpointUpdatePackageRoutesConfig{
				Sessions: endpointUpdatePackageSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					return auth.Session{}, errors.New("unused")
				}),
				Authority: endpointUpdatePackageAuthorityFunc(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
					return "11111111-1111-4111-8111-111111111111", test.authority
				}),
				Service: endpointUpdatePackageServiceStub{open: func(context.Context, endpoint.SessionTokenDigest, string) (update.PackageDownload, error) {
					opens++
					return update.PackageDownload{}, test.serviceErr
				}}, ExpectedOrigin: endpointUpdatePackageTestOrigin,
			})
			request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-update/packages/"+manifestID, nil)
			if test.name != "invalid bearer" {
				request.Header.Set("Authorization", endpointUpdatePackageBearer())
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.status || response.Header().Get("Cache-Control") != "no-store" || opens != test.opens {
				t.Fatalf("response=%d headers=%v body=%q opens=%d", response.Code, response.Header(), response.Body.String(), opens)
			}
			assertPublicFailure(t, response, test.status, test.public)
		})
	}
}

func TestEndpointUpdatePackageRoutesAgentChecksBodyOnlyAfterAuthority(t *testing.T) {
	t.Parallel()
	const path = "/agent/v1/endpoint-update/packages/33333333-3333-4333-8333-333333333333"
	for _, test := range []struct {
		name       string
		authority  error
		wantStatus int
		wantOpen   int
		wantRead   bool
	}{
		{name: "failed authority does not consume body", authority: ErrAgentSessionUnauthorized, wantStatus: http.StatusUnauthorized},
		{name: "authorized request with a body is rejected", wantStatus: http.StatusBadRequest, wantRead: true},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			body := &endpointUpdatePackageReadTrap{}
			opens := 0
			router := endpointUpdatePackageTestRouter(t, EndpointUpdatePackageRoutesConfig{
				Sessions: endpointUpdatePackageSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					return auth.Session{}, errors.New("unused")
				}),
				Authority: endpointUpdatePackageAuthorityFunc(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
					return "11111111-1111-4111-8111-111111111111", test.authority
				}),
				Service: endpointUpdatePackageServiceStub{open: func(context.Context, endpoint.SessionTokenDigest, string) (update.PackageDownload, error) {
					opens++
					return update.PackageDownload{}, errors.New("unexpected OpenPackage")
				}}, ExpectedOrigin: endpointUpdatePackageTestOrigin,
			})
			request := httptest.NewRequest(http.MethodGet, path, body)
			request.Header.Set("Authorization", endpointUpdatePackageBearer())
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.wantStatus || body.read != test.wantRead || opens != test.wantOpen {
				t.Fatalf("response=%d body-read=%t opens=%d", response.Code, body.read, opens)
			}
		})
	}
}

func TestEndpointUpdatePackageRoutesAbortBrokenPackageStreams(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		body string
		size int64
	}{
		{name: "short", body: "short", size: 6},
		{name: "extra", body: "extra!", size: 5},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			router := endpointUpdatePackageTestRouter(t, EndpointUpdatePackageRoutesConfig{
				Sessions: endpointUpdatePackageSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					return auth.Session{}, errors.New("unused")
				}),
				Authority: endpointUpdatePackageAuthorityFunc(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
					return "11111111-1111-4111-8111-111111111111", nil
				}),
				Service: endpointUpdatePackageServiceStub{open: func(context.Context, endpoint.SessionTokenDigest, string) (update.PackageDownload, error) {
					return update.PackageDownload{Body: io.NopCloser(bytes.NewBufferString(test.body)), Size: test.size}, nil
				}}, ExpectedOrigin: endpointUpdatePackageTestOrigin,
			})
			request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-update/packages/33333333-3333-4333-8333-333333333333", nil)
			request.Header.Set("Authorization", endpointUpdatePackageBearer())
			response := httptest.NewRecorder()
			defer func() {
				got, ok := recover().(error)
				if !ok || !errors.Is(got, http.ErrAbortHandler) {
					t.Fatalf("panic=%#v, want http.ErrAbortHandler; response=%d headers=%v body=%q", got, response.Code, response.Header(), response.Body.String())
				}
			}()
			router.ServeHTTP(response, request)
			t.Fatal("broken download completed")
		})
	}
}

func endpointUpdatePackageTestRouter(t *testing.T, config EndpointUpdatePackageRoutesConfig) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountEndpointUpdatePackageRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	return router
}

func endpointUpdatePackageOwnerRequest(method, path string, body io.Reader) *http.Request {
	request := httptest.NewRequest(method, path, body)
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- paired CSRF cookie must remain browser-readable.
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Origin", endpointUpdatePackageTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Content-Type", "application/octet-stream")
	return request
}

func endpointUpdatePackageBearer() string {
	return "Bearer " + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes)))
}

type endpointUpdatePackageReadCloser struct {
	io.Reader
	closed bool
}

func (reader *endpointUpdatePackageReadCloser) Close() error {
	reader.closed = true
	return nil
}

type endpointUpdatePackageReadTrap struct{ read bool }

func (reader *endpointUpdatePackageReadTrap) Read(target []byte) (int, error) {
	reader.read = true
	if len(target) == 0 {
		return 0, nil
	}
	target[0] = 1
	return 1, nil
}
