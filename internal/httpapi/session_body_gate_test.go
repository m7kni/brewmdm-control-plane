package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type gateSessions struct {
	err   error // what the store answers instead of refusing
	valid bool
	calls int
}

func (sessions *gateSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	sessions.calls++
	if sessions.err != nil {
		return auth.Session{}, sessions.err
	}
	if !sessions.valid {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	return auth.Session{
		ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession,
	}, nil
}

type countedBody struct {
	io.Reader
	reads int
}

func (body *countedBody) Read(buffer []byte) (int, error) {
	body.reads++
	return body.Reader.Read(buffer)
}
func (*countedBody) Close() error { return nil }

func TestSessionBodyGate(t *testing.T) {
	t.Parallel()
	const content = `{"name":"example"}`
	// Reads the body, then asks for the session, as most console handlers do.
	bodyFirst := func(routes ownerEnrollmentRoutes) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			if !exactSingletonHeader(request, "Content-Type", "application/json") {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			raw, err := io.ReadAll(request.Body)
			if err != nil || string(raw) != content {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			if _, ok := routes.authorizeRequest(writer, request); ok {
				writer.WriteHeader(http.StatusNoContent)
			}
		}
	}
	sessionFirst := func(routes ownerEnrollmentRoutes) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			if _, ok := routes.authorizeRequest(writer, request); !ok {
				return
			}
			if raw, err := io.ReadAll(request.Body); err != nil || string(raw) != content {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			writer.WriteHeader(http.StatusNoContent)
		}
	}
	silent := func(ownerEnrollmentRoutes) http.HandlerFunc {
		return func(_ http.ResponseWriter, request *http.Request) { _, _ = io.ReadAll(request.Body) }
	}
	agent := func(ownerEnrollmentRoutes) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			auth.MarkCallerChecked(request.Context(), auth.Session{UserID: "22222222-2222-4222-8222-222222222222"})
			if raw, err := io.ReadAll(request.Body); err != nil || string(raw) != content {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			writer.WriteHeader(http.StatusNoContent)
		}
	}
	for name, test := range map[string]struct {
		handler     func(ownerEnrollmentRoutes) http.HandlerFunc
		kind        routeAuthorityKind
		contentType string
		cookies     bool
		valid       bool
		status      int
		read        bool
		checks      int
	}{
		"nobody signed in":            {handler: bodyFirst, kind: routeCapability, contentType: "application/json", status: http.StatusUnauthorized},
		"ended session":               {handler: bodyFirst, kind: routeStructural, contentType: "application/json", cookies: true, status: http.StatusUnauthorized, checks: 1},
		"wrong header, no session":    {handler: bodyFirst, kind: routeCapability, contentType: "text/plain", status: http.StatusBadRequest},
		"signed in":                   {handler: bodyFirst, kind: routeSession, contentType: "application/json", cookies: true, valid: true, status: http.StatusNoContent, read: true, checks: 1},
		"signed in, session first":    {handler: sessionFirst, kind: routeCapability, contentType: "application/json", cookies: true, valid: true, status: http.StatusNoContent, read: true, checks: 1},
		"handler that answers nobody": {handler: silent, kind: routeCapability, contentType: "application/json", status: http.StatusUnauthorized},
		"admitted agent":              {handler: agent, kind: routeCapability, contentType: "application/json", status: http.StatusNoContent, read: true},
		"device route":                {handler: silent, kind: routeDevice, contentType: "application/json", status: http.StatusOK, read: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sessions := &gateSessions{valid: test.valid}
			body := &countedBody{Reader: strings.NewReader(content)}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/example", body)
			request.ContentLength = int64(len(content))
			request.Header.Set("Content-Type", test.contentType)
			if test.cookies {
				token := base64.RawURLEncoding.EncodeToString(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes))
				csrfBytes := make([]byte, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
				csrfBytes[0] = 1
				csrf := base64.RawURLEncoding.EncodeToString(csrfBytes)
				request.Header.Set("Cookie", "__Host-brewmdm-session="+token+"; __Host-brewmdm-csrf="+csrf)
				request.Header.Set("X-CSRF-Token", csrf)
			}
			request = request.WithContext(withRouteAuthority(request.Context(), routeAuthorityEntry{key: "POST /api/v1/example", kind: test.kind}))
			response := httptest.NewRecorder()
			sessionBodyGate(sessions)(test.handler(ownerEnrollmentRoutes{sessions: sessions})).ServeHTTP(response, request)
			if response.Code != test.status || body.reads > 0 != test.read || sessions.calls != test.checks {
				t.Fatalf("status %d, read %t, %d session checks; want %d, %t, %d", response.Code, body.reads > 0, sessions.calls, test.status, test.read, test.checks)
			}
			if test.status == http.StatusUnauthorized && strings.Count(response.Body.String(), `"error"`) != 1 {
				t.Fatalf("refusal is not one answer: %s", response.Body)
			}
		})
	}
}

// slowBody takes wait to arrive and calls arrived before its last byte is read.
type slowBody struct {
	io.Reader
	wait    time.Duration
	arrived func()
}

func (body *slowBody) Read(buffer []byte) (int, error) {
	if body.wait > 0 {
		time.Sleep(body.wait)
		body.wait = 0
		body.arrived()
	}
	return body.Reader.Read(buffer)
}
func (*slowBody) Close() error { return nil }

// A session that ends while a slow body arrives does not finish the request.
func TestSessionIsCheckedAgainAfterASlowBody(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		wait   time.Duration
		ends   bool
		status int
		checks int
	}{
		"prompt body":              {wait: time.Second, status: http.StatusNoContent, checks: 1},
		"slow body":                {wait: 10 * time.Minute, status: http.StatusNoContent, checks: 2},
		"slow body, session ended": {wait: 10 * time.Minute, ends: true, status: http.StatusUnauthorized, checks: 2},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sessions := &gateSessions{valid: true}
				routes := ownerEnrollmentRoutes{sessions: sessions}
				acted := false
				handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
					if _, err := io.ReadAll(request.Body); err != nil {
						writeFailure(writer, FailureSet{Schema: errInvalidRequest})
						return
					}
					if _, ok := routes.authorizeRequest(writer, request); ok {
						acted = true
						writer.WriteHeader(http.StatusNoContent)
					}
				})
				body := &slowBody{Reader: strings.NewReader(`{}`), wait: test.wait, arrived: func() { sessions.valid = !test.ends }}
				request := httptest.NewRequest(http.MethodPost, "/api/v1/example", body)
				request.ContentLength = 2
				addBrowserSessionCredentials(request, make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes), bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
				request = request.WithContext(withRouteAuthority(request.Context(), routeAuthorityEntry{key: "POST /api/v1/example", kind: routeCapability}))
				response := httptest.NewRecorder()
				sessionBodyGate(sessions)(handler).ServeHTTP(response, request)
				if response.Code != test.status || acted != (test.status == http.StatusNoContent) || sessions.calls != test.checks {
					t.Fatalf("status %d, acted %t, %d session checks; want %d after %d checks", response.Code, acted, sessions.calls, test.status, test.checks)
				}
			})
		})
	}
}

// A signed-in upload keeps the longer deadline it earns behind the gate.
// A session the server could not check is not a sign-out, whether the handler or
// the body gate asks first.
func TestSessionCheckOutageIsNot401(t *testing.T) {
	t.Parallel()
	for name, handler := range map[string]func(ownerEnrollmentRoutes) http.HandlerFunc{
		"handler asks first": func(routes ownerEnrollmentRoutes) http.HandlerFunc {
			return func(writer http.ResponseWriter, request *http.Request) {
				_, _ = routes.authorizeRequest(writer, request)
			}
		},
		"body read first": func(ownerEnrollmentRoutes) http.HandlerFunc {
			return func(writer http.ResponseWriter, request *http.Request) {
				if _, err := io.ReadAll(request.Body); err != nil {
					writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				}
			}
		},
		"body read, nothing written": func(ownerEnrollmentRoutes) http.HandlerFunc {
			return func(_ http.ResponseWriter, request *http.Request) { _, _ = io.ReadAll(request.Body) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			sessions := &gateSessions{err: errors.New("database is unreachable")}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/example", strings.NewReader(`{}`))
			addBrowserSessionCredentials(request, make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes), bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
			request = request.WithContext(withRouteAuthority(request.Context(), routeAuthorityEntry{key: "POST /api/v1/example", kind: routeCapability}))
			response := httptest.NewRecorder()
			sessionBodyGate(sessions)(handler(ownerEnrollmentRoutes{sessions: sessions})).ServeHTTP(response, request)
			if response.Code != http.StatusServiceUnavailable {
				t.Fatalf("status %d, body %s; want 503", response.Code, response.Body.String())
			}
		})
	}
}

func TestCatalogueUploadBodyBehindSessionGate(t *testing.T) {
	t.Parallel()
	inner := &deadlineBody{ReadCloser: io.NopCloser(strings.NewReader("package"))}
	request := httptest.NewRequest(http.MethodPost, "/", nil)
	request.Body = &sessionCheckedBody{ReadCloser: inner, request: request, sessions: &gateSessions{}, admitted: true}
	reader, restore := catalogueUploadBody(request, func() bool { return false })
	defer restore()
	upload, ok := reader.(*catalogueUploadReader)
	if !ok || upload.body != inner {
		t.Fatalf("upload reader is %T", reader)
	}
	request.Body = &sessionCheckedBody{ReadCloser: inner, request: request, sessions: &gateSessions{}}
	if _, err := request.Body.Read(make([]byte, 1)); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("unchecked read: %v", err)
	}
}

// A stranger who declares a large body and stalls is answered at once.
func TestStalledConsoleBodyIsRefusedWithoutASession(t *testing.T) {
	t.Parallel()
	config := oidcOnlyManifestConfig(t)
	config.DeviceGroupScopes = nil
	composed, err := ComposeBodyReadDeadline(composeFullManifestRouter(t, config), DefaultBodyReadLimits())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(composed)
	t.Cleanup(server.Close)
	conn := dialBodyReadServer(t, server)
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "POST /api/v1/endpoint-secrets HTTP/1.1\r\nHost: manifest.example.test\r\nOrigin: https://manifest.example.test\r\n"+
		"Sec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\nContent-Type: application/json\r\nContent-Length: 100000000\r\n\r\n{"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer while the body is withheld: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", response.StatusCode)
	}
}
