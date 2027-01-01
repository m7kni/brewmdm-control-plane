package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

type declarationRouteSessions struct {
	err     error
	session auth.Session
}

func (sessions declarationRouteSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return sessions.session, sessions.err
}

type declarationRouteAuthority struct {
	err     error
	syncErr error
	calls   *int
}

func (authority declarationRouteAuthority) AuthorizeMutation(context.Context, auth.Session) error {
	if authority.calls != nil {
		*authority.calls++
	}
	return authority.err
}

func (authority declarationRouteAuthority) AuthorizeSync(context.Context, auth.Session) error {
	if authority.calls != nil {
		*authority.calls++
	}
	if authority.syncErr != nil {
		return authority.syncErr
	}
	return authority.err
}

type declarationRouteMutationSpy struct {
	save, assign, unassign, enable, sync, rename int
	savedRequests                                []declarative.OperatorSaveRequest
	renamed                                      []declarationRenameCall
	renameErr, saveErr                           error
}

func (spy *declarationRouteMutationSpy) Save(_ context.Context, _ auth.Session, request declarative.OperatorSaveRequest, _ string) (declarative.OperatorResult, error) {
	spy.save++
	spy.savedRequests = append(spy.savedRequests, request)
	if spy.saveErr != nil {
		return declarative.OperatorResult{}, spy.saveErr
	}
	return declarative.OperatorResult{Status: http.StatusOK, Body: json.RawMessage(`{"declarationId":"11111111-1111-4111-8111-111111111111","state":"saved"}`)}, nil
}

func TestMDMDeclarationSaveNormalizesOuterBodyAndTargetsForReplay(t *testing.T) {
	t.Parallel()
	spy := &declarationRouteMutationSpy{}
	router := chi.NewRouter()
	if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{
		Sessions:  declarationRouteSessions{session: auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}},
		Authority: declarationRouteAuthority{}, Service: spy, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	payload := base64.StdEncoding.EncodeToString([]byte(`{ "StandardConfigurations": [] }`))
	for _, body := range []string{
		`{"class":"activation","type":"com.apple.activation.simple","identifier":"com.example.route","payload":"` + payload + `","enrolmentIds":["22222222-2222-4222-8222-222222222222","11111111-1111-4111-8111-111111111111"]}`,
		`{ "enrolmentIds": ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"], "payload":"` + payload + `", "identifier":"com.example.route", "type":"com.apple.activation.simple", "class":"activation" }`,
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, declarationRouteRequest("/api/v1/mdm/declarations", body))
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("save status=%d headers=%v body=%s", response.Code, response.Header(), response.Body)
		}
	}
	if len(spy.savedRequests) != 2 || !reflect.DeepEqual(spy.savedRequests[0], spy.savedRequests[1]) || !bytes.Equal(spy.savedRequests[0].Payload, []byte(`{ "StandardConfigurations": [] }`)) {
		t.Fatalf("equivalent outer requests did not preserve identical original payload bytes and normalized targets: %+v", spy.savedRequests)
	}
}

func TestMDMDeclarationSaveRequiresAssetContentForAssetCreates(t *testing.T) {
	t.Parallel()
	spy := &declarationRouteMutationSpy{}
	router := chi.NewRouter()
	if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{Sessions: declarationRouteSessions{session: auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}}, Authority: declarationRouteAuthority{}, Service: spy, ExpectedOrigin: "https://control.example.test"}); err != nil {
		t.Fatal(err)
	}
	payload := base64.StdEncoding.EncodeToString([]byte(`{"Authentication":{"Type":"MDM"}}`))
	asset := base64.StdEncoding.EncodeToString([]byte("asset"))
	for _, test := range []struct {
		name, body string
		wantCalls  int
	}{
		{name: "missing asset", body: `{"class":"asset","type":"com.apple.asset.data","identifier":"com.example.asset","payload":"` + payload + `","enrolmentIds":["22222222-2222-4222-8222-222222222222"]}`},
		{name: "asset create", body: `{"class":"asset","type":"com.apple.asset.data","identifier":"com.example.asset","payload":"` + payload + `","enrolmentIds":["22222222-2222-4222-8222-222222222222"],"asset":{"contentType":"text/plain","contentBase64":"` + asset + `"}}`, wantCalls: 1},
		{name: "inline identity create without an asset", body: `{"class":"asset","type":"com.apple.asset.useridentity","identifier":"com.example.identity","payload":"` + payload + `","enrolmentIds":["22222222-2222-4222-8222-222222222222"]}`, wantCalls: 1},
		{name: "inline identity create with an asset", body: `{"class":"asset","type":"com.apple.asset.useridentity","identifier":"com.example.identity","payload":"` + payload + `","enrolmentIds":["22222222-2222-4222-8222-222222222222"],"asset":{"contentType":"text/plain","contentBase64":"` + asset + `"}}`},
		{name: "asset replacement on a revision", body: `{"declarationId":"11111111-1111-4111-8111-111111111111","class":"asset","type":"com.apple.asset.data","identifier":"com.example.asset","payload":"` + payload + `","enrolmentIds":[],"asset":{"contentType":"text/plain","contentBase64":"` + asset + `"}}`, wantCalls: 1},
		{name: "asset on a revision of an inline identity", body: `{"declarationId":"11111111-1111-4111-8111-111111111111","class":"asset","type":"com.apple.asset.useridentity","identifier":"com.example.identity","payload":"` + payload + `","enrolmentIds":[],"asset":{"contentType":"text/plain","contentBase64":"` + asset + `"}}`},
		{name: "asset on a revision of a configuration", body: `{"declarationId":"11111111-1111-4111-8111-111111111111","class":"configuration","type":"com.apple.configuration.passcode.settings","identifier":"com.example.configuration","payload":"` + payload + `","enrolmentIds":[],"asset":{"contentType":"text/plain","contentBase64":"` + asset + `"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, declarationRouteRequest("/api/v1/mdm/declarations", test.body))
			if response.Code != map[bool]int{true: http.StatusOK, false: http.StatusBadRequest}[test.wantCalls == 1] || spy.save != test.wantCalls {
				t.Fatalf("status=%d calls=%d, want calls=%d", response.Code, spy.save, test.wantCalls)
			}
			spy.save = 0
			spy.savedRequests = nil
		})
	}
}
func (spy *declarationRouteMutationSpy) Assign(context.Context, auth.Session, string, string, string) (declarative.OperatorResult, error) {
	spy.assign++
	return declarative.OperatorResult{Status: http.StatusOK, Body: json.RawMessage(`{"declarationId":"11111111-1111-4111-8111-111111111111","enrolmentId":"22222222-2222-4222-8222-222222222222","state":"assigned"}`)}, nil
}
func (spy *declarationRouteMutationSpy) Unassign(context.Context, auth.Session, string, string, string) (declarative.OperatorResult, error) {
	spy.unassign++
	return declarative.OperatorResult{Status: http.StatusOK, Body: json.RawMessage(`{"declarationId":"11111111-1111-4111-8111-111111111111","enrolmentId":"22222222-2222-4222-8222-222222222222","state":"unassigned"}`)}, nil
}
func (spy *declarationRouteMutationSpy) Enable(context.Context, auth.Session, string, string) (declarative.OperatorResult, error) {
	spy.enable++
	return declarative.OperatorResult{Status: http.StatusAccepted, Body: json.RawMessage(`{"enrolmentId":"22222222-2222-4222-8222-222222222222","commandUuid":"33333333-3333-4333-8333-333333333333","requestedAt":"2026-09-14T12:34:56Z","declarationsToken":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","state":"queued","newlyEnabled":true,"irreversible":true,"warning":"Declarative device management cannot be turned off on this channel; it can only be emptied."}`)}, nil
}

func (spy *declarationRouteMutationSpy) Sync(context.Context, auth.Session, string, string) (declarative.OperatorResult, error) {
	spy.sync++
	return declarative.OperatorResult{Status: http.StatusAccepted, Body: json.RawMessage(`{"enrolmentId":"22222222-2222-4222-8222-222222222222","commandUuid":"33333333-3333-4333-8333-333333333333","requestedAt":"2026-09-14T12:34:56Z","declarationsToken":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","state":"queued"}`)}, nil
}

func TestMDMDeclarationRoutesRejectUnauthorizedBeforeMutation(t *testing.T) {
	t.Parallel()
	validSession := auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}
	paths := []struct {
		name, path, body string
		calls            func(*declarationRouteMutationSpy) int
		status           int
	}{
		{
			name: "save", path: "/api/v1/mdm/declarations",
			body:  `{"class":"activation","type":"com.apple.activation.simple","identifier":"com.example.route","payload":"` + base64.StdEncoding.EncodeToString([]byte(`{"StandardConfigurations":[]}`)) + `","enrolmentIds":["22222222-2222-4222-8222-222222222222"]}`,
			calls: func(spy *declarationRouteMutationSpy) int { return spy.save }, status: http.StatusOK,
		},
		{
			name: "assign", path: "/api/v1/mdm/declarations/assignments",
			body:  `{"declarationId":"11111111-1111-4111-8111-111111111111","enrolmentId":"22222222-2222-4222-8222-222222222222"}`,
			calls: func(spy *declarationRouteMutationSpy) int { return spy.assign }, status: http.StatusOK,
		},
		{
			name: "unassign", path: "/api/v1/mdm/declarations/unassignments",
			body:  `{"declarationId":"11111111-1111-4111-8111-111111111111","enrolmentId":"22222222-2222-4222-8222-222222222222"}`,
			calls: func(spy *declarationRouteMutationSpy) int { return spy.unassign }, status: http.StatusOK,
		},
		{
			name: "enable", path: "/api/v1/mdm/enrolments/22222222-2222-4222-8222-222222222222/declarative-management",
			body:  `{"acknowledgeIrreversible":true}`,
			calls: func(spy *declarationRouteMutationSpy) int { return spy.enable }, status: http.StatusAccepted,
		},
		{
			name: "sync", path: "/api/v1/mdm/enrolments/22222222-2222-4222-8222-222222222222/declarative-management/sync",
			body:  `{}`,
			calls: func(spy *declarationRouteMutationSpy) int { return spy.sync }, status: http.StatusAccepted,
		},
	}
	for _, path := range paths {
		path := path
		t.Run(path.name, func(t *testing.T) {
			for _, test := range []struct {
				name       string
				sessions   declarationRouteSessions
				authority  declarationRouteAuthority
				wantStatus int
				wantCalls  int
				noCSRF     bool
			}{
				{name: "missing session", sessions: declarationRouteSessions{err: auth.ErrSessionUnavailable}, authority: declarationRouteAuthority{}, wantStatus: http.StatusUnauthorized},
				{name: "missing CSRF", sessions: declarationRouteSessions{session: validSession}, authority: declarationRouteAuthority{}, wantStatus: http.StatusUnauthorized, noCSRF: true},
				{name: "wrong capability", sessions: declarationRouteSessions{session: validSession}, authority: declarationRouteAuthority{err: declarative.ErrOperatorForbidden}, wantStatus: http.StatusForbidden},
				{name: "stale authority", sessions: declarationRouteSessions{session: validSession}, authority: declarationRouteAuthority{err: declarative.ErrOperatorForbidden}, wantStatus: http.StatusForbidden},
				{name: "valid control", sessions: declarationRouteSessions{session: validSession}, authority: declarationRouteAuthority{}, wantStatus: path.status, wantCalls: 1},
			} {
				t.Run(test.name, func(t *testing.T) {
					spy := &declarationRouteMutationSpy{}
					authorityCalls := 0
					test.authority.calls = &authorityCalls
					router := chi.NewRouter()
					if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{Sessions: test.sessions, Authority: test.authority, Service: spy, ExpectedOrigin: "https://control.example.test"}); err != nil {
						t.Fatal(err)
					}
					req := declarationRouteRequest(path.path, path.body)
					if test.noCSRF {
						req.Header.Del("X-CSRF-Token")
					}
					response := httptest.NewRecorder()
					router.ServeHTTP(response, req)
					if response.Code != test.wantStatus {
						t.Fatalf("status=%d body=%s, want %d", response.Code, response.Body, test.wantStatus)
					}
					if got := path.calls(spy); got != test.wantCalls {
						t.Fatalf("mutation calls=%d, want %d", got, test.wantCalls)
					}
					if test.wantStatus == http.StatusUnauthorized && authorityCalls != 0 {
						t.Fatalf("unauthenticated request invoked authority %d times", authorityCalls)
					}
				})
			}
		})
	}
}

func declarationRouteRequest(path, body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "https://control.example.test"+path, bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://control.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "declaration-route-key")
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", csrf)
	return request
}

func TestMDMDeclarationEnableRejectsMalformedBodyOnce(t *testing.T) {
	t.Parallel()
	spy := &declarationRouteMutationSpy{}
	router := chi.NewRouter()
	if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{Sessions: declarationRouteSessions{}, Authority: declarationRouteAuthority{}, Service: spy, ExpectedOrigin: "https://control.example.test"}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, declarationRouteRequest("/api/v1/mdm/enrolments/22222222-2222-4222-8222-222222222222/declarative-management", `{"acknowledgeIrreversible":true,"unexpected":true}`))
	if response.Code != http.StatusBadRequest || !json.Valid(response.Body.Bytes()) || spy.enable != 0 {
		t.Fatalf("malformed enable status=%d body=%s calls=%d, want one JSON error and no mutation", response.Code, response.Body, spy.enable)
	}
}

func TestMDMDeclarationSyncUsesEmptySchemaAndSyncAuthority(t *testing.T) {
	t.Parallel()
	validSession := auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}
	for _, test := range []struct {
		name        string
		body        string
		enrolmentID string
		forceQuery  bool
		want        int
		wantCalls   int
	}{
		{name: "empty object", body: `{}`, want: http.StatusAccepted, wantCalls: 1},
		{name: "whitespace around object", body: " \n{}\t", want: http.StatusAccepted, wantCalls: 1},
		{name: "extra key", body: `{"unexpected":true}`, want: http.StatusBadRequest},
		{name: "trailing JSON", body: `{} {}`, want: http.StatusBadRequest},
		{name: "forced empty query", body: `{}`, forceQuery: true, want: http.StatusBadRequest},
		{name: "nil enrolment ID", body: `{}`, enrolmentID: "00000000-0000-0000-0000-000000000000", want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			spy := &declarationRouteMutationSpy{}
			authorityCalls := 0
			router := chi.NewRouter()
			if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{
				Sessions: declarationRouteSessions{session: validSession}, Authority: declarationRouteAuthority{calls: &authorityCalls}, Service: spy, ExpectedOrigin: "https://control.example.test",
			}); err != nil {
				t.Fatal(err)
			}
			enrolmentID := test.enrolmentID
			if enrolmentID == "" {
				enrolmentID = "22222222-2222-4222-8222-222222222222"
			}
			request := declarationRouteRequest("/api/v1/mdm/enrolments/"+enrolmentID+"/declarative-management/sync", test.body)
			if test.forceQuery {
				request.URL.ForceQuery = true
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.want || spy.sync != test.wantCalls || (test.want != http.StatusAccepted && authorityCalls != 0) {
				t.Fatalf("status=%d body=%s sync=%d authority=%d, want status=%d calls=%d", response.Code, response.Body, spy.sync, authorityCalls, test.want, test.wantCalls)
			}
		})
	}

	spy := &declarationRouteMutationSpy{}
	router := chi.NewRouter()
	if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{
		Sessions: declarationRouteSessions{session: validSession}, Authority: declarationRouteAuthority{syncErr: declarative.ErrOperatorForbidden}, Service: spy, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, declarationRouteRequest("/api/v1/mdm/enrolments/22222222-2222-4222-8222-222222222222/declarative-management/sync", `{}`))
	if response.Code != http.StatusForbidden || spy.sync != 0 {
		t.Fatalf("sync authority refusal status=%d body=%s calls=%d, want 403 and no service call", response.Code, response.Body, spy.sync)
	}
}

func TestDeclarationRestoreAcceptsOnlyReferences(t *testing.T) {
	spy := &declarationRouteMutationSpy{}
	router := renameRouter(t, spy, declarationRouteAuthority{})
	const body = `{"declarationId":"11111111-1111-4111-8111-111111111111","restoreRevisionId":"22222222-2222-4222-8222-222222222222","expectedRevisionId":"33333333-3333-4333-8333-333333333333","expectedEnrolmentIds":["44444444-4444-4444-8444-444444444444"]}`
	empty := strings.Replace(body, `["44444444-4444-4444-8444-444444444444"]`, "[]", 1)
	for _, row := range []struct {
		raw  string
		code int
	}{{body, 200}, {empty, 200}, {strings.Replace(empty, "[]", "null", 1), 400}, {body[:len(body)-1] + `,"payload":"e30="}`, 400}, {body[:len(body)-1] + `,"enrolmentIds":[]}`, 400}} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, declarationRouteRequest("/api/v1/mdm/declarations", row.raw))
		if w.Code != row.code {
			t.Fatalf("status %d want %d", w.Code, row.code)
		}
	}
	if spy.save != 2 || spy.savedRequests[0].Restore == nil || len(spy.savedRequests[0].Restore.Targets) != 1 || len(spy.savedRequests[0].Payload) > 0 {
		t.Fatal("invalid restore was forwarded")
	}
	if restore := spy.savedRequests[1].Restore; restore == nil || restore.Targets == nil || len(restore.Targets) != 0 {
		t.Fatal("an explicitly empty impact must remain empty at the service boundary")
	}
}
