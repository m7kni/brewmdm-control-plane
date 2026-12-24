package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

const renameDeclarationID = "11111111-1111-4111-8111-111111111111"

type declarationRenameCall struct{ id, name string }

func (spy *declarationRouteMutationSpy) Rename(_ context.Context, _ auth.Session, declarationID, displayName string) (declarative.OperatorResult, error) {
	spy.rename++
	spy.renamed = append(spy.renamed, declarationRenameCall{declarationID, displayName})
	if spy.renameErr != nil {
		return declarative.OperatorResult{}, spy.renameErr
	}
	return declarative.OperatorResult{Status: http.StatusOK, Body: json.RawMessage(`{"declarationId":"` + declarationID + `","displayName":null}`)}, nil
}

func renameRequest(path, body string, mutate func(*http.Request)) *http.Request {
	request := declarationRouteRequest(path, body)
	request.Method = http.MethodPut
	// An owner update route replaces state and takes no Idempotency-Key.
	request.Header.Del("Idempotency-Key")
	if mutate != nil {
		mutate(request)
	}
	return request
}

func renameRouter(t *testing.T, spy *declarationRouteMutationSpy, authority declarationRouteAuthority) *chi.Mux {
	t.Helper()
	router := chi.NewRouter()
	if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{
		Sessions:  declarationRouteSessions{session: auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}},
		Authority: authority, Service: spy, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	return router
}

// The rename route takes a required displayName: a name of 1..limit bytes sets
// it and the empty string clears it. Leaving the member out is refused, so a
// client that forgets it can never wipe a name.
func TestMDMDeclarationRenameBoundsAndForwardsTheName(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	bound := int(limits.DeclarationDisplayNameUTF8Bytes) // #nosec G115 -- the limits authority rejects values at or above MaxInt32.
	path := "/api/v1/mdm/declarations/" + renameDeclarationID + "/display-name"
	spy := &declarationRouteMutationSpy{}
	router := renameRouter(t, spy, declarationRouteAuthority{})
	body := func(value string) string {
		encoded, _ := json.Marshal(value)
		return `{"displayName":` + string(encoded) + `}`
	}
	for _, test := range []struct {
		name, body, want string
		accepted         bool
	}{
		{name: "one byte", body: body("a"), want: "a", accepted: true},
		{name: "multibyte", body: body("Pässcode – Büro"), want: "Pässcode – Büro", accepted: true},
		{name: "exactly the bound", body: body(strings.Repeat("n", bound)), want: strings.Repeat("n", bound), accepted: true},
		{name: "explicit empty clears", body: body(""), want: "", accepted: true},
		{name: "one byte over", body: body(strings.Repeat("n", bound+1))},
		{name: "multibyte over the bound", body: body(strings.Repeat("é", bound/2+1))},
		{name: "control character", body: body("two\nlines")},
		{name: "delete character", body: body("del\x7f")},
		{name: "c1 control", body: body("next\u0085line")},
		{name: "bidi override", body: body("rtl\u202eoverride")},
		{name: "bidi isolate", body: body("iso\u2066late")},
		{name: "line separator", body: body("two\u2028lines")},
		{name: "paragraph separator", body: body("two\u2029paragraphs")},
		{name: "left-to-right mark", body: body("ltr\u200emark")},
		{name: "right-to-left mark", body: body("rtl\u200fmark")},
		{name: "arabic letter mark", body: body("alm\u061cmark")},
		{name: "zero width space", body: body("zero\u200bwidth")},
		{name: "zero width non-joiner", body: body("zero\u200cwidth")},
		{name: "zero width joiner", body: body("zero\u200dwidth")},
		{name: "word joiner", body: body("word\u2060joiner")},
		{name: "byte order mark", body: body("\ufeffbom")},
		{name: "whitespace only", body: body("   ")},
		{name: "leading whitespace", body: body(" padded")},
		{name: "trailing whitespace", body: body("padded ")},
		{name: "absent keeps the name, so it is refused", body: `{}`},
		{name: "null", body: `{"displayName":null}`},
		{name: "number", body: `{"displayName":7}`},
		{name: "boolean", body: `{"displayName":false}`},
		{name: "unknown member", body: `{"displayName":"a","declarationId":"` + renameDeclarationID + `"}`},
		{name: "duplicate member", body: `{"displayName":"a","displayName":"b"}`},
		{name: "lone surrogate", body: `{"displayName":"\ud800"}`},
		{name: "trailing data", body: `{"displayName":"a"} {}`},
		{name: "array", body: `["a"]`},
		{name: "no body", body: ``},
	} {
		t.Run(test.name, func(t *testing.T) {
			spy.rename, spy.renamed = 0, nil
			response := httptest.NewRecorder()
			router.ServeHTTP(response, renameRequest(path, test.body, nil))
			if test.accepted {
				if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || spy.rename != 1 || spy.renamed[0] != (declarationRenameCall{renameDeclarationID, test.want}) {
					t.Fatalf("status=%d calls=%d renamed=%+v body=%s, want 200 forwarding %q", response.Code, spy.rename, spy.renamed, response.Body, test.want)
				}
				return
			}
			if response.Code != http.StatusBadRequest || spy.rename != 0 {
				t.Fatalf("status=%d calls=%d body=%s, want 400 before the service", response.Code, spy.rename, response.Body)
			}
		})
	}
}

func TestMDMDeclarationRenameIsAnOwnerUpdateRoute(t *testing.T) {
	t.Parallel()
	path := "/api/v1/mdm/declarations/" + renameDeclarationID + "/display-name"
	const valid = `{"displayName":"Front desk Macs"}`
	spy := &declarationRouteMutationSpy{}
	router := renameRouter(t, spy, declarationRouteAuthority{})
	if response := httptest.NewRecorder(); true {
		router.ServeHTTP(response, renameRequest(path, valid, nil))
		if response.Code != http.StatusOK || spy.rename != 1 {
			t.Fatalf("baseline status=%d calls=%d body=%s", response.Code, spy.rename, response.Body)
		}
	}
	for _, test := range []struct {
		name   string
		path   string
		mutate func(*http.Request)
		status int
	}{
		{name: "Idempotency-Key is rejected", mutate: func(r *http.Request) { r.Header.Set("Idempotency-Key", "declaration-route-key") }, status: http.StatusBadRequest},
		{name: "two Idempotency-Key values", mutate: func(r *http.Request) {
			r.Header.Add("Idempotency-Key", "declaration-route-key")
			r.Header.Add("Idempotency-Key", "declaration-route-key")
		}, status: http.StatusBadRequest},
		{name: "missing CSRF header", mutate: func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, status: http.StatusUnauthorized},
		{name: "wrong CSRF header", mutate: func(r *http.Request) { r.Header.Set("X-CSRF-Token", "not-the-cookie") }, status: http.StatusUnauthorized},
		{name: "wrong content type", mutate: func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, status: http.StatusBadRequest},
		{name: "foreign origin", mutate: func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.test") }, status: http.StatusBadRequest},
		{name: "cross-site fetch", mutate: func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, status: http.StatusBadRequest},
		{name: "content encoding", mutate: func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, status: http.StatusBadRequest},
		{name: "query string", path: path + "?x=1", status: http.StatusBadRequest},
		{name: "bare question mark", path: path + "?", status: http.StatusBadRequest},
		{name: "not a uuid", path: "/api/v1/mdm/declarations/not-a-uuid/display-name", status: http.StatusBadRequest},
		{name: "zero uuid", path: "/api/v1/mdm/declarations/00000000-0000-0000-0000-000000000000/display-name", status: http.StatusBadRequest},
		{name: "upper-case uuid", path: "/api/v1/mdm/declarations/AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA/display-name", status: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			spy.rename, spy.renamed = 0, nil
			target := test.path
			if target == "" {
				target = path
			}
			request := renameRequest(target, valid, test.mutate)
			if strings.HasSuffix(target, "?") {
				request.URL.ForceQuery = true
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.status || spy.rename != 0 {
				t.Fatalf("status=%d calls=%d body=%s, want %d before the service", response.Code, spy.rename, response.Body, test.status)
			}
		})
	}
	// The other methods on the same path are not routes.
	spy.rename, spy.renamed = 0, nil
	for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodGet, http.MethodDelete} {
		response := httptest.NewRecorder()
		request := renameRequest(path, valid, nil)
		request.Method = method
		router.ServeHTTP(response, request)
		if response.Code != http.StatusMethodNotAllowed && response.Code != http.StatusNotFound || spy.rename != 0 {
			t.Fatalf("%s status=%d calls=%d, want no route", method, response.Code, spy.rename)
		}
	}
}

func TestMDMDeclarationRenameChecksAuthorityBeforeTheService(t *testing.T) {
	t.Parallel()
	path := "/api/v1/mdm/declarations/" + renameDeclarationID + "/display-name"
	const valid = `{"displayName":"Front desk Macs"}`
	calls := 0
	spy := &declarationRouteMutationSpy{}
	router := renameRouter(t, spy, declarationRouteAuthority{err: declarative.ErrOperatorForbidden, calls: &calls})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, renameRequest(path, valid, nil))
	if response.Code != http.StatusForbidden || calls != 1 || spy.rename != 0 {
		t.Fatalf("status=%d authority calls=%d service calls=%d body=%s, want 403 from the capability gate", response.Code, calls, spy.rename, response.Body)
	}
	// Declaration mutations keep their own capability gate, separate from
	// explicit sync.
	calls = 0
	router = renameRouter(t, spy, declarationRouteAuthority{syncErr: declarative.ErrOperatorForbidden, calls: &calls})
	response = httptest.NewRecorder()
	router.ServeHTTP(response, renameRequest(path, valid, nil))
	if response.Code != http.StatusOK || calls != 1 || spy.rename != 1 {
		t.Fatalf("status=%d calls=%d renames=%d, want the mutation gate to decide", response.Code, calls, spy.rename)
	}
	for _, test := range []struct {
		err    error
		status int
	}{
		{declarative.ErrOperatorInvalidRequest, http.StatusBadRequest},
		{declarative.ErrOperatorConflict, http.StatusConflict},
		{declarative.ErrOperatorForbidden, http.StatusForbidden},
		{declarative.ErrOperatorUnavailable, http.StatusServiceUnavailable},
	} {
		spy.renameErr = test.err
		response = httptest.NewRecorder()
		router.ServeHTTP(response, renameRequest(path, valid, nil))
		if response.Code != test.status || !json.Valid(response.Body.Bytes()) {
			t.Fatalf("service error %v: status=%d body=%s, want %d", test.err, response.Code, response.Body, test.status)
		}
	}
}

func TestMDMDeclarationRenameOpenAPIDocumentsTheRoute(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMDeclarationOpenAPI(document)
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Paths map[string]map[string]struct {
			Parameters []struct {
				Name     string `json:"name"`
				In       string `json:"in"`
				Required bool   `json:"required"`
			} `json:"parameters"`
			RequestBody struct {
				Content map[string]struct {
					Schema struct {
						Ref string `json:"$ref"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
			Responses   map[string]json.RawMessage `json:"responses"`
			Description string                     `json:"description"`
		} `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Required             []string `json:"required"`
				AdditionalProperties any      `json:"additionalProperties"`
				Properties           map[string]struct {
					Type      string `json:"type"`
					MinLength *int   `json:"minLength"`
					MaxLength *int   `json:"maxLength"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(encoded, &parsed); err != nil {
		t.Fatal(err)
	}
	operation, ok := parsed.Paths["/api/v1/mdm/declarations/{declarationId}/display-name"]["put"]
	if !ok {
		t.Fatal("the rename route is not documented")
	}
	names := map[string]string{}
	for _, parameter := range operation.Parameters {
		names[parameter.Name] = parameter.In
	}
	if names["X-CSRF-Token"] != "header" || names["declarationId"] != "path" || names["Origin"] != "header" {
		t.Fatalf("parameters = %v", names)
	}
	if _, present := names["Idempotency-Key"]; present {
		t.Fatal("the rename route documents an Idempotency-Key, which it rejects")
	}
	for _, status := range []string{"200", "400", "401", "403", "409", "503"} {
		if _, present := operation.Responses[status]; !present {
			t.Fatalf("response %s is not documented", status)
		}
	}
	if operation.RequestBody.Content["application/json"].Schema.Ref != "#/components/schemas/MDMDeclarationRenameRequest" {
		t.Fatalf("request body = %+v", operation.RequestBody)
	}
	request := parsed.Components.Schemas["MDMDeclarationRenameRequest"]
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	name := request.Properties["displayName"]
	var declaredLength uint64
	if name.MaxLength != nil && *name.MaxLength > 0 {
		declaredLength = uint64(*name.MaxLength) // #nosec G115 -- checked positive above.
	}
	if len(request.Required) != 1 || request.Required[0] != "displayName" || request.AdditionalProperties != false || name.Type != "string" ||
		name.MaxLength == nil || declaredLength != limits.DeclarationDisplayNameUTF8Bytes || (name.MinLength != nil && *name.MinLength != 0) {
		t.Fatalf("request schema = %+v", request)
	}
	if !strings.Contains(operation.Description, "empty") || !strings.Contains(operation.Description, "revision") {
		t.Fatalf("description must say what empty does and that no revision is made: %q", operation.Description)
	}
	response := parsed.Components.Schemas["MDMDeclarationRenameResponse"]
	if len(response.Required) != 2 || response.AdditionalProperties != false {
		t.Fatalf("response schema = %+v", response)
	}
}
