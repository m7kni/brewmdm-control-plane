package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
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

// The save route takes an optional displayName of 1..limit bytes, the limit
// read from the admin API limits file, and hands it to the service verbatim.
func TestMDMDeclarationSaveBoundsAndForwardsTheDisplayName(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	bound := int(limits.DeclarationDisplayNameUTF8Bytes) // #nosec G115 -- the limits authority rejects values at or above MaxInt32.
	spy := &declarationRouteMutationSpy{}
	router := chi.NewRouter()
	if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{
		Sessions:  declarationRouteSessions{session: auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}},
		Authority: declarationRouteAuthority{}, Service: spy, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	payload := base64.StdEncoding.EncodeToString([]byte(`{"StandardConfigurations":[]}`))
	body := func(member string) string {
		return `{"class":"activation","type":"com.apple.activation.simple","identifier":"com.example.route","payload":"` + payload + `","enrolmentIds":["22222222-2222-4222-8222-222222222222"]` + member + `}`
	}
	quoted := func(value string) string {
		encoded, _ := json.Marshal(value)
		return `,"displayName":` + string(encoded)
	}
	for _, test := range []struct {
		name, body, want string
		accepted         bool
	}{
		{name: "absent", body: body(""), accepted: true},
		{name: "one byte", body: body(quoted("a")), want: "a", accepted: true},
		{name: "multibyte", body: body(quoted("Pässcode – Büro")), want: "Pässcode – Büro", accepted: true},
		{name: "exactly the bound", body: body(quoted(strings.Repeat("n", bound))), want: strings.Repeat("n", bound), accepted: true},
		{name: "one byte over", body: body(quoted(strings.Repeat("n", bound+1)))},
		{name: "multibyte over the bound", body: body(quoted(strings.Repeat("é", bound/2+1)))},
		{name: "empty", body: body(quoted(""))},
		{name: "control character", body: body(quoted("two\nlines"))},
		{name: "delete character", body: body(quoted("del\x7f"))},
		{name: "c1 control", body: body(quoted("next\u0085line"))},
		{name: "bidi override", body: body(quoted("rtl\u202eoverride"))},
		{name: "bidi isolate", body: body(quoted("iso\u2066late"))},
		{name: "line separator", body: body(quoted("two\u2028lines"))},
		{name: "paragraph separator", body: body(quoted("two\u2029paragraphs"))},
		{name: "left-to-right mark", body: body(quoted("ltr\u200emark"))},
		{name: "right-to-left mark", body: body(quoted("rtl\u200fmark"))},
		{name: "arabic letter mark", body: body(quoted("alm\u061cmark"))},
		{name: "zero width space", body: body(quoted("zero\u200bwidth"))},
		{name: "zero width non-joiner", body: body(quoted("zero\u200cwidth"))},
		{name: "zero width joiner", body: body(quoted("zero\u200dwidth"))},
		{name: "word joiner", body: body(quoted("word\u2060joiner"))},
		{name: "byte order mark", body: body(quoted("\ufeffbom"))},
		{name: "whitespace only", body: body(quoted("   "))},
		{name: "leading whitespace", body: body(quoted(" padded"))},
		{name: "trailing whitespace", body: body(quoted("padded\u00a0"))},
		{name: "null", body: body(`,"displayName":null`)},
		{name: "number", body: body(`,"displayName":7`)},
		{name: "duplicate member", body: body(quoted("a") + quoted("b"))},
		{name: "lone surrogate", body: body(`,"displayName":"\ud800"`)},
	} {
		t.Run(test.name, func(t *testing.T) {
			spy.save, spy.savedRequests = 0, nil
			response := httptest.NewRecorder()
			router.ServeHTTP(response, declarationRouteRequest("/api/v1/mdm/declarations", test.body))
			if test.accepted {
				if response.Code != http.StatusOK || spy.save != 1 || spy.savedRequests[0].DisplayName != test.want {
					t.Fatalf("status=%d calls=%d requests=%+v, want 200 forwarding %q", response.Code, spy.save, spy.savedRequests, test.want)
				}
				return
			}
			if response.Code != http.StatusBadRequest || spy.save != 0 {
				t.Fatalf("status=%d calls=%d body=%s, want 400 before the service", response.Code, spy.save, response.Body)
			}
		})
	}
}

// A declaration that still holds a stored name the rule refuses answers a named
// 409, so the console can say what to do; an ordinary conflict keeps the generic
// body.
func TestMDMDeclarationSaveNamesAStoredDisplayNameThatNeedsRepair(t *testing.T) {
	t.Parallel()
	payload := base64.StdEncoding.EncodeToString([]byte(`{"StandardConfigurations":[]}`))
	body := `{"class":"activation","type":"com.apple.activation.simple","identifier":"com.example.route","payload":"` + payload + `","enrolmentIds":["22222222-2222-4222-8222-222222222222"]}`
	for _, test := range []struct {
		name      string
		err       error
		wantCause string
	}{
		{name: "needs repair", err: errors.Join(declarative.ErrOperatorConflict, declarative.ErrDisplayNameNeedsRepair), wantCause: "display-name-needs-repair"},
		{name: "ordinary conflict", err: declarative.ErrOperatorConflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			spy := &declarationRouteMutationSpy{saveErr: test.err}
			router := chi.NewRouter()
			if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{
				Sessions:  declarationRouteSessions{session: auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}},
				Authority: declarationRouteAuthority{}, Service: spy, ExpectedOrigin: "https://control.example.test",
			}); err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, declarationRouteRequest("/api/v1/mdm/declarations", body))
			var got map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
				t.Fatalf("body %q: %v", response.Body, err)
			}
			if response.Code != http.StatusConflict || got["error"] != "invalid-state" || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d body=%s, want a 409 invalid-state", response.Code, response.Body)
			}
			cause, _ := got["cause"].(string)
			if test.wantCause != "" && cause != test.wantCause {
				t.Fatalf("cause = %q, want %q (body %s)", cause, test.wantCause, response.Body)
			}
			if test.wantCause == "" && (cause == "display-name-needs-repair" || cause == "") {
				t.Fatalf("cause = %q, want the generic conflict cause (body %s)", cause, response.Body)
			}
			if test.wantCause != "" && (got["retryable"] != false || got["requestId"] == "" || len(got) != 4) {
				t.Fatalf("body = %s, want error, cause, retryable false and requestId only", response.Body)
			}
		})
	}
}
