package enrol

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

// An attempt completes only in the browser that opened its AuthURL: the start
// sets a host-only binding cookie, and a completion without exactly that
// cookie is refused without spending the attempt (#1559). The start reference
// stops being any credential once the start is admitted, and no reference,
// binding or continuation reaches telemetry.
func TestADEPlatformSSOCompletionIsBoundToTheStartingBrowser(t *testing.T) {
	f := newADEMinimumFixture(t)
	authenticator := &recordingPlatformSSOAuthenticator{}
	g, err := NewADEPlatformSSO(f.pool, f.prep, f.verifier, platformSSOUnitPolicy(), "device.example.invalid", authenticator)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 60*time.Second)
	defer cancel()
	ctx, signals := obstest.CaptureDeviceSignals(ctx, t)
	start, err := g.issue(ctx, "server", adeMinimumMacSerial, "SYNTHETIC-UDID", platformSSOMinimumProfile)
	if err != nil {
		t.Fatal(err)
	}
	state := func() string {
		t.Helper()
		var s string
		if err := f.pool.QueryRow(ctx, `SELECT state FROM mdm_ade_psso_challenges WHERE server_id = 'server' AND serial_number = $1`, adeMinimumMacSerial).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	w := httptest.NewRecorder()
	g.AuthenticationStartHandler().ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, PlatformSSOAuthenticatePath+start, nil))
	if w.Code != http.StatusOK || len(authenticator.attempts) != 1 {
		t.Fatalf("start status=%d attempts=%d", w.Code, len(authenticator.attempts))
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("start set %d cookies, want the one browser binding", len(cookies))
	}
	bound := cookies[0]
	if bound.Name != "__Host-brewmdm-psso-binding" || bound.Path != "/" || bound.Domain != "" || !bound.Secure || !bound.HttpOnly || bound.SameSite != http.SameSiteLaxMode ||
		bound.MaxAge <= 0 || bound.MaxAge > int(platformSSOChallengeLifetime/time.Second) {
		t.Fatalf("binding cookie attributes %s", bound.String())
	}
	if _, ok := platformSSOSecret(bound.Value); !ok || bound.Value == start {
		t.Fatal("the binding is not a fresh secret of the minted shape")
	}
	// jar is the browser's Cookie header: name=value pairs.
	complete := func(jar ...[2]string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/provider/callback", nil)
		for _, c := range jar {
			r.Header.Add("Cookie", c[0]+"="+c[1])
		}
		rec := httptest.NewRecorder()
		g.CompletePlatformSSO(rec, r, authenticator.attempts[0])
		return rec
	}
	binding := [2]string{bound.Name, bound.Value}
	another := [2]string{bound.Name, strings.Repeat("A", len(bound.Value))}
	for name, jar := range map[string][][2]string{
		"no binding":                nil,
		"another browser's binding": {another},
		"the start reference":       {{bound.Name, start}},
		"a malformed binding":       {{bound.Name, bound.Value + "="}},
		"the binding under a name":  {{"brewmdm-psso-binding", bound.Value}},
		"two bindings":              {binding, another},
		"the binding twice":         {binding, binding},
	} {
		rec := complete(jar...)
		if rec.Code != http.StatusForbidden || rec.Header().Get("Location") != "" || rec.Body.Len() != 0 {
			t.Fatalf("%s: completion status=%d location=%q", name, rec.Code, rec.Header().Get("Location"))
		}
		if s := state(); s != "started" {
			t.Fatalf("%s: a refused completion left the attempt %s", name, s)
		}
	}
	rec := complete(binding)
	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("bound completion status=%d", rec.Code)
	}
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || location.Scheme != "apple-remotemanagement-user-login" {
		t.Fatalf("callback %q", rec.Header().Get("Location"))
	}
	continuation := location.Query().Get("access-token")
	cleared := rec.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != bound.Name || cleared[0].MaxAge >= 0 || cleared[0].Value != "" {
		t.Fatalf("completion did not clear the binding: %v", cleared)
	}
	if s := state(); s != "authenticated" {
		t.Fatalf("bound completion left the attempt %s", s)
	}
	// The same browser cannot complete twice.
	if rec := complete(binding); rec.Code != http.StatusForbidden {
		t.Fatalf("second bound completion status=%d", rec.Code)
	}
	signals.AssertPrivate(t, []byte(start), []byte(bound.Value), []byte(continuation), []byte(adeMinimumMacSerial), []byte("SYNTHETIC-UDID"))
}
