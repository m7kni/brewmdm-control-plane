package httpapi

import (
	"context"
	"net/http"
	"slices"

	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// The composed runtime settings store is both the Settings service and the
// Source the bearer routes read; NewRouter finds the Source on the service.
var _ interface {
	RuntimeSettingsService
	runtimesettings.Source
} = (*runtimesettings.Store)(nil)

type runtimeSettingsSourceKey struct{}

// withRuntimeSettingsSource gives every request the settings source the bearer
// routes read their proxy cookie list from.
func withRuntimeSettingsSource(source runtimesettings.Source) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), runtimeSettingsSourceKey{}, source)))
		})
	}
}

// bearerBrowserHeaders always refuse a bearer request: they are a browser's,
// and a bearer request never borrows browser authority.
var bearerBrowserHeaders = []string{"X-CSRF-Token", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode"}

// bearerWithoutBrowserState is the browser-state check every API token and
// agent credential route makes before admission. ok is false when the request
// carries a browser header or a cookie that is not on the Owner's proxy cookie
// list; otherwise the request comes back with those cookies removed.
func bearerWithoutBrowserState(r *http.Request) (*http.Request, bool) {
	for _, name := range bearerBrowserHeaders {
		if headerPresent(r, name) {
			return nil, false
		}
	}
	return withoutProxyCookies(r)
}

// withoutProxyCookies admits a bearer request whose cookies were all added by
// an identity-aware proxy in front of the console, such as Cloudflare Access's
// CF_Authorization (runtimesettings.IgnoredProxyCookies), and removes them so
// no handler sees them. A cookie not on the list, BrewMDM's own above all, or a
// Cookie header that does not parse refuses the request (ok false). The list
// is read only when a Cookie header is present. If settings cannot answer,
// no cookie is tolerated; the shipped list applies when there is no override.
func withoutProxyCookies(r *http.Request) (*http.Request, bool) {
	lines := r.Header.Values("Cookie")
	if len(lines) == 0 {
		return r, true
	}
	source, _ := r.Context().Value(runtimeSettingsSourceKey{}).(runtimesettings.Source)
	ignored, err := runtimesettings.IgnoredProxyCookies.Get(r.Context(), source)
	if err != nil {
		return nil, false
	}
	for _, line := range lines {
		cookies, err := http.ParseCookie(line)
		if err != nil {
			return nil, false
		}
		for _, cookie := range cookies {
			if !slices.Contains(ignored, cookie.Name) {
				return nil, false
			}
		}
	}
	stripped := r.Clone(r.Context())
	stripped.Header.Del("Cookie")
	return stripped, true
}
