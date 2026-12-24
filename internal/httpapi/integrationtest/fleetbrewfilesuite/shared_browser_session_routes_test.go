package fleetbrewfilesuite

import (
	"encoding/base64"
	"net/http"
)

func addBrowserSessionCredentials(request *http.Request, sessionToken, csrfToken []byte) {
	// #nosec G124 -- request-cookie fixtures carry no response-only security attributes.
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(sessionToken)})
	// #nosec G124 -- request-cookie fixtures carry no response-only security attributes.
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken)})
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrfToken))
}
