package mdmreadsuite

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"

	browserauth "github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func mdmDeviceRouteRequest(method, target string) *http.Request {
	request := httptest.NewRequest(method, target, nil)
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x41}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	return request
}
