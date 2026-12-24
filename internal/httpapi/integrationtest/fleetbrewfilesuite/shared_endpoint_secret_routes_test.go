package fleetbrewfilesuite

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const endpointTestOrigin = "https://control.example.test"

func endpointSecretOwnerRequest(method, path, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie is intentionally script-readable.
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Origin", endpointTestOrigin)
	request.Header.Set("Content-Type", "application/json")
	return request
}
