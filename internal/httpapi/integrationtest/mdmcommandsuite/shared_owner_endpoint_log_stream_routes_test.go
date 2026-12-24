package mdmcommandsuite

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
)

func ownerLogRequestWithCredentials(method, target string, body *bytes.Buffer, sessionBytes, csrfBytes []byte) *http.Request {
	var request *http.Request
	if body == nil {
		request = httptest.NewRequest(method, target, nil)
	} else {
		request = httptest.NewRequest(method, target, body)
	}
	session := base64.RawURLEncoding.EncodeToString(sessionBytes)
	csrf := base64.RawURLEncoding.EncodeToString(csrfBytes)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", csrf)
	return request
}
