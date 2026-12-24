package mdmreadsuite

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type mdmOnboardingServiceStub struct {
	starts, imports, statuses int
	statusError               error
	startError                error
	recoverError              error
}

func (stub *mdmOnboardingServiceStub) Status(context.Context, auth.Session) (onboarding.Status, error) {
	stub.statuses++
	return onboarding.Status{ReadAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}, stub.statusError
}

func (stub *mdmOnboardingServiceStub) Start(_ context.Context, _ auth.Session, _ string) (onboarding.StartResult, error) {
	stub.starts++
	if stub.startError != nil {
		return onboarding.StartResult{}, stub.startError
	}
	return onboarding.StartResult{ID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), SignedRequest: []byte("request")}, nil
}

func (stub *mdmOnboardingServiceStub) Recover(_ context.Context, _ auth.Session) (onboarding.StartResult, error) {
	stub.starts++
	if stub.recoverError != nil {
		return onboarding.StartResult{}, stub.recoverError
	}
	return onboarding.StartResult{ID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), SignedRequest: []byte("request")}, nil
}

func (stub *mdmOnboardingServiceStub) Import(_ context.Context, _ auth.Session, _ string, _ []byte, _ string) error {
	stub.imports++
	return nil
}

func addOnboardingBrowserCredentials(request *http.Request) {
	session := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	request.AddCookie(&http.Cookie{Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(session)})
	request.AddCookie(&http.Cookie{Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrf)})
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrf))
}
