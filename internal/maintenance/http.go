package maintenance

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// HealthReader is the read-only, bounded maintenance-health projection. It
// owns the capability check using the authenticated general-session identity.
type HealthReader interface {
	Read(context.Context, string, string) (HealthView, error)
}

// HTTPConfig contains the complete dependencies for the maintenance health
// browser boundary.
type HTTPConfig struct {
	Sessions interface {
		AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)
	}
	Health         HealthReader
	ExpectedOrigin string
}

// HTTPHandler serves the bounded maintenance-health projection. It accepts
// only the existing same-origin, paired general-session browser authority.
type HTTPHandler struct {
	config HTTPConfig
}

func NewHTTPHandler(config HTTPConfig) (*HTTPHandler, error) {
	if config.Sessions == nil || config.Health == nil || !validHealthHTTPSOrigin(config.ExpectedOrigin) {
		return nil, errors.New("complete maintenance health HTTP dependencies are required")
	}
	return &HTTPHandler{config: config}, nil
}

// GetHealth handles GET /api/v1/maintenance/health after router composition.
func (handler *HTTPHandler) GetHealth(writer http.ResponseWriter, request *http.Request) {
	if handler == nil || request == nil {
		writeHealthFailure(writer, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if !validHealthGETRequest(request, handler.config.ExpectedOrigin) {
		writeHealthFailure(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, delegated := auth.AdmittedAgent(request.Context())
	if !delegated {
		sessionToken, csrfToken, ok := healthBrowserCredentials(request)
		if !ok {
			writeHealthFailure(writer, http.StatusUnauthorized, "unauthorized")
			return
		}
		var err error
		session, err = handler.config.Sessions.AuthorizeSession(request.Context(), sessionToken, csrfToken, auth.GeneralSession)
		if auth.SessionOutage(err) {
			writeHealthFailure(writer, http.StatusServiceUnavailable, "unavailable")
			return
		}
		if err != nil || !validHealthGeneralSession(session) {
			writeHealthFailure(writer, http.StatusUnauthorized, "unauthorized")
			return
		}
	} else if session.AgentGrant.Capability != authz.GovernanceRead {
		writeHealthFailure(writer, http.StatusForbidden, "forbidden")
		return
	}
	view, err := handler.config.Health.Read(request.Context(), session.UserID, session.ID)
	if errors.Is(err, ErrHealthForbidden) {
		writeHealthFailure(writer, http.StatusForbidden, "forbidden")
		return
	}
	if err != nil {
		writeHealthFailure(writer, http.StatusServiceUnavailable, "unavailable")
		return
	}
	writeHealthView(writer, view)
}

func validHealthGETRequest(request *http.Request, expectedOrigin string) bool {
	if request == nil || request.URL == nil || request.Method != http.MethodGet ||
		(request.Body != nil && request.Body != http.NoBody) || request.ContentLength != 0 || len(request.TransferEncoding) != 0 ||
		request.URL.ForceQuery || request.URL.RawQuery != "" ||
		healthHeaderPresent(request, "Content-Type") || healthHeaderPresent(request, "Content-Encoding") || healthHeaderPresent(request, "Idempotency-Key") ||
		!exactHealthHeader(request, "Sec-Fetch-Site", "same-origin") || !exactHealthHeader(request, "Sec-Fetch-Mode", "cors") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) == 0 || len(origins) == 1 && origins[0] == expectedOrigin
}

func exactHealthHeader(request *http.Request, name, expected string) bool {
	if _, ok := auth.AdmittedAgent(request.Context()); ok {
		return len(request.Header.Values(name)) == 0
	}
	values := request.Header.Values(name)
	return len(values) == 1 && values[0] == expected && !strings.Contains(values[0], ",")
}

func healthHeaderPresent(request *http.Request, name string) bool {
	return len(request.Header.Values(name)) != 0
}

func healthBrowserCredentials(request *http.Request) ([]byte, []byte, bool) {
	var sessionValue, csrfValue string
	var sessionCount, csrfCount int
	for _, cookie := range request.Cookies() {
		switch cookie.Name {
		case "__Host-brewmdm-session":
			sessionCount++
			sessionValue = cookie.Value
		case "__Host-brewmdm-csrf":
			csrfCount++
			csrfValue = cookie.Value
		}
	}
	if sessionCount != 1 || csrfCount != 1 {
		return nil, nil, false
	}
	sessionToken, ok := decodeHealthCookie(sessionValue, browserauth.BrowserAuthGeneralSessionTokenBytes)
	if !ok {
		return nil, nil, false
	}
	csrfToken, ok := decodeHealthCookie(csrfValue, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	if !ok || subtle.ConstantTimeCompare(sessionToken, csrfToken) == 1 {
		return nil, nil, false
	}
	header := request.Header.Values("X-CSRF-Token")
	if len(header) != 1 || strings.Contains(header[0], ",") {
		return nil, nil, false
	}
	presented, ok := decodeHealthCookie(header[0], browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	if !ok || subtle.ConstantTimeCompare(presented, csrfToken) != 1 {
		return nil, nil, false
	}
	return sessionToken, csrfToken, true
}

func decodeHealthCookie(value string, wantBytes uint64) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return decoded, err == nil && base64.RawURLEncoding.EncodeToString(decoded) == value && uint64(len(decoded)) == wantBytes
}

func validHealthGeneralSession(session auth.Session) bool {
	return session.Scope == auth.GeneralSession && canonicalHealthUUID(session.ID) && canonicalHealthUUID(session.UserID)
}

func canonicalHealthUUID(value string) bool {
	return canonicalid.Valid(value)
}

func validHealthHTTPSOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.Port() != "443" && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.String() == value
}

func writeHealthView(writer http.ResponseWriter, view HealthView) {
	writeHealthJSON(writer, http.StatusOK, view)
}

func writeHealthFailure(writer http.ResponseWriter, status int, code string) {
	writeHealthJSON(writer, status, map[string]string{"error": code})
}

func writeHealthJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
