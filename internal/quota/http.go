package quota

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// AdmissionQuotaSurface is the closed Owner-visible admission surface set.
// It intentionally has no bucket, identity, capacity, or spend representation.
type AdmissionQuotaSurface string

const AdmissionQuotaSurfaceOIDCAuthorization AdmissionQuotaSurface = "oidc-authorization"

// admissionQuotaSurfaces is the closed surface set in its public order.
var admissionQuotaSurfaces = []AdmissionQuotaSurface{AdmissionQuotaSurfaceOIDCAuthorization}

// AdmissionQuotaState is a closed operational projection. Its values never
// disclose a numeric admission policy, remaining spend, or identity key.
type AdmissionQuotaState string

const (
	AdmissionQuotaStateAvailable   AdmissionQuotaState = "available"
	AdmissionQuotaStateCooldown    AdmissionQuotaState = "cooldown"
	AdmissionQuotaStateLimited     AdmissionQuotaState = "limited"
	AdmissionQuotaStateUnavailable AdmissionQuotaState = "unavailable"
)

type AdmissionQuotaStatus struct {
	Surface AdmissionQuotaSurface
	State   AdmissionQuotaState
	RetryAt *time.Time
}

// AccountQuotaScope is a closed aggregate-only governance projection. It
// intentionally excludes every admission identity and address digest.
type AccountQuotaScope string

const (
	AccountQuotaScopeEmailSends AccountQuotaScope = "account-email-sends"
)

type AccountQuotaUsage struct {
	Scope        AccountQuotaScope
	Consumption  uint64
	Ceiling      uint64
	WindowEndsAt *time.Time
}

type AdmissionQuotaStatusView struct {
	Items []AdmissionQuotaStatus
	Usage []AccountQuotaUsage
}

// AdmissionQuotaStatusReader is an integration-owned, read-only projection.
// Domain stores retain their independent lock, time, and privacy rules; this
// HTTP adapter neither queries nor modifies their admission state.
type AdmissionQuotaStatusReader interface {
	AdmissionQuotaStatus(context.Context, auth.Session) (AdmissionQuotaStatusView, error)
}

// OwnerAuthorizer re-establishes Owner authority after general-session
// authentication. A false result is a denied capability; an error is an
// unavailable dependency. This distinction keeps the public error class closed
// without forcing the quota package to import HTTP composition.
type OwnerAuthorizer interface {
	AuthorizeOwner(context.Context, auth.Session) (bool, error)
}

// HTTPConfig contains the complete dependencies for the Owner quota boundary.
type HTTPConfig struct {
	Sessions interface {
		AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)
	}
	OwnerAuthorizer OwnerAuthorizer
	Status          AdmissionQuotaStatusReader
	ExpectedOrigin  string
}

// HTTPHandler serves closed admission status plus authorized aggregate account
// consumption. It never exposes identity keys, address digests, or per-user
// admission buckets.
type HTTPHandler struct {
	config HTTPConfig
}

func NewHTTPHandler(config HTTPConfig) (*HTTPHandler, error) {
	if config.Sessions == nil || config.OwnerAuthorizer == nil || config.Status == nil || !validQuotaHTTPSOrigin(config.ExpectedOrigin) {
		return nil, errors.New("complete admission quota HTTP dependencies are required")
	}
	return &HTTPHandler{config: config}, nil
}

// GetAdmissionQuotas handles GET /api/v1/admission/quotas after router
// composition. It accepts only same-origin, paired general-session requests.
func (handler *HTTPHandler) GetAdmissionQuotas(writer http.ResponseWriter, request *http.Request) {
	if handler == nil || request == nil {
		writeQuotaFailure(writer, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeQuotaFailure(writer, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	if !validQuotaGETRequest(request, handler.config.ExpectedOrigin) {
		writeQuotaFailure(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, delegated := auth.AdmittedAgent(request.Context())
	if !delegated {
		sessionToken, csrfToken, ok := quotaBrowserCredentials(request)
		if !ok {
			writeQuotaFailure(writer, http.StatusUnauthorized, "unauthorized")
			return
		}
		var err error
		session, err = handler.config.Sessions.AuthorizeSession(request.Context(), sessionToken, csrfToken, auth.GeneralSession)
		if auth.SessionOutage(err) {
			writeQuotaFailure(writer, http.StatusServiceUnavailable, "unavailable")
			return
		}
		if err != nil || !validQuotaGeneralSession(session) {
			writeQuotaFailure(writer, http.StatusUnauthorized, "unauthorized")
			return
		}
	} else if session.AgentGrant.Capability != authz.GovernanceRead {
		writeQuotaFailure(writer, http.StatusForbidden, "forbidden")
		return
	}
	owner, err := handler.config.OwnerAuthorizer.AuthorizeOwner(request.Context(), session)
	if err != nil {
		writeQuotaFailure(writer, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if !owner {
		writeQuotaFailure(writer, http.StatusForbidden, "forbidden")
		return
	}
	view, err := handler.config.Status.AdmissionQuotaStatus(request.Context(), session)
	if err != nil || !validAdmissionQuotaStatusView(view) {
		writeQuotaFailure(writer, http.StatusServiceUnavailable, "unavailable")
		return
	}
	writeQuotaStatusView(writer, view)
}

func validQuotaGETRequest(request *http.Request, expectedOrigin string) bool {
	if request == nil || request.URL == nil || request.URL.RawQuery != "" || request.ContentLength != 0 || len(request.TransferEncoding) != 0 ||
		headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") ||
		!exactQuotaHeader(request, "Sec-Fetch-Site", "same-origin") || !exactQuotaHeader(request, "Sec-Fetch-Mode", "cors") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) == 0 || len(origins) == 1 && origins[0] == expectedOrigin
}

func exactQuotaHeader(request *http.Request, name, expected string) bool {
	if _, ok := auth.AdmittedAgent(request.Context()); ok {
		return len(request.Header.Values(name)) == 0
	}
	values := request.Header.Values(name)
	return len(values) == 1 && values[0] == expected
}

func headerPresent(request *http.Request, name string) bool {
	return len(request.Header.Values(name)) != 0
}

func quotaBrowserCredentials(request *http.Request) ([]byte, []byte, bool) {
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
	sessionToken, ok := decodeQuotaCookie(sessionValue, browserauth.BrowserAuthGeneralSessionTokenBytes)
	if !ok {
		return nil, nil, false
	}
	csrfToken, ok := decodeQuotaCookie(csrfValue, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	if !ok || subtle.ConstantTimeCompare(sessionToken, csrfToken) == 1 {
		return nil, nil, false
	}
	header := request.Header.Values("X-CSRF-Token")
	if len(header) != 1 || strings.Contains(header[0], ",") {
		return nil, nil, false
	}
	presented, ok := decodeQuotaCookie(header[0], browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	if !ok || subtle.ConstantTimeCompare(presented, csrfToken) != 1 {
		return nil, nil, false
	}
	return sessionToken, csrfToken, true
}

func decodeQuotaCookie(value string, wantBytes uint64) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return decoded, err == nil && base64.RawURLEncoding.EncodeToString(decoded) == value && uint64(len(decoded)) == wantBytes
}

func validQuotaGeneralSession(session auth.Session) bool {
	return session.Scope == auth.GeneralSession && canonicalQuotaUUID(session.ID) && canonicalQuotaUUID(session.UserID)
}

func canonicalQuotaUUID(value string) bool {
	return canonicalid.Valid(value)
}

func validQuotaHTTPSOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.Port() != "443" && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.String() == value
}

// validAdmissionQuotaStatusView accepts exactly one item for each surface of
// the closed set and nothing else.
func validAdmissionQuotaStatusView(view AdmissionQuotaStatusView) bool {
	if len(view.Items) != len(admissionQuotaSurfaces) {
		return false
	}
	seen := make(map[AdmissionQuotaSurface]bool, len(view.Items))
	for _, item := range view.Items {
		if seen[item.Surface] || !slices.Contains(admissionQuotaSurfaces, item.Surface) || !validAdmissionQuotaState(item.State) {
			return false
		}
		if item.RetryAt != nil && (item.RetryAt.IsZero() || item.RetryAt.Location() != time.UTC) {
			return false
		}
		seen[item.Surface] = true
	}
	// A nil Usage preserves the status-only reader seam for callers which do
	// not mount account state. The production PostgreSQL reader always emits
	// every aggregate scope.
	if view.Usage == nil {
		return true
	}
	if len(view.Usage) != len(accountQuotaScopes) {
		return false
	}
	usageSeen := make(map[AccountQuotaScope]bool, len(view.Usage))
	for _, usage := range view.Usage {
		if usageSeen[usage.Scope] || !validAccountQuotaScope(usage.Scope) || usage.Ceiling == 0 {
			return false
		}
		if usage.WindowEndsAt != nil && (usage.WindowEndsAt.IsZero() || usage.WindowEndsAt.Location() != time.UTC) {
			return false
		}
		usageSeen[usage.Scope] = true
	}
	for _, scope := range accountQuotaScopes {
		if !usageSeen[scope] {
			return false
		}
	}
	return true
}

var accountQuotaScopes = []AccountQuotaScope{
	AccountQuotaScopeEmailSends,
}

func validAccountQuotaScope(value AccountQuotaScope) bool {
	switch value {
	case AccountQuotaScopeEmailSends:
		return true
	default:
		return false
	}
}

func validAdmissionQuotaState(value AdmissionQuotaState) bool {
	switch value {
	case AdmissionQuotaStateAvailable, AdmissionQuotaStateCooldown, AdmissionQuotaStateLimited, AdmissionQuotaStateUnavailable:
		return true
	default:
		return false
	}
}

func writeQuotaStatusView(writer http.ResponseWriter, view AdmissionQuotaStatusView) {
	writeQuotaJSON(writer, http.StatusOK, OwnerQuotaStatusResponse(view))
}

// OwnerQuotaStatusResponse is the server-owned public Owner quota projection.
// It keeps the intentional canonical surface and scope ordering available to
// the contract fixture generator without duplicating an HTTP response shape.
func OwnerQuotaStatusResponse(view AdmissionQuotaStatusView) any {
	items := make(map[AdmissionQuotaSurface]AdmissionQuotaStatus, len(view.Items))
	for _, item := range view.Items {
		items[item.Surface] = item
	}
	response := struct {
		Items []struct {
			Surface AdmissionQuotaSurface `json:"surface"`
			State   AdmissionQuotaState   `json:"state"`
			RetryAt *time.Time            `json:"retryAt"`
		} `json:"items"`
		Usage []struct {
			Scope        AccountQuotaScope `json:"scope"`
			Consumption  uint64            `json:"consumption"`
			Ceiling      uint64            `json:"ceiling"`
			WindowEndsAt *time.Time        `json:"windowEndsAt"`
		} `json:"usage,omitempty"`
	}{Items: make([]struct {
		Surface AdmissionQuotaSurface `json:"surface"`
		State   AdmissionQuotaState   `json:"state"`
		RetryAt *time.Time            `json:"retryAt"`
	}, 0, len(view.Items)), Usage: make([]struct {
		Scope        AccountQuotaScope `json:"scope"`
		Consumption  uint64            `json:"consumption"`
		Ceiling      uint64            `json:"ceiling"`
		WindowEndsAt *time.Time        `json:"windowEndsAt"`
	}, 0, len(view.Usage))}
	for _, surface := range admissionQuotaSurfaces {
		item, present := items[surface]
		if !present {
			continue
		}
		response.Items = append(response.Items, struct {
			Surface AdmissionQuotaSurface `json:"surface"`
			State   AdmissionQuotaState   `json:"state"`
			RetryAt *time.Time            `json:"retryAt"`
		}{Surface: item.Surface, State: item.State, RetryAt: item.RetryAt})
	}
	if view.Usage != nil {
		usage := make(map[AccountQuotaScope]AccountQuotaUsage, len(view.Usage))
		for _, item := range view.Usage {
			usage[item.Scope] = item
		}
		for _, scope := range accountQuotaScopes {
			item := usage[scope]
			response.Usage = append(response.Usage, struct {
				Scope        AccountQuotaScope `json:"scope"`
				Consumption  uint64            `json:"consumption"`
				Ceiling      uint64            `json:"ceiling"`
				WindowEndsAt *time.Time        `json:"windowEndsAt"`
			}{Scope: item.Scope, Consumption: item.Consumption, Ceiling: item.Ceiling, WindowEndsAt: item.WindowEndsAt})
		}
	}
	return response
}

func writeQuotaJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func writeQuotaFailure(writer http.ResponseWriter, status int, code string) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(map[string]string{"error": code})
}
