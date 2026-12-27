package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// OwnerEnrollmentSessions is the narrow existing browser-session boundary.
// *auth.Store satisfies it. The adapter always supplies GeneralSession.
type OwnerEnrollmentSessions interface {
	AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)
}

// OwnerEnrollmentService is the integration-owned authority boundary. Its
// implementation must establish the active Owner capability in the same
// authority domain which classifies lookup absence independently from a
// dependency failure. This adapter deliberately cannot infer that capability
// from an authenticated browser session.
type OwnerEnrollmentService interface {
	AuthorizeOwner(context.Context, auth.Session) error
	Lookup(context.Context, auth.Session, endpoint.LocatorDigest) (endpoint.ClaimProjection, error)
	Decide(context.Context, auth.Session, OwnerEnrollmentDecision) (endpoint.ApprovalReceipt, error)
}

// OwnerEnrollmentDecision carries validated selection IDs and digests. The
// raw idempotency key never crosses the HTTP boundary into persistence.
type OwnerEnrollmentDecision struct {
	ClaimID, Decision                   string
	ReaderSelection, WithdrawOccurrence string
	IdempotencyDigest                   endpoint.IdempotencyDigest
	RequestFingerprint                  endpoint.RequestFingerprint
}

// The integration-owned service uses these classifications to preserve the
// frozen public error precedence without exposing storage causes.
var (
	ErrOwnerEnrollmentForbidden    = errors.New("owner enrollment is forbidden")
	ErrOwnerEnrollmentNotFound     = errors.New("owner enrollment claim is not found")
	ErrOwnerEnrollmentInvalidState = errors.New("owner enrollment claim is in an invalid state")
)

// OwnerEnrollmentRoutesConfig freezes the browser adapter seam consumed by
// production router composition.
type OwnerEnrollmentRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerEnrollmentService
	ExpectedOrigin string
}

type ownerEnrollmentRouteConfig = OwnerEnrollmentRoutesConfig
type ownerEnrollmentDecision = OwnerEnrollmentDecision

// MountOwnerEnrollmentRoutes mounts the claim decision paths. Claim discovery
// is the first-class enumerable queue; the superseded locator lookup is not a
// production route.
func MountOwnerEnrollmentRoutes(router chi.Router, config OwnerEnrollmentRoutesConfig) error {
	return mountOwnerEnrollmentRoutes(router, config)
}

func mountOwnerEnrollmentRoutesForTest(router chi.Router, config ownerEnrollmentRouteConfig) error {
	if err := mountOwnerEnrollmentRoutes(router, config); err != nil {
		return err
	}
	routes := ownerEnrollmentRoutes{sessions: config.Sessions, service: config.Service, expectedOrigin: config.ExpectedOrigin}
	router.Post("/api/v1/device-enrollment/claims/lookup", routes.lookup)
	return nil
}

func mountOwnerEnrollmentRoutes(router chi.Router, config OwnerEnrollmentRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("owner enrollment routes require browser sessions, owner authority, and canonical HTTPS origin")
	}
	routes := ownerEnrollmentRoutes{sessions: config.Sessions, service: config.Service, expectedOrigin: config.ExpectedOrigin}
	router.Method(http.MethodPost, "/api/v1/device-enrollment/claims/{claimId}/approve", agentOperation{authz.ApproveDeviceEnrollment, routes.approve})
	router.Method(http.MethodPost, "/api/v1/device-enrollment/claims/{claimId}/reject", agentOperation{authz.ApproveDeviceEnrollment, routes.reject})
	return nil
}

type ownerEnrollmentRoutes struct {
	sessions       OwnerEnrollmentSessions
	service        OwnerEnrollmentService
	expectedOrigin string
}

var (
	ownerEnrollmentLookupSchema   = strictObject{fields: map[string]strictRule{"locatorCode": {kind: strictString}}, required: required("locatorCode")}
	ownerEnrollmentDecisionSchema = strictObject{fields: map[string]strictRule{"readerSelection": {kind: strictString}, "withdrawOccurrence": {kind: strictString}}}
)

func (routes ownerEnrollmentRoutes) lookup(writer http.ResponseWriter, request *http.Request) {
	if !routes.validSchemaRequest(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.strictBody(writer, request, ownerEnrollmentLookupSchema)
	if !ok {
		return
	}
	locatorCode, ok := decodeJSONString(fields["locatorCode"])
	if !ok || !validOwnerEnrollmentLocator(locatorCode) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if !routes.authorizeOwner(request.Context(), writer, session) {
		return
	}
	locator := sha256.Sum256([]byte(locatorCode))
	projection, err := routes.service.Lookup(request.Context(), session, endpoint.LocatorDigest(locator[:]))
	if err != nil {
		writeOwnerEnrollmentFailure(writer, err)
		return
	}
	if !validOwnerEnrollmentProjection(projection) {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, ownerEnrollmentProjectionResponse(projection))
}

func (routes ownerEnrollmentRoutes) approve(writer http.ResponseWriter, request *http.Request) {
	routes.decide(writer, request, "approved")
}

func (routes ownerEnrollmentRoutes) reject(writer http.ResponseWriter, request *http.Request) {
	routes.decide(writer, request, "rejected")
}

func (routes ownerEnrollmentRoutes) decide(writer http.ResponseWriter, request *http.Request, decision string) {
	if !routes.validSchemaRequest(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.strictBody(writer, request, ownerEnrollmentDecisionSchema)
	if !ok {
		return
	}
	var selection, withdraw string
	if len(fields) > 0 {
		valid := false
		if raw, exists := fields["readerSelection"]; exists {
			selection, _ = decodeJSONString(raw)
			b, err := hex.DecodeString(selection)
			valid = err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == selection
		} else {
			withdraw, _ = decodeJSONString(fields["withdrawOccurrence"])
			valid = canonicalid.Valid(withdraw)
		}
		if !valid || decision != "approved" || len(fields) != 1 {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	claimID := chi.URLParam(request, "claimId")
	idempotencyKey, idempotencyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !canonicalid.Valid(claimID) || !idempotencyOK {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if !routes.authorizeOwner(request.Context(), writer, session) {
		return
	}
	idempotencyDigest := sha256.Sum256([]byte("brewmdm.owner-enrollment.idempotency/v1\x00" + idempotencyKey))
	requestFingerprint := sha256.Sum256([]byte("brewmdm.owner-enrollment.decision/v1\x00" + decision + "\x00" + claimID))
	if len(fields) > 0 {
		requestFingerprint = sha256.Sum256([]byte("brewmdm.owner-enrollment.reader/v1\x00" + claimID + "\x00" + selection + "\x00" + withdraw))
	}
	receipt, err := routes.service.Decide(request.Context(), session, ownerEnrollmentDecision{
		ReaderSelection: selection, WithdrawOccurrence: withdraw,
		ClaimID: claimID, Decision: decision, IdempotencyDigest: endpoint.IdempotencyDigest(idempotencyDigest[:]), RequestFingerprint: endpoint.RequestFingerprint(requestFingerprint[:]),
	})
	if err != nil {
		writeOwnerEnrollmentFailure(writer, err)
		return
	}
	if receipt.ClaimID != claimID || receipt.Decision != decision {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]string{"claimId": claimID, "status": decision})
}

func (routes ownerEnrollmentRoutes) strictBody(writer http.ResponseWriter, request *http.Request, schema strictObject) (map[string]json.RawMessage, bool) {
	return readStrictBody(writer, request, schema, int64(browserauth.BrowserAuthOuterIngressBytes))
}

func readStrictBody(writer http.ResponseWriter, request *http.Request, schema strictObject, limit int64) (map[string]json.RawMessage, bool) {
	if request.Body == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	fields, err := decodeStrictObject(body, schema)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	return fields, true
}

func (routes ownerEnrollmentRoutes) validSchemaRequest(request *http.Request) bool {
	return exactSingletonHeader(request, "Content-Type", "application/json") &&
		ownerTransportHeader(request, "Origin", routes.expectedOrigin) &&
		ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") &&
		ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}

// sessionCheckReuse is how long one session check serves a request. An ordinary
// request is checked once. One whose body was slow to arrive is checked again,
// so a session that ended meanwhile, by sign-out or by an administrator, cannot
// finish it.
const sessionCheckReuse = 5 * time.Second

func (routes ownerEnrollmentRoutes) authorizeRequest(writer http.ResponseWriter, request *http.Request) (auth.Session, bool) {
	if session, ok := selectedSession(request.Context()); ok {
		return session, true
	}
	if actor, ok := auth.AdmittedAgent(request.Context()); ok {
		return actor, true
	}
	session, ok := auth.RecentlyCheckedCaller(request.Context(), sessionCheckReuse)
	if !ok || !validBrowserSession(session) {
		var err error
		if session, err = checkBrowserSession(request, routes.sessions); err != nil {
			writeSessionFailure(writer, err)
			return auth.Session{}, false
		}
	}
	return session, true
}

// checkBrowserSession resolves the general session a request presents and
// records it for the rest of the request.
func checkBrowserSession(request *http.Request, sessions OwnerEnrollmentSessions) (auth.Session, error) {
	sessionToken, csrfToken, ok := ownerEnrollmentCredentials(request)
	if !ok {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	session, err := sessions.AuthorizeSession(request.Context(), sessionToken, csrfToken, auth.GeneralSession)
	if err != nil {
		return auth.Session{}, err
	}
	if !validBrowserSession(session) {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	auth.MarkCallerChecked(request.Context(), session)
	return session, nil
}

// writeSessionFailure answers a failed session check. A refused session is 401;
// an outage is 503, so the console does not take it for a sign-out.
func writeSessionFailure(writer http.ResponseWriter, err error) {
	if auth.SessionOutage(err) {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
}

func validBrowserSession(session auth.Session) bool {
	return session.Scope == auth.GeneralSession && canonicalid.Valid(session.ID) && canonicalid.Valid(session.UserID)
}

func (routes ownerEnrollmentRoutes) authorizeOwner(ctx context.Context, writer http.ResponseWriter, session auth.Session) bool {
	if err := routes.service.AuthorizeOwner(ctx, session); err != nil {
		writeOwnerEnrollmentFailure(writer, err)
		return false
	}
	return true
}

func ownerEnrollmentCredentials(request *http.Request) ([]byte, []byte, bool) {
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
	sessionToken, ok := decodeOwnerEnrollmentCookie(sessionValue, browserauth.BrowserAuthGeneralSessionTokenBytes)
	if !ok {
		return nil, nil, false
	}
	csrfToken, ok := decodeOwnerEnrollmentCookie(csrfValue, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	if !ok || subtle.ConstantTimeCompare(sessionToken, csrfToken) == 1 {
		return nil, nil, false
	}
	csrfHeader, ok := exactSingletonHeaderValue(request, "X-CSRF-Token")
	if !ok {
		return nil, nil, false
	}
	presentedCSRF, ok := decodeOwnerEnrollmentCookie(csrfHeader, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	if !ok || subtle.ConstantTimeCompare(presentedCSRF, csrfToken) != 1 {
		return nil, nil, false
	}
	return sessionToken, csrfToken, true
}

func decodeOwnerEnrollmentCookie(value string, wantBytes uint64) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return decoded, err == nil && base64.RawURLEncoding.EncodeToString(decoded) == value && uint64(len(decoded)) == wantBytes
}

func exactSingletonHeaderValue(request *http.Request, name string) (string, bool) {
	values := request.Header.Values(name)
	if len(values) != 1 || strings.Contains(values[0], ",") {
		return "", false
	}
	return values[0], true
}

func exactNonEmptyVisibleHeader(request *http.Request, name string) (string, bool) {
	value, ok := exactSingletonHeaderValue(request, name)
	if !ok || value == "" {
		return "", false
	}
	for _, character := range []byte(value) {
		if character < '!' || character > '~' {
			return "", false
		}
	}
	return value, true
}

func validOwnerEnrollmentLocator(value string) bool {
	if uint64(len(value)) != deviceauthv2.DeviceAuthenticationV2LocatorCodeCharacters {
		return false
	}
	for _, character := range []byte(value) {
		if !strings.ContainsRune("0123456789ABCDEFGHJKMNPQRSTVWXYZ", rune(character)) {
			return false
		}
	}
	return true
}

func validOwnerEnrollmentProjection(projection endpoint.ClaimProjection) bool {
	return canonicalid.Valid(projection.ClaimID) && projection.Status == "proof_verified" &&
		uint64(len(projection.KeyFingerprint)) == deviceauthv2.DeviceAuthenticationV2DigestBytes &&
		validOwnerEnrollmentText(projection.ProposedName, deviceauthv2.DeviceAuthenticationV2DeviceNameUTF8Bytes, true) &&
		validOwnerEnrollmentText(projection.ProposedPlacement, deviceauthv2.DeviceAuthenticationV2PlacementUTF8Bytes, false)
}

func validOwnerEnrollmentText(value string, maximum uint64, required bool) bool {
	if !utf8.ValidString(value) || uint64(len(value)) > maximum || (required && value == "") {
		return false
	}
	for _, character := range value {
		if character <= 0x1f || (character >= 0x7f && character <= 0x9f) {
			return false
		}
	}
	return true
}

func ownerEnrollmentProjectionResponse(projection endpoint.ClaimProjection) ownerEnrollmentLookupResponse {
	var placement *string
	if projection.ProposedPlacement != "" {
		placement = &projection.ProposedPlacement
	}
	return ownerEnrollmentLookupResponse{
		ClaimID: projection.ClaimID, Status: projection.Status, KeyFingerprint: base64.RawURLEncoding.EncodeToString(projection.KeyFingerprint),
		ProposedDeviceName: projection.ProposedName, ProposedPlacement: placement,
	}
}

type ownerEnrollmentLookupResponse struct {
	ClaimID            string  `json:"claimId"`
	Status             string  `json:"status"`
	KeyFingerprint     string  `json:"keyFingerprint"`
	ProposedDeviceName string  `json:"proposedDeviceName"`
	ProposedPlacement  *string `json:"proposedPlacement"`
}

func writeOwnerEnrollmentFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrOwnerEnrollmentForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, ErrOwnerEnrollmentNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, ErrOwnerEnrollmentInvalidState):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
