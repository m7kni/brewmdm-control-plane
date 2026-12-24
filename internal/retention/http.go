package retention

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// RuntimePolicyBrowserSession is produced only after the integration adapter
// authorizes the paired credentials specifically as a general browser session.
type RuntimePolicyBrowserSession struct {
	ID     string
	UserID string
}

type RuntimePolicyHTTPSessions interface {
	AuthorizeRuntimePolicySession(context.Context, []byte, []byte) (RuntimePolicyBrowserSession, error)
}

type RuntimePolicyHTTPService interface {
	ReadForOwner(context.Context, string, string) (RuntimePolicy, error)
	PreviewForOwner(context.Context, string, string) (RetentionPreview, error)
	Update(context.Context, RuntimePolicyUpdateRequest) (RuntimePolicyUpdateResult, error)
}

type RuntimePolicyHTTPConfig struct {
	WrapRead       func(http.HandlerFunc) http.Handler
	WrapMutation   func(http.HandlerFunc) http.Handler
	Sessions       RuntimePolicyHTTPSessions
	Policy         RuntimePolicyHTTPService
	ExpectedOrigin string
}

// MountRuntimePolicyHTTPRoutes freezes the Owner surface at one revisioned
// singleton resource. Router/OpenAPI/telemetry aggregation belongs to
// internal/httpapi.
func MountRuntimePolicyHTTPRoutes(router chi.Router, config RuntimePolicyHTTPConfig) error {
	if router == nil || config.Sessions == nil || config.Policy == nil || !validRuntimePolicyOrigin(config.ExpectedOrigin) {
		return errors.New("retention runtime policy HTTP dependencies are invalid")
	}
	routes := runtimePolicyHTTPRoutes{config: config}
	wrap := config.WrapRead
	if wrap == nil {
		wrap = func(handler http.HandlerFunc) http.Handler { return handler }
	}
	router.Method(http.MethodGet, "/api/v1/retention/policy", wrap(routes.get))
	router.Method(http.MethodGet, "/api/v1/retention/preview", wrap(routes.preview))
	if config.WrapMutation == nil {
		router.Post("/api/v1/retention/policy", routes.update)
	} else {
		router.Method(http.MethodPost, "/api/v1/retention/policy", config.WrapMutation(routes.update))
	}
	return nil
}

func (routes runtimePolicyHTTPRoutes) preview(writer http.ResponseWriter, request *http.Request) {
	if !routes.validGET(request) {
		writeRuntimePolicyError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.authorize(writer, request)
	if !ok {
		return
	}
	preview, err := routes.config.Policy.PreviewForOwner(request.Context(), session.UserID, session.ID)
	if err != nil {
		if errors.Is(err, ErrRuntimePolicyForbidden) {
			writeRuntimePolicyError(writer, http.StatusForbidden, "forbidden")
		} else {
			writeRuntimePolicyError(writer, http.StatusServiceUnavailable, "unavailable")
		}
		return
	}
	writeRuntimePolicyJSON(writer, http.StatusOK, preview)
}

type runtimePolicyHTTPRoutes struct{ config RuntimePolicyHTTPConfig }

func (routes runtimePolicyHTTPRoutes) get(writer http.ResponseWriter, request *http.Request) {
	if !routes.validGET(request) {
		writeRuntimePolicyError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.authorize(writer, request)
	if !ok {
		return
	}
	policy, err := routes.config.Policy.ReadForOwner(request.Context(), session.UserID, session.ID)
	if err != nil {
		if errors.Is(err, ErrRuntimePolicyForbidden) {
			writeRuntimePolicyError(writer, http.StatusForbidden, "forbidden")
		} else {
			writeRuntimePolicyError(writer, http.StatusServiceUnavailable, "unavailable")
		}
		return
	}
	writeRuntimePolicyJSON(writer, http.StatusOK, OwnerRuntimePolicyResponse(policy))
}

// OwnerRuntimePolicyResponse is the server-owned public Owner policy wrapper.
// The console fixture generator uses it instead of mirroring its field shape.
func OwnerRuntimePolicyResponse(policy RuntimePolicy) any {
	return map[string]RuntimePolicy{"policy": policy}
}

func (routes runtimePolicyHTTPRoutes) update(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeRuntimePolicyError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	idempotencyKey, ok := exactVisibleRuntimePolicyHeader(request, "Idempotency-Key")
	if !ok {
		writeRuntimePolicyError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.authorize(writer, request)
	if !ok {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(browserauth.BrowserAuthOuterIngressBytes)+1))
	if err != nil || int64(len(raw)) > int64(browserauth.BrowserAuthOuterIngressBytes) {
		writeRuntimePolicyError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	expectedRevision, selection, ok := decodeRuntimePolicyMutation(raw)
	if !ok {
		writeRuntimePolicyError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	actor := auth.ReadActor(request.Context(), session.UserID, session.ID)
	updateRequest, err := newRuntimePolicyUpdateRequest(actor, expectedRevision, idempotencyKey, selection)
	if err != nil {
		writeRuntimePolicyError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	result, err := routes.config.Policy.Update(request.Context(), updateRequest)
	if err != nil {
		switch {
		case errors.Is(err, ErrRuntimePolicyForbidden):
			writeRuntimePolicyError(writer, http.StatusForbidden, "forbidden")
		case errors.Is(err, ErrRuntimePolicyConflict):
			writeRuntimePolicyError(writer, http.StatusConflict, "invalid-state")
		default:
			writeRuntimePolicyError(writer, http.StatusServiceUnavailable, "unavailable")
		}
		return
	}
	writeRuntimePolicyJSON(writer, http.StatusOK, result)
}

// authorize answers the request itself when the session does not pass: 503 when
// the server could not check it, otherwise 401.
func (routes runtimePolicyHTTPRoutes) authorize(writer http.ResponseWriter, request *http.Request) (RuntimePolicyBrowserSession, bool) {
	if actor, ok := auth.AdmittedAgent(request.Context()); ok {
		return RuntimePolicyBrowserSession{UserID: actor.UserID}, true
	}
	refuse := func() (RuntimePolicyBrowserSession, bool) {
		writeRuntimePolicyError(writer, http.StatusUnauthorized, "unauthorized")
		return RuntimePolicyBrowserSession{}, false
	}
	sessionToken, csrfToken, ok := runtimePolicyBrowserCredentials(request)
	if !ok {
		return refuse()
	}
	session, err := routes.config.Sessions.AuthorizeRuntimePolicySession(request.Context(), sessionToken, csrfToken)
	if auth.SessionOutage(err) {
		writeRuntimePolicyError(writer, http.StatusServiceUnavailable, "unavailable")
		return RuntimePolicyBrowserSession{}, false
	}
	if err != nil {
		return refuse()
	}
	if _, err := canonicalRuntimePolicyUUID(session.ID); err != nil {
		return refuse()
	}
	if _, err := canonicalRuntimePolicyUUID(session.UserID); err != nil {
		return refuse()
	}
	return session, true
}

func (routes runtimePolicyHTTPRoutes) validGET(request *http.Request) bool {
	if request == nil || request.Body == nil || request.ContentLength > 0 || len(request.TransferEncoding) != 0 || len(request.URL.Query()) != 0 {
		return false
	}
	originValues := request.Header.Values("Origin")
	validOrigin := len(originValues) == 0 || exactRuntimePolicyHeader(request, "Origin", routes.config.ExpectedOrigin)
	_, agent := auth.AdmittedAgent(request.Context())
	browser := exactRuntimePolicyHeader(request, "Sec-Fetch-Site", "same-origin") && exactRuntimePolicyHeader(request, "Sec-Fetch-Mode", "cors")
	return validOrigin && (agent || browser) &&
		!runtimePolicyHeaderPresent(request, "Content-Type") && !runtimePolicyHeaderPresent(request, "Content-Encoding") && !runtimePolicyHeaderPresent(request, "Idempotency-Key")
}

func (routes runtimePolicyHTTPRoutes) validMutation(request *http.Request) bool {
	if request == nil || request.Body == nil || len(request.TransferEncoding) != 0 ||
		!exactRuntimePolicyHeader(request, "Content-Type", "application/json") || runtimePolicyHeaderPresent(request, "Content-Encoding") {
		return false
	}
	if _, agent := auth.AdmittedAgent(request.Context()); agent {
		return !runtimePolicyHeaderPresent(request, "Origin") && !runtimePolicyHeaderPresent(request, "Sec-Fetch-Site") && !runtimePolicyHeaderPresent(request, "Sec-Fetch-Mode")
	}
	return exactRuntimePolicyHeader(request, "Origin", routes.config.ExpectedOrigin) &&
		exactRuntimePolicyHeader(request, "Sec-Fetch-Site", "same-origin") && exactRuntimePolicyHeader(request, "Sec-Fetch-Mode", "cors")
}

func decodeRuntimePolicyMutation(raw []byte) (uint64, RuntimePolicySelection, bool) {
	fields, ok := decodeRuntimePolicyObject(raw, []string{"expectedRevision", "rawEvidenceRetentionDays", "historyRetentionDays", "maintenanceCadenceSeconds", "maintenanceBatchSize"})
	if !ok {
		return 0, RuntimePolicySelection{}, false
	}
	values := make(map[string]uint64, len(fields))
	for name, field := range fields {
		value, err := strconv.ParseUint(string(field), 10, 64)
		if err != nil {
			return 0, RuntimePolicySelection{}, false
		}
		values[name] = value
	}
	selection := RuntimePolicySelection{
		RawEvidenceRetentionDays: values["rawEvidenceRetentionDays"], HistoryRetentionDays: values["historyRetentionDays"],
		MaintenanceCadenceSeconds: values["maintenanceCadenceSeconds"], MaintenanceBatchSize: values["maintenanceBatchSize"],
	}
	return values["expectedRevision"], selection, values["expectedRevision"] > 0 && validRuntimePolicySelection(selection)
}

func decodeRuntimePolicyObject(raw []byte, required []string) (map[string]json.RawMessage, bool) {
	if len(raw) == 0 || !utf8.Valid(raw) {
		return nil, false
	}
	allowed := make(map[string]struct{}, len(required))
	for _, name := range required {
		allowed[name] = struct{}{}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage, len(required))
	for decoder.More() {
		token, err := decoder.Token()
		name, nameOK := token.(string)
		if err != nil || !nameOK {
			return nil, false
		}
		if _, known := allowed[name]; !known {
			return nil, false
		}
		if _, duplicate := fields[name]; duplicate {
			return nil, false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, false
		}
		fields[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) || len(fields) != len(required) {
		return nil, false
	}
	return fields, true
}

func runtimePolicyBrowserCredentials(request *http.Request) ([]byte, []byte, bool) {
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
	csrfHeaders := request.Header.Values("X-CSRF-Token")
	if sessionCount != 1 || csrfCount != 1 || len(csrfHeaders) != 1 || strings.Contains(csrfHeaders[0], ",") || csrfHeaders[0] != csrfValue {
		return nil, nil, false
	}
	session, sessionOK := decodeRuntimePolicyCredential(sessionValue, browserauth.BrowserAuthGeneralSessionTokenBytes)
	csrf, csrfOK := decodeRuntimePolicyCredential(csrfValue, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	return session, csrf, sessionOK && csrfOK && subtle.ConstantTimeCompare(session, csrf) != 1
}

func decodeRuntimePolicyCredential(value string, want uint64) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return decoded, err == nil && base64.RawURLEncoding.EncodeToString(decoded) == value && uint64(len(decoded)) == want
}

func exactRuntimePolicyHeader(request *http.Request, name, expected string) bool {
	values := request.Header.Values(name)
	return len(values) == 1 && values[0] == expected && !strings.Contains(values[0], ",")
}

func exactVisibleRuntimePolicyHeader(request *http.Request, name string) (string, bool) {
	values := request.Header.Values(name)
	if len(values) != 1 || !validVisibleRuntimePolicyKey(values[0]) {
		return "", false
	}
	return values[0], true
}

func runtimePolicyHeaderPresent(request *http.Request, name string) bool {
	return len(request.Header.Values(name)) != 0
}

func validRuntimePolicyOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.String() == value
}

func writeRuntimePolicyError(writer http.ResponseWriter, status int, code string) {
	writeRuntimePolicyJSON(writer, status, map[string]string{"error": code})
}

func writeRuntimePolicyJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
