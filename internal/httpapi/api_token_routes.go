package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

type APITokenBrowserService interface {
	Mint(context.Context, auth.Session, apitoken.MintInput) (apitoken.Minted, error)
	Rotate(context.Context, auth.Session, string) (apitoken.Rotation, error)
	List(context.Context, auth.Session) ([]apitoken.Token, error)
	ListAuditEvents(context.Context, auth.Session) ([]apitoken.AuditEvent, error)
	Revoke(context.Context, auth.Session, string) error
}

type APITokenRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        APITokenBrowserService
	ExpectedOrigin string
}

// MountAPITokenRoutes contributes the console's API token management routes.
func MountAPITokenRoutes(router chi.Router, config APITokenRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("API token routes require browser sessions, service, and canonical HTTPS origin")
	}
	routes := apiTokenRoutes{browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service}
	router.Method(http.MethodGet, "/api/v1/access/api-tokens", agentOperation{authz.AccessRead, routes.list})
	router.Method(http.MethodGet, "/api/v1/access/api-token-audit-events", agentOperation{authz.AccessRead, routes.listAuditEvents})
	router.Post("/api/v1/access/api-tokens", routes.mint)
	router.Post("/api/v1/access/api-tokens/{tokenId}/rotate", routes.rotate)
	router.Delete("/api/v1/access/api-tokens/{tokenId}", routes.revoke)
	return nil
}

func (routes apiTokenRoutes) listAuditEvents(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Query().Encode() != "" || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	events, err := routes.service.ListAuditEvents(request.Context(), session)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"items": events})
}

type apiTokenRoutes struct {
	browser ownerEnrollmentRoutes
	service APITokenBrowserService
}

func (routes apiTokenRoutes) list(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Query().Encode() != "" || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	tokens, err := routes.service.List(request.Context(), session)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"items": tokens})
}

var apiTokenActionScopeSchema = strictObject{
	fields: map[string]strictRule{
		"kind":           {kind: strictString},
		"deviceGroupIds": {kind: strictStringArray},
	},
	required: required("kind"),
}

var apiTokenPreauthorizationGrantSchema = strictObject{
	fields: map[string]strictRule{
		"targetGroupId":          {kind: strictString},
		"endpointUpdateVariant":  {kind: strictString},
		"placement":              {kind: strictNullableString},
		"maximumLifetimeSeconds": {kind: strictNumber},
	},
	required: required("targetGroupId", "endpointUpdateVariant", "placement", "maximumLifetimeSeconds"),
}

func (routes apiTokenRoutes) mint(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" || request.URL.ForceQuery || !routes.browser.validSchemaRequest(request) || headerPresent(request, "Authorization") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, 4097))
	if err != nil || len(raw) > 4096 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	// Check presence, not length: even an empty scopes array cannot be
	// combined with selected actions. The service checks the action set and
	// live issuer rights in the same transaction as issuance.
	fields, err := decodeStrictObject(raw, strictObject{
		fields: map[string]strictRule{
			"name":                  {kind: strictString},
			"scopes":                {kind: strictStringArray},
			"actions":               {kind: strictStringArray},
			"scope":                 {kind: strictObjectKind, object: apiTokenActionScopeSchema},
			"expiresAt":             {kind: strictString},
			"preauthorizationGrant": {kind: strictObjectKind, object: apiTokenPreauthorizationGrantSchema},
		},
		required: required("name", "expiresAt"),
	})
	var input apitoken.MintInput
	var timestamp string
	if err != nil || json.Unmarshal(fields["name"], &input.Name) != nil || json.Unmarshal(fields["expiresAt"], &timestamp) != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if scopes, legacy := fields["scopes"]; legacy {
		if fields["actions"] != nil || fields["scope"] != nil || json.Unmarshal(scopes, &input.Scopes) != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
	} else {
		var scope apitoken.ActionScope
		if fields["preauthorizationGrant"] != nil || json.Unmarshal(fields["actions"], &input.Actions) != nil || len(input.Actions) == 0 || json.Unmarshal(fields["scope"], &scope) != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		validScope := (scope.Kind == "fleet" && scope.DeviceGroupIDs == nil) || (scope.Kind == "groups" && len(scope.DeviceGroupIDs) > 0)
		if !validScope {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		input.Scope = &scope
	}
	if rawGrant, hasGrant := fields["preauthorizationGrant"]; hasGrant {
		grant, ok := parseAPITokenPreauthorizationGrant(rawGrant)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		input.PreauthorizationGrant = grant
	}
	input.ExpiresAt, err = time.Parse(time.RFC3339, timestamp)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	minted, err := routes.service.Mint(request.Context(), session, input)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, map[string]any{"token": minted.Token, "secret": minted.Secret})
}

func parseAPITokenPreauthorizationGrant(raw json.RawMessage) (*apitoken.PreauthorizationGrant, bool) {
	fields, err := decodeStrictObject(raw, apiTokenPreauthorizationGrantSchema)
	if err != nil {
		return nil, false
	}
	var targetGroupID, variant string
	if json.Unmarshal(fields["targetGroupId"], &targetGroupID) != nil || json.Unmarshal(fields["endpointUpdateVariant"], &variant) != nil {
		return nil, false
	}
	var placement *string
	if strings.TrimSpace(string(fields["placement"])) != "null" {
		var value string
		if json.Unmarshal(fields["placement"], &value) != nil {
			return nil, false
		}
		placement = &value
	}
	lifetimeRaw := strings.TrimSpace(string(fields["maximumLifetimeSeconds"]))
	lifetime, err := strconv.ParseInt(lifetimeRaw, 10, 32)
	if err != nil || strconv.FormatInt(lifetime, 10) != lifetimeRaw ||
		lifetime < int64(apitoken.PreauthorizationGrantMinimumLifetimeSeconds) ||
		lifetime > int64(apitoken.PreauthorizationGrantMaximumLifetimeSeconds) {
		return nil, false
	}
	return &apitoken.PreauthorizationGrant{
		TargetGroupID:          targetGroupID,
		EndpointUpdateVariant:  variant,
		Placement:              placement,
		MaximumLifetimeSeconds: int32(lifetime), // #nosec G115 -- bounded above to 60..86400.
	}, true
}

func (routes apiTokenRoutes) rotate(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" || request.URL.ForceQuery || headerPresent(request, "Authorization") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || !ownerTransportHeader(request, "Origin", routes.browser.expectedOrigin) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || !canonicalid.Valid(chi.URLParam(request, "tokenId")) || !emptyBody(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.Rotate(request.Context(), session, chi.URLParam(request, "tokenId"))
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, map[string]any{
		"token": result.Token, "secret": result.Secret, "previousExpiresAt": result.PreviousExpiresAt,
	})
}

func (routes apiTokenRoutes) revoke(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Query().Encode() != "" || headerPresent(request, "Authorization") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || !ownerTransportHeader(request, "Origin", routes.browser.expectedOrigin) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || !canonicalid.Valid(chi.URLParam(request, "tokenId")) || !emptyBody(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.service.Revoke(request.Context(), session, chi.URLParam(request, "tokenId")); err != nil {
		routes.failure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes apiTokenRoutes) failure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, apitoken.ErrLifetimeExceeded):
		writeFailure(writer, FailureSet{Schema: err, Parameter: "expiresAt"})
	case errors.Is(err, apitoken.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, apitoken.ErrUnauthorized):
		writeFailure(writer, FailureSet{Authentication: err})
	case errors.Is(err, apitoken.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, apitoken.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, apitoken.ErrNotRotatable):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
