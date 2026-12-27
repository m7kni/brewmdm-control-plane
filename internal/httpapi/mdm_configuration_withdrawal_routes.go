package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// MDMConfigurationWithdrawalService withdraws one configuration from every
// direct, layer and cohort target as one audited operation.
type MDMConfigurationWithdrawalService interface {
	WithdrawAll(context.Context, auth.Session, cohort.WithdrawalRequest, string) (cohort.WithdrawalResult, error)
	PreviewWithdrawal(context.Context, auth.Session, cohort.WithdrawalRequest) (cohort.WithdrawalPreview, error)
}

type mdmConfigurationArchiver interface {
	Archive(context.Context, auth.Session, string, string) error
}

type MDMConfigurationWithdrawalRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        MDMConfigurationWithdrawalService
	ExpectedOrigin string
}

// MDMConfigurationWithdrawalPath is the one owner route. Authority is the
// existing withdraw capability (operations.create on a fresh session),
// enforced by the service in the operation's own transaction.
const MDMConfigurationWithdrawalPath = "/api/v1/mdm/configuration-withdrawals"

// MDMConfigurationWithdrawalPreviewPath reads the exact target set first. Its
// authority is the cohort preview's: operations.read.
const MDMConfigurationWithdrawalPreviewPath = MDMConfigurationWithdrawalPath + "/preview"

// MDMConfigurationArchivePath addresses a single library item by its current ID.
const MDMConfigurationArchivePath = "/api/v1/mdm/builder/library/{kind}/{configurationId}"

var mdmConfigurationWithdrawalSchema = strictObject{fields: map[string]strictRule{"declarationId": {kind: strictString}, "payloadIdentifier": {kind: strictString}, "previewId": {kind: strictString}, "setToken": {kind: strictString}}, required: required("previewId", "setToken")}

func MountMDMConfigurationWithdrawalRoutes(router chi.Router, config MDMConfigurationWithdrawalRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("complete configuration withdrawal route dependencies required")
	}
	routes := mdmConfigurationWithdrawalRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodPost, MDMConfigurationWithdrawalPath, agentOperation{authz.OperationsCreate, routes.withdraw})
	router.Method(http.MethodGet, MDMConfigurationWithdrawalPreviewPath, agentOperation{authz.OperationsRead, routes.preview})
	router.Method(http.MethodDelete, MDMConfigurationArchivePath, agentOperation{authz.OperationsCreate, routes.archive})
	return nil
}

type mdmConfigurationWithdrawalRoutes struct {
	config  MDMConfigurationWithdrawalRoutesConfig
	browser ownerEnrollmentRoutes
}

func (r mdmConfigurationWithdrawalRoutes) archive(w http.ResponseWriter, request *http.Request) {
	id, kind := chi.URLParam(request, "configurationId"), chi.URLParam(request, "kind")
	if !canonicalid.Valid(id) || (kind != "declaration" && kind != "profile") || !validBodylessBrowserMutation(request, r.config.ExpectedOrigin) {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	service, ok := r.config.Service.(mdmConfigurationArchiver)
	if !ok {
		writeFailure(w, FailureSet{Dependency: cohort.ErrUnavailable})
		return
	}
	if err := service.Archive(request.Context(), session, kind, id); err != nil {
		code, message := http.StatusServiceUnavailable, "archive-unavailable"
		switch {
		case errors.Is(err, cohort.ErrForbidden):
			code, message = http.StatusForbidden, "archive-forbidden"
		case errors.Is(err, pgx.ErrNoRows):
			code, message = http.StatusNotFound, "archive-not-found"
		case errors.Is(err, cohort.ErrConfigurationInUse), errors.Is(err, cohort.ErrInvalid):
			code, message = http.StatusConflict, "configuration-in-use"
		case errors.Is(err, cohort.ErrConflict):
			code, message = http.StatusConflict, "archive-reload-required"
		}
		writeNoStoreJSON(w, code, map[string]string{"error": message})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (r mdmConfigurationWithdrawalRoutes) withdraw(w http.ResponseWriter, request *http.Request) {
	// A mutating POST: CSRF, same-origin, JSON and an Idempotency-Key of at
	// least 16 characters, the contract of every owner mutation.
	key, ok := (mdmLayerRoutes{config: MDMLayerRoutesConfig{ExpectedOrigin: r.config.ExpectedOrigin}}).mutationRequest(request)
	if !ok {
		layerBadRequest(w)
		return
	}
	// The closed grammar plus one bounded inline acknowledgement array, as on
	// every other deadline-bearing mutation.
	fields, acknowledgements, ok := declarationDeadlineBody(w, request, mdmConfigurationWithdrawalSchema)
	if !ok {
		return
	}
	input := cohort.WithdrawalRequest{DeadlineAcknowledgements: acknowledgements}
	var present bool
	if input.PreviewID, present = decodeJSONString(fields["previewId"]); !present || !canonicalid.Valid(input.PreviewID) {
		layerBadRequest(w)
		return
	}
	if input.SetToken, present = decodeJSONString(fields["setToken"]); !present || len(input.SetToken) != 64 {
		layerBadRequest(w)
		return
	}
	if raw, has := fields["declarationId"]; has {
		if input.DeclarationID, present = decodeJSONString(raw); !present || !canonicalid.Valid(input.DeclarationID) {
			layerBadRequest(w)
			return
		}
	}
	if raw, has := fields["payloadIdentifier"]; has {
		if input.PayloadIdentifier, present = decodeJSONString(raw); !present || input.PayloadIdentifier == "" {
			layerBadRequest(w)
			return
		}
	}
	// Exactly one configuration reference.
	if (input.DeclarationID == "") == (input.PayloadIdentifier == "") {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Service.WithdrawAll(request.Context(), session, input, key)
	if err != nil {
		writeWithdrawalFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}

// preview reads the exact target set: the count per kind, the devices and the
// set token the withdrawal must present. It changes nothing.
func (r mdmConfigurationWithdrawalRoutes) preview(w http.ResponseWriter, request *http.Request) {
	if request == nil || request.URL == nil || request.URL.ForceQuery || !emptyBody(request) || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		layerBadRequest(w)
		return
	}
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(query) != 1 {
		layerBadRequest(w)
		return
	}
	input := cohort.WithdrawalRequest{}
	for name, values := range query {
		if len(values) != 1 || values[0] == "" {
			layerBadRequest(w)
			return
		}
		switch name {
		case "declarationId":
			if !canonicalid.Valid(values[0]) {
				layerBadRequest(w)
				return
			}
			input.DeclarationID = values[0]
		case "payloadIdentifier":
			input.PayloadIdentifier = values[0]
		default:
			layerBadRequest(w)
			return
		}
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Service.PreviewWithdrawal(request.Context(), session, input)
	if err != nil {
		writeWithdrawalFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}

// writeWithdrawalFailure answers a refused withdrawal. An update-deadline
// refusal also names the extensions to acknowledge and the fingerprint of the
// mutation to acknowledge them for: the same challenge the declaration and
// cohort routes give, so the caller resubmits the same request with approvals.
func writeWithdrawalFailure(w http.ResponseWriter, err error) {
	code, message := withdrawalFailure(err)
	var deadline *updateenforcement.Conflict
	if errors.As(err, &deadline) {
		required := deadline.Required
		if required == nil {
			required = []updateenforcement.Extension{}
		}
		writeNoStoreJSON(w, code, map[string]any{"error": message, "deadlineExtensions": required, "deadlineMutationFingerprint": deadline.MutationFingerprint})
		return
	}
	writeNoStoreJSON(w, code, map[string]string{"error": message})
}

func withdrawalFailure(err error) (int, string) {
	var deadline *updateenforcement.Conflict
	var owned *codeownership.Conflict
	switch {
	case errors.As(err, &owned):
		return http.StatusConflict, "withdrawal-code-owned"
	case errors.As(err, &deadline):
		return http.StatusConflict, "withdrawal-blocked-by-update-deadline"
	case errors.Is(err, pgx.ErrNoRows):
		return http.StatusNotFound, "withdrawal-not-found"
	case errors.Is(err, cohort.ErrInvalid):
		return http.StatusBadRequest, "invalid-withdrawal-request"
	case errors.Is(err, cohort.ErrTooLarge):
		return http.StatusConflict, "withdrawal-too-large"
	case errors.Is(err, cohort.ErrIdempotencyMismatch):
		return http.StatusUnprocessableEntity, "withdrawal-idempotency-mismatch"
	case errors.Is(err, cohort.ErrRemovalRights):
		return http.StatusForbidden, "withdrawal-removal-rights"
	case errors.Is(err, cohort.ErrForbidden):
		return http.StatusForbidden, "withdrawal-forbidden"
	case errors.Is(err, cohort.ErrLayerClaimCited):
		return http.StatusConflict, "withdrawal-layer-claim-cited"
	case errors.Is(err, cohort.ErrConflict):
		return http.StatusConflict, "withdrawal-preview-stale"
	case errors.Is(err, cohort.ErrBlocked):
		return http.StatusConflict, "withdrawal-target-blocked"
	}
	return http.StatusServiceUnavailable, "withdrawal-unavailable"
}
