package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
)

type ConfigurableRetentionService interface {
	CurrentForOwner(context.Context, auth.Session) (retentionpolicy.OwnerView, error)
	Update(context.Context, retentionpolicy.UpdateRequest) (retentionpolicy.Policy, error)
}

type ConfigurableRetentionRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        ConfigurableRetentionService
	ExpectedOrigin string
}

func MountConfigurableRetentionRoutes(router chi.Router, config ConfigurableRetentionRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("configurable retention route dependencies are invalid")
	}
	routes := configurableRetentionRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/governance/retention-policy", agentOperation{authz.GovernanceRead, routes.read})
	router.Method(http.MethodPut, "/api/v1/governance/retention-policy", agentOperation{authz.GovernanceMutate, routes.update})
	return nil
}

type configurableRetentionRoutes struct {
	config  ConfigurableRetentionRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes configurableRetentionRoutes) read(writer http.ResponseWriter, request *http.Request) {
	if request.ContentLength > 0 || len(request.URL.Query()) != 0 || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		configurableRetentionError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin {
		configurableRetentionError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.Service.CurrentForOwner(request.Context(), session)
	if err != nil {
		if errors.Is(err, retentionpolicy.ErrForbidden) {
			configurableRetentionError(writer, http.StatusForbidden, "forbidden")
		} else {
			configurableRetentionError(writer, http.StatusServiceUnavailable, "unavailable")
		}
		return
	}
	configurableRetentionJSON(writer, http.StatusOK, view)
}

type configurableRetentionMutation struct {
	ExpectedRevision  uint64             `json:"expectedRevision"`
	Reason            string             `json:"reason"`
	ConfirmShortening bool               `json:"confirmShortening"`
	Changes           map[string]*uint64 `json:"changes"`
}

func (routes configurableRetentionRoutes) update(writer http.ResponseWriter, request *http.Request) {
	keys := request.Header.Values("Idempotency-Key")
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || len(keys) != 1 || strings.Contains(keys[0], ",") || request.Header.Get("Content-Type") != "application/json" {
		configurableRetentionError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	decoder := json.NewDecoder(io.LimitReader(request.Body, 64*1024))
	decoder.DisallowUnknownFields()
	var mutation configurableRetentionMutation
	if decoder.Decode(&mutation) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		configurableRetentionError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	changes := make(map[retentionpolicy.Class]*uint64, len(mutation.Changes))
	for class, days := range mutation.Changes {
		changes[retentionpolicy.Class(class)] = days
	}
	update, err := retentionpolicy.NewUpdateForActor(session, mutation.ExpectedRevision, keys[0], mutation.Reason, mutation.ConfirmShortening, changes)
	if err != nil {
		configurableRetentionError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	policy, err := routes.config.Service.Update(request.Context(), update)
	if err != nil {
		switch {
		case errors.Is(err, retentionpolicy.ErrForbidden):
			configurableRetentionError(writer, http.StatusForbidden, "forbidden")
		case errors.Is(err, retentionpolicy.ErrConflict):
			configurableRetentionError(writer, http.StatusConflict, "invalid-state")
		case errors.Is(err, retentionpolicy.ErrShorteningConfirmationRequired):
			configurableRetentionError(writer, http.StatusConflict, "shortening-confirmation-required")
		default:
			configurableRetentionError(writer, http.StatusServiceUnavailable, "unavailable")
		}
		return
	}
	configurableRetentionJSON(writer, http.StatusOK, map[string]any{"policy": policy})
}

func configurableRetentionError(writer http.ResponseWriter, status int, code string) {
	configurableRetentionJSON(writer, status, map[string]string{"error": code})
}

func configurableRetentionJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
