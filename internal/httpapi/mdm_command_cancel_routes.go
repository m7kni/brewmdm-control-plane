package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

const (
	mdmCancelOnePath = "/api/v1/mdm/enrolments/{enrolmentId}/commands/{commandUuid}/cancel"
	mdmCancelAllPath = "/api/v1/mdm/enrolments/{enrolmentId}/commands/cancel-pending"
)

type MDMCommandCancelRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        *command.Cancellation
	ExpectedOrigin string
}

func MountMDMCommandCancelRoutes(router chi.Router, config MDMCommandCancelRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM command cancellation requires browser dependencies and HTTPS origin")
	}
	browser := ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}
	cancel := func(all bool) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			enrolment := chi.URLParam(request, "enrolmentId")
			commandUUID := chi.URLParam(request, "commandUuid")
			if !canonicalid.Valid(enrolment) || enrolment == uuid.Nil.String() ||
				(!all && (!canonicalid.Valid(commandUUID) || commandUUID == uuid.Nil.String())) ||
				request.URL.RawQuery != "" || request.URL.ForceQuery || !browser.validSchemaRequest(request) ||
				headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			session, ok := browser.authorizeRequest(writer, request)
			if !ok {
				return
			}
			if _, ok := browser.strictBody(writer, request, strictObject{}); !ok {
				return
			}
			var count int
			var err error
			if all {
				count, err = config.Service.CancelAll(request.Context(), session, uuid.MustParse(enrolment))
			} else {
				count, err = config.Service.Cancel(request.Context(), session, uuid.MustParse(enrolment), uuid.MustParse(commandUUID))
			}
			switch {
			case err == nil:
				writeNoStoreJSON(writer, http.StatusOK, map[string]int{"cancelledCount": count})
			case errors.Is(err, command.ErrCancelForbidden):
				writeFailure(writer, FailureSet{Authorization: err})
			case errors.Is(err, command.ErrNotPending):
				writeFailure(writer, FailureSet{State: err})
			default:
				writeFailure(writer, FailureSet{Dependency: err})
			}
		}
	}
	router.Method(http.MethodPost, mdmCancelOnePath, agentOperation{authz.MDMCommandsCancel, cancel(false)})
	router.Method(http.MethodPost, mdmCancelAllPath, agentOperation{authz.MDMCommandsCancel, cancel(true)})
	return nil
}

func addMDMCommandCancelOpenAPI(document map[string]any) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	parameter := func(name string) map[string]any {
		return map[string]any{"name": name, "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	}
	for _, path := range []string{mdmCancelOnePath, mdmCancelAllPath} {
		parameters := []any{parameter("enrolmentId")}
		summary := "Cancel all pending MDM commands for an enrolment"
		if path == mdmCancelOnePath {
			parameters = append(parameters, parameter("commandUuid"))
			summary = "Cancel one pending MDM command"
		}
		paths[path] = map[string]any{"post": map[string]any{
			"summary":     summary,
			"description": "Requires device.commands.cancel and same-origin JSON with CSRF or an admitted agent credential. Only queued commands, including deferred commands not re-offered after NotNow, are cancelled. A command already in flight cannot be recalled.",
			"parameters":  parameters,
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false}}}},
			"responses": map[string]any{
				"200": map[string]any{"description": "Cancellation count", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"cancelledCount"}, map[string]any{"cancelledCount": map[string]any{"type": "integer", "minimum": 0}})}}},
				"400": map[string]any{"description": "Invalid request"},
				"401": map[string]any{"description": "Invalid session or CSRF"},
				"403": map[string]any{"description": "Cancellation capability required"},
				"409": map[string]any{"description": "No matching pending command or enrolment"},
				"503": map[string]any{"description": "Unavailable"},
			},
		}}
	}
}
