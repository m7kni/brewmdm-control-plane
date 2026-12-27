package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
)

type MDMRemoteOperationsRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        *remoteops.Service
	ExpectedOrigin string
}

func MountMDMRemoteOperationsRoutes(router chi.Router, config MDMRemoteOperationsRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM remote operations require browser dependencies and HTTPS origin")
	}
	browser := ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}
	handler := func(writer http.ResponseWriter, request *http.Request) {
		if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		id, err := canonicalid.Read(chi.URLParam(request, "enrolmentId"))
		if err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		fields, ok := browser.strictBody(writer, request, strictObject{fields: map[string]strictRule{"command": {kind: strictString}, "userName": {kind: strictString}}, required: required("command")})
		if !ok {
			return
		}
		command, ok := decodeJSONString(fields["command"])
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		r := remoteops.Request{Command: command}
		if value, present := fields["userName"]; present {
			if command != "UnlockUserAccount" && command != remoteops.DeleteUser {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			r.UserName, ok = decodeJSONString(value)
			if !ok {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
		}
		key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
		if !ok || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || !remoteops.ValidRequest(r) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		result, err := config.Service.Enqueue(request.Context(), session, id, r, key)
		if err != nil {
			switch {
			case errors.Is(err, remoteops.ErrInvalid):
				writeFailure(writer, FailureSet{Schema: err})
			case errors.Is(err, remoteops.ErrForbidden):
				writeFailure(writer, FailureSet{Authorization: err})
			case errors.Is(err, remoteops.ErrConflict):
				writeFailure(writer, FailureSet{State: err})
			default:
				writeFailure(writer, FailureSet{Dependency: err})
			}
			return
		}
		writeNoStoreJSON(writer, http.StatusAccepted, result)
	}
	router.Method(http.MethodPost, "/api/v1/mdm/enrolments/{enrolmentId}/remote-operations", agentOperation{"", handler})
	return nil
}

func addMDMRemoteOperationsOpenAPI(document map[string]any) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	paths["/api/v1/mdm/enrolments/{enrolmentId}/remote-operations"] = map[string]any{"post": map[string]any{
		"summary":     "Queue a token-free Apple MDM remote operation",
		"description": "Composed whenever Apple MDM is. Browser requests require double-submit CSRF and canonical same-origin JSON. RestartDevice requires mdm.remote-operations (Owner, Admin or Operator). ShutDownDevice, EnableRemoteDesktop, DisableRemoteDesktop, UnlockUserAccount and DeleteUser additionally require device.destructive (Owner or Admin for this route) and session step-up. DeviceConfigured remains available to Owners and Admins only. RemoveManagement requires browser Owner or Admin with device.destructive and in-session step-up, or a live full-access Owner or Admin agent credential with no browser session. Scoped tokens and Operators cannot remove management. Authority is rechecked inside the transaction after receipt and target locks. A supported observed OS version, device channel and issued profile rights are required. RestartDevice and ShutDownDevice also support supervised iPhone and iPad device enrolments with a current signed enrolment identity. Mobile ShutDownDevice requires browser step-up for human callers. A live full-access Owner or Admin agent credential may queue it without a browser session if the issuer holds mdm.remote-operations and device.destructive. The command and its audit event link to that credential use. RemoveManagement queues RemoveProfile only for the server-issued management profile on the exact active Mac, iPhone or iPad device enrolment, not User Enrollment. Non-removable and unknown ADE profile settings are refused. Only device CheckOut confirms removal; read removeManagement on the enrolment detail. Apart from DeviceConfigured, the remaining commands are macOS-only and retain their command-specific supervision requirements. DeleteUser deletes the one local account named by userName on a supervised Mac device enrolment; Apple supports neither forced nor all-users deletion on macOS, so neither is accepted. A full-access Owner or Admin agent credential may queue DeleteUser only if the issuer holds mdm.remote-operations and device.destructive. DeviceConfigured releases an Automated Device Enrollment Mac, or supervised iPhone or iPad, waiting in Setup Assistant: it requires an ADE enrolment and conflicts while a DeviceConfigured for the enrolment is queued, in flight or acknowledged; an expired or failed one may be replaced. 202 means queued, never executed. Audit contains no account name. Idempotency-Key is actor-scoped; equal replay returns the original receipt, differing requests conflict. Enhanced logging, Lock and Erase are excluded.",
		"parameters":  []any{map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"command"}, "properties": map[string]any{"command": map[string]any{"type": "string", "enum": []string{"RestartDevice", "ShutDownDevice", "EnableRemoteDesktop", "DisableRemoteDesktop", "UnlockUserAccount", remoteops.DeleteUser, "DeviceConfigured", remoteops.RemoveManagement}}, "userName": map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "Required only for UnlockUserAccount and DeleteUser; forbidden for all other commands."}}}}}},
		"responses":   map[string]any{"202": map[string]any{"description": "Queued command receipt (enrolmentId, commandUuid, command, state, requestedAt)"}, "400": map[string]any{"description": "Invalid request or unsupported observed target"}, "401": map[string]any{"description": "Invalid browser session or CSRF"}, "403": map[string]any{"description": "Command authority required; step-up-required when session confirmation alone is missing or too old"}, "409": map[string]any{"description": "Inactive target, idempotency conflict, an outstanding DeviceConfigured, or an outstanding or ineligible management removal"}, "503": map[string]any{"description": "Unavailable"}},
	}}
}
