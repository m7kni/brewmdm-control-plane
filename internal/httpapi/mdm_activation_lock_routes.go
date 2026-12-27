package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
)

type MDMActivationLockRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        *activationlock.Service
	ExpectedOrigin string
}

const (
	mdmActivationLockEnablePath       = mdmActivationLockPath + "/server-bypass-code"
	mdmActivationLockServerRevealPath = mdmActivationLockEnablePath + "/reveal"
	mdmActivationLockPath             = "/api/v1/mdm/enrolments/{enrolmentId}/activation-lock"
	mdmActivationLockRevealPath       = "/api/v1/mdm/enrolments/{enrolmentId}/activation-lock/bypass-code/reveal"
	mdmActivationLockPolicyPath       = "/api/v1/mdm/enrolments/{enrolmentId}/activation-lock/policy"
)

// MountMDMActivationLockRoutes registers the value-free custody status, the
// bypass-code reveal and the user Activation Lock policy command. A reveal needs
// device-secrets.reveal (Owner and Admin presets) and the session's
// shared step-up window; the server lock needs the authority of the
// mdm.ade.activationLock setting; the policy needs fresh native Owner or Admin step-up. Each re-proves its authority inside its own
// transaction, and the reveal response is never cached.
func MountMDMActivationLockRoutes(router chi.Router, config MDMActivationLockRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM Activation Lock routes require browser dependencies and HTTPS origin")
	}
	browser := ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}
	status := func(writer http.ResponseWriter, request *http.Request) {
		if !validOwnerOrAgentGET(request, config.ExpectedOrigin) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		id, ok := lostModeEnrolmentID(request)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		result, err := config.Service.Status(request.Context(), session, id)
		if err != nil {
			writeActivationLockFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, result)
	}
	router.Method(http.MethodGet, mdmActivationLockPath, deviceSecretsOperation(activationlock.StatusCapability, status))
	revealRequest := func(writer http.ResponseWriter, request *http.Request) (uuid.UUID, bool) {
		if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return uuid.Nil, false
		}
		id, ok := lostModeEnrolmentID(request)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		}
		return id, ok
	}
	reveal := func(service *activationlock.Service) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			id, ok := revealRequest(writer, request)
			if !ok {
				return
			}
			fields, ok := browser.strictBody(writer, request, secretRevealBody())
			if !ok {
				return
			}
			reason, ok := decodeJSONString(fields["reasonCode"])
			// An aged proof is refused step-up-required and confirmed in place.
			if !ok || !activationlock.ValidReasonCode(reason) {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			session, ok := browser.authorizeRequest(writer, request)
			if !ok {
				return
			}
			result, err := service.RevealInWindow(request.Context(), session, id, reason)
			if err != nil {
				writeActivationLockFailure(writer, err)
				return
			}
			writeNoStoreJSON(writer, http.StatusOK, result)
		}
	}
	router.Method(http.MethodPost, mdmActivationLockRevealPath, deviceSecretsOperation(activationlock.RevealCapability, reveal(config.Service)))
	router.Method(http.MethodPost, mdmActivationLockServerRevealPath, deviceSecretsOperation(activationlock.RevealCapability, reveal(config.Service.ForServerReveal())))
	enable := func(writer http.ResponseWriter, request *http.Request) {
		id, ok := revealRequest(writer, request)
		if !ok {
			return
		}
		fields, ok := browser.strictBody(writer, request, strictObject{fields: map[string]strictRule{"confirmed": {kind: strictBoolean}, "retryConfirmationId": {kind: strictString}}, required: required("confirmed")})
		if !ok {
			return
		}
		var confirmed bool
		if json.Unmarshal(fields["confirmed"], &confirmed) != nil || !confirmed {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		var previous uuid.UUID
		if raw, present := fields["retryConfirmationId"]; present {
			value, valid := decodeCanonicalUUID(raw)
			parsed, err := canonicalid.Read(value)
			if !valid || err != nil {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			previous = parsed
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		outcome, err := config.Service.EnableServerLock(request.Context(), session, id, previous)
		if err != nil {
			writeActivationLockFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, outcome)
	}
	router.Method(http.MethodPost, mdmActivationLockEnablePath, deviceSecretsOperation(activationlock.LockCapability, enable))
	policy := func(writer http.ResponseWriter, request *http.Request) {
		if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		id, ok := lostModeEnrolmentID(request)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		fields, ok := browser.strictBody(writer, request, strictObject{fields: map[string]strictRule{"allowedWhileSupervised": {kind: strictBoolean}}, required: required("allowedWhileSupervised")})
		if !ok {
			return
		}
		var allowed bool
		if json.Unmarshal(fields["allowedWhileSupervised"], &allowed) != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
		if !ok || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		result, err := config.Service.SetPolicy(request.Context(), session, id, allowed, key)
		if err != nil {
			writeActivationLockFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusAccepted, result)
	}
	router.Method(http.MethodPost, mdmActivationLockPolicyPath, deviceSecretsOperation("", policy))
	return nil
}

// secretRevealBody is the body of a device secret reveal: its reason alone.
func secretRevealBody() strictObject {
	return strictObject{fields: map[string]strictRule{"reasonCode": {kind: strictString}}, required: required("reasonCode")}
}

// Domain errors carry no request or secret values.
func writeActivationLockFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, activationlock.ErrInvalid), errors.Is(err, activationlock.ErrIneligible):
		writeFailure(writer, FailureSet{Schema: activationlock.ErrInvalid})
	case errors.Is(err, activationlock.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: activationlock.ErrForbidden})
	case errors.As(err, new(*activationlock.ServerUnavailableError)):
		// A closed reason, never a device, account or service identifier.
		writeFailure(writer, FailureSet{State: err})
	case errors.Is(err, activationlock.ErrServerBindingStale), errors.Is(err, activationlock.ErrServerCodeExists), errors.Is(err, activationlock.ErrConflict), errors.Is(err, activationlock.ErrNotFound):
		writeFailure(writer, FailureSet{State: activationlock.ErrConflict})
	default:
		writeFailure(writer, FailureSet{Dependency: errors.New("activation lock dependency unavailable")})
	}
}

func activationLockServerUnavailableReasons() []string {
	reasons := activationlock.ServerUnavailableReasons()
	out := make([]string, len(reasons))
	for i, reason := range reasons {
		out[i] = string(reason)
	}
	return out
}

func addMDMActivationLockOpenAPI(document map[string]any) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	enrolment := map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	timestamp := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	nullValue := map[string]any{"type": "null"}
	macObservation := map[string]any{"oneOf": []any{
		nullValue,
		closedOpenAPIObject([]string{"state", "source", "observedAt"}, map[string]any{
			"state":      map[string]any{"type": "string", "enum": []string{"locked", "unlocked"}},
			"source":     map[string]any{"type": "string", "const": "apple-business"},
			"observedAt": map[string]any{"type": "string", "format": "date-time"},
		}),
		closedOpenAPIObject([]string{"state", "source", "observedAt"}, map[string]any{
			"state":      map[string]any{"type": "string", "enum": []string{"unknown", "unsupported", "not-applicable"}},
			"source":     nullValue,
			"observedAt": nullValue,
		}),
	}, "description": "Null for an enrolment not identified as a Mac. A Mac reports unknown when current ADE eligibility or a unique Apple Business observation cannot be established. Unsupported describes this read path for a known unsupervised Mac, not hardware capability. Not-applicable describes a user channel or User Enrollment. The timestamp is when Apple Business was read, not when the state changed."}
	status := closedOpenAPIObject([]string{"enrolmentId", "custody", "platform", "windowStartedAt", "windowEndsAt", "lastRequestedAt", "missedAt", "escrowedAt", "escrowCurrent", "activationLockEnabled", "activationLockObservedAt", "macObservation"}, map[string]any{
		"enrolmentId":     map[string]any{"type": "string", "format": "uuid"},
		"custody":         map[string]any{"type": "string", "enum": []string{"not-watched", "pending", "escrowed", "missed", "missed-baseline", "exhausted"}},
		"platform":        map[string]any{"type": []string{"string", "null"}, "enum": []any{"ios", "macos", nil}},
		"windowStartedAt": timestamp, "windowEndsAt": timestamp, "lastRequestedAt": timestamp, "missedAt": timestamp, "escrowedAt": timestamp, "escrowCurrent": map[string]any{"type": "boolean"},
		"activationLockEnabled": map[string]any{"type": []string{"boolean", "null"}}, "activationLockObservedAt": timestamp,
		"macObservation":    macObservation,
		"serverEligible":    map[string]any{"type": "boolean"},
		"serverUnavailable": map[string]any{"type": "string", "enum": activationLockServerUnavailableReasons(), "description": "Why an iPhone or iPad cannot take an organisation-linked Activation Lock request now. Absent when it can, when a settled request already answers, and for other platforms."},
		"serverCode": closedOpenAPIObject([]string{"confirmationId", "escrowCurrent", "outcome"}, map[string]any{
			"confirmationId": map[string]any{"type": "string", "format": "uuid"}, "escrowCurrent": map[string]any{"type": "boolean"}, "outcome": map[string]any{"type": "string", "enum": []string{"pending", "enabled", "refused", "unknown"}},
		}),
	})
	paths[mdmActivationLockPath] = map[string]any{"get": map[string]any{
		"summary":      "Read Activation Lock state and bypass-code custody for an enrolment's device",
		"description":  "Requires a live browser session holding fleet.read and double-submit CSRF. Never returns the bypass code. Custody follows the device's MDM Authenticate generation: custody is not-watched before the device is seen supervised, pending while the server is fetching the device-generated code, escrowed once a code from the current generation is sealed, missed when the retrieval window (15 days from that Authenticate, Apple's iPhone and iPad bound) ended without one, missed-baseline when the device was first seen already past its window (no alarm), and exhausted when a Mac (no documented window, asked with exponential backoff) left its last allowed fetch unanswered. escrowCurrent is false when the kept code came from an earlier Authenticate generation; a new Authenticate restarts custody. For iPhone and iPad, activationLockEnabled is the DeviceInformation report, null when not reported. For a Mac, the DeviceInformation fields are null and macObservation gives the persisted Apple Business result. This GET does not contact Apple.",
		"x-capability": string(activationlock.StatusCapability),
		"parameters":   browserSessionParameters([]any{enrolment}, false),
		"responses":    map[string]any{"200": map[string]any{"description": "Custody and state", "content": map[string]any{"application/json": map[string]any{"schema": status}}}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Invalid browser session or CSRF"}, "403": map[string]any{"description": "fleet.read required"}, "409": map[string]any{"description": "Unknown enrolment"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	reason := map[string]any{"type": "string", "enum": audit.MDMSecretRevealReasonCodes}
	for path, summary := range map[string]string{mdmActivationLockRevealPath: "Reveal the escrowed Activation Lock bypass code", mdmActivationLockServerRevealPath: "Reveal the server-created Activation Lock bypass code"} {
		paths[path] = map[string]any{"post": map[string]any{
			"summary":      summary,
			"description":  "Requires device-secrets.reveal (Owner and Admin presets only) and the session's shared step-up window (elevated mode): a step-up proof inside the fresh-authentication lifetime, an Owner's from the native Owner credential; an aged proof is refused 403 step-up-required and the console confirms in place, after which further reveals in the window do not ask again. One mdm.activation-lock.bypass-code-revealed audit event (escrow id, reason code, step-up step-up-window, never the code) is appended in the reveal transaction; if it cannot be written the reveal fails and returns nothing. Works for a disabled, checked-out or retired enrolment. Response is Cache-Control: no-store.",
			"x-capability": string(activationlock.RevealCapability),
			"parameters":   []any{enrolment},
			"requestBody":  map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"reasonCode"}, "properties": map[string]any{"reasonCode": reason}}}}},
			"responses":    map[string]any{"200": map[string]any{"description": "The escrowed code", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"enrolmentId", "bypassCode", "escrowedAt", "escrowCurrent"}, map[string]any{"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "bypassCode": map[string]any{"type": "string", "minLength": 1, "maxLength": activationlock.MaximumCodeBytes}, "escrowedAt": map[string]any{"type": "string", "format": "date-time"}, "escrowCurrent": map[string]any{"type": "boolean", "description": "False when the code came from an earlier Authenticate generation; the device may since hold a code not yet fetched."}})}}}, "400": map[string]any{"description": "Invalid request or reason code"}, "401": map[string]any{"description": "Invalid browser session or CSRF"}, "403": map[string]any{"description": "device-secrets.reveal and a step-up proof required; error step-up-required when only the session's step-up proof is too old"}, "409": map[string]any{"description": "Unknown enrolment or no escrowed code"}, "503": map[string]any{"description": "Unavailable"}},
		}}
	}
	paths[mdmActivationLockEnablePath] = map[string]any{"post": map[string]any{
		"summary":      "Enable organisation-linked Activation Lock",
		"description":  "Requires governance.mutate (Owner and Admin presets), the authority that changes the mdm.ade.activationLock setting, on an eligible supervised ADE iPhone or iPad. It needs no step-up. Confirm explicitly. Supply the previous confirmation ID only for a reconfirmed unknown outcome. The response describes this attempt. A device that cannot take the request is refused 409 invalid-state with cause set to one of the serverUnavailable reasons of the status read.",
		"x-capability": string(activationlock.LockCapability),
		"parameters":   []any{enrolment},
		"requestBody":  jsonRequest(closedOpenAPIObject([]string{"confirmed"}, map[string]any{"confirmed": map[string]any{"type": "boolean", "const": true}, "retryConfirmationId": map[string]any{"type": "string", "format": "uuid"}})),
		"responses":    map[string]any{"200": map[string]any{"description": "Attempt outcome", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "string", "enum": []string{"enabled", "refused", "unknown"}}}}}, "400": map[string]any{"description": "Invalid request or target"}, "401": map[string]any{"description": "Invalid session or CSRF"}, "403": map[string]any{"description": "governance.mutate required"}, "409": map[string]any{"description": "Attempt or binding changed, or the device is unavailable (cause names the closed reason)"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	paths[mdmActivationLockPolicyPath] = map[string]any{"post": map[string]any{
		"summary":     "Queue whether user-linked Activation Lock is allowed on a supervised device",
		"description": "Requires a fresh native Owner or Admin session, double-submit CSRF and canonical same-origin JSON. Queues Settings with the MDMOptions item carrying only ActivationLockAllowedWhileSupervised, for a supervised iOS, iPadOS or macOS device channel whose issued rights include AllowSettings. allowedWhileSupervised true is refused with 409 until a bypass code is escrowed. 202 means queued, never executed. Idempotency-Key is actor-scoped; equal replay returns the original receipt, a different request conflicts.",
		"parameters":  []any{enrolment, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"allowedWhileSupervised"}, "properties": map[string]any{"allowedWhileSupervised": map[string]any{"type": "boolean"}}}}}},
		"responses":   map[string]any{"202": map[string]any{"description": "Queued receipt (enrolmentId, commandUuid, allowedWhileSupervised, state, requestedAt)"}, "400": map[string]any{"description": "Invalid request or ineligible target"}, "401": map[string]any{"description": "Invalid browser session or CSRF"}, "403": map[string]any{"description": "Fresh native Owner or Admin step-up required"}, "409": map[string]any{"description": "Inactive target, no escrowed code for allow, or idempotency conflict"}, "503": map[string]any{"description": "Unavailable"}},
	}}
}
