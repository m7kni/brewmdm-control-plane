package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/recoverylock"
)

type MDMRecoveryLockRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        *recoverylock.Service
	ExpectedOrigin string
}

const (
	mdmRecoveryLockPath        = "/api/v1/mdm/enrolments/{enrolmentId}/recovery-lock"
	mdmRecoveryLockChangesPath = "/api/v1/mdm/enrolments/{enrolmentId}/recovery-lock/changes"
	mdmRecoveryLockRevealPath  = "/api/v1/mdm/enrolments/{enrolmentId}/recovery-lock/reveal"
	mdmLockReadinessPath       = "/api/v1/mdm/enrolments/{enrolmentId}/lock-readiness"
)

// MountMDMRecoveryLockRoutes registers the value-free Recovery Lock status,
// the combined lock-credential readiness, the Owner change request and the
// Owner reveal. Changes and reveals need a fresh native Owner or Admin session, each
// re-proved inside its own transaction; the reveal response is never cached.
func MountMDMRecoveryLockRoutes(router chi.Router, config MDMRecoveryLockRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM Recovery Lock routes require browser dependencies and HTTPS origin")
	}
	browser := ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}
	read := func(handler func(*http.Request, auth.Session, uuid.UUID) (any, error)) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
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
			result, err := handler(request, session, id)
			if err != nil {
				writeRecoveryLockFailure(writer, err)
				return
			}
			writeNoStoreJSON(writer, http.StatusOK, result)
		}
	}
	status := read(func(request *http.Request, session auth.Session, id uuid.UUID) (any, error) {
		return config.Service.Status(request.Context(), session, id)
	})
	router.Method(http.MethodGet, mdmRecoveryLockPath, deviceSecretsOperation(recoverylock.StatusCapability, status))
	// Readiness is value-free and does not need the extra Device secrets grant.
	readiness := read(func(request *http.Request, session auth.Session, id uuid.UUID) (any, error) {
		return config.Service.Readiness(request.Context(), session, id)
	})
	router.Method(http.MethodGet, mdmLockReadinessPath, agentOperation{recoverylock.StatusCapability, readiness})
	post := func(writer http.ResponseWriter, request *http.Request, idempotent bool) (uuid.UUID, bool) {
		if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || !idempotent && headerPresent(request, "Idempotency-Key") {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return uuid.Nil, false
		}
		id, ok := lostModeEnrolmentID(request)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		}
		return id, ok
	}
	change := func(writer http.ResponseWriter, request *http.Request) {
		id, ok := post(writer, request, true)
		if !ok {
			return
		}
		fields, ok := browser.strictBody(writer, request, strictObject{fields: map[string]strictRule{
			"operation": {kind: strictString}, "credentialId": {kind: strictString},
		}, required: required("operation")})
		if !ok {
			return
		}
		change := recoverylock.ChangeRequest{}
		operation, ok := decodeJSONString(fields["operation"])
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		change.Operation = operation
		if raw, present := fields["credentialId"]; present {
			value, ok := decodeCanonicalUUID(raw)
			if !ok {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			change.CredentialID = uuid.MustParse(value)
		}
		// verify and adopt name a credential; set, rotate and clear never do.
		if !recoverylock.ValidChangeRequest(change) {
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
		result, err := config.Service.RequestChange(request.Context(), session, id, change, key)
		if err != nil {
			writeRecoveryLockFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusAccepted, result)
	}
	router.Method(http.MethodPost, mdmRecoveryLockChangesPath, deviceSecretsOperation("", change))
	reveal := func(writer http.ResponseWriter, request *http.Request) {
		id, ok := post(writer, request, false)
		if !ok {
			return
		}
		fields, ok := browser.strictBody(writer, request, strictObject{fields: map[string]strictRule{
			"credentialId": {kind: strictString}, "reasonCode": {kind: strictString},
		}, required: required("credentialId", "reasonCode")})
		if !ok {
			return
		}
		credential, credentialOK := decodeCanonicalUUID(fields["credentialId"])
		reason, reasonOK := decodeJSONString(fields["reasonCode"])
		if !credentialOK || !reasonOK || !recoverylock.ValidReasonCode(reason) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		result, err := config.Service.Reveal(request.Context(), session, id, uuid.MustParse(credential), reason)
		if err != nil {
			writeRecoveryLockFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, result)
	}
	router.Method(http.MethodPost, mdmRecoveryLockRevealPath, deviceSecretsOperation("", reveal))
	return nil
}

// Domain errors carry no request or secret values.
func writeRecoveryLockFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, recoverylock.ErrInvalid), errors.Is(err, recoverylock.ErrIneligible):
		writeFailure(writer, FailureSet{Schema: recoverylock.ErrInvalid})
	case errors.Is(err, recoverylock.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: recoverylock.ErrForbidden})
	case errors.Is(err, recoverylock.ErrConflict), errors.Is(err, recoverylock.ErrNotFound):
		writeFailure(writer, FailureSet{State: recoverylock.ErrConflict})
	default:
		writeFailure(writer, FailureSet{Dependency: errors.New("recovery lock dependency unavailable")})
	}
}

func addMDMRecoveryLockOpenAPI(document map[string]any) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	enrolment := map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	timestamp := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	readiness := closedOpenAPIObject([]string{"credential", "ready"}, map[string]any{
		"credential": map[string]any{"type": "string", "enum": []string{recoverylock.CredentialNone, recoverylock.CredentialPending, recoverylock.CredentialCurrent, recoverylock.CredentialUncertain, recoverylock.CredentialCleared, recoverylock.CredentialStale, recoverylock.CredentialDisagrees}},
		"ready":      map[string]any{"type": "boolean"},
	})
	states := []string{recoverylock.StatePending, recoverylock.StateVerifying, recoverylock.StateCurrent, recoverylock.StateSuperseded, recoverylock.StateFailed, recoverylock.StateUncertain, recoverylock.StateCleared, recoverylock.StateRetiring}
	credential := closedOpenAPIObject([]string{"credentialId", "operation", "state", "generationCurrent", "revealable", "requestedAt", "resolvedAt"}, map[string]any{
		"credentialId":      map[string]any{"type": "string", "format": "uuid"},
		"operation":         map[string]any{"type": "string", "enum": []string{recoverylock.OperationSet, recoverylock.OperationRotate, recoverylock.OperationClear, recoverylock.OperationAdopt}},
		"state":             map[string]any{"type": "string", "enum": states},
		"generationCurrent": map[string]any{"type": "boolean"}, "revealable": map[string]any{"type": "boolean"},
		"requestedAt": map[string]any{"type": "string", "format": "date-time"}, "resolvedAt": timestamp,
	})
	status := closedOpenAPIObject([]string{"enrolmentId", "support", "reason", "enabled", "observedAt", "readiness", "credentials"}, map[string]any{
		"enrolmentId": map[string]any{"type": "string", "format": "uuid"},
		"support":     map[string]any{"type": "string", "enum": []string{"supported", "unsupported", "not-applicable", "unknown"}},
		"reason":      map[string]any{"type": []string{"string", "null"}},
		"enabled":     map[string]any{"type": []string{"boolean", "null"}}, "observedAt": timestamp,
		"readiness":   readiness,
		"credentials": map[string]any{"type": "array", "maxItems": recoverylock.MaximumStatusCredentials, "items": credential},
	})
	errorsFor := func(extra map[string]any) map[string]any {
		responses := map[string]any{"400": map[string]any{"description": "Invalid request or ineligible target"}, "401": map[string]any{"description": "Invalid browser session or CSRF"}, "409": map[string]any{"description": "Unknown enrolment or conflicting custody state"}, "503": map[string]any{"description": "Unavailable"}}
		for code, response := range extra {
			responses[code] = response
		}
		return responses
	}
	paths[mdmRecoveryLockPath] = map[string]any{"get": map[string]any{
		"summary":      "Read Recovery Lock support, custody versions and readiness for an enrolment's device",
		"description":  "Requires a live browser session holding fleet.read and double-submit CSRF. Never returns a password. support and reason are the lock read model's Recovery Lock verdict; enabled is the device's own SecurityInfo IsRecoveryLockEnabled report. Each custody version is pending until SetRecoveryLock is answered, verifying until VerifyRecoveryLock confirms the new password, then current, cleared, failed (refused; the previous version stays current) or uncertain (the device may hold either password). A password an acknowledged clear removed is retiring, and stays revealable until a SecurityInfo answer from the device's current MDM Authenticate generation, received after the clear, reports the lock off; it is superseded from then on. An adopt version is a stale password re-bound to the current generation: verifying until VerifyRecoveryLock answers, then current, or failed for any answer other than PasswordVerified=true. generationCurrent is false for a version from an earlier MDM Authenticate generation or enrolment. readiness is ready only for a verified current-generation version the device's later report does not contradict. credentials lists every version the device may still hold, then the newest 20 of the rest. The device's active enrolment sees the whole device channel; any other enrolment sees only its own versions. revealable is false for a version this enrolment may not reveal.",
		"x-capability": string(recoverylock.StatusCapability),
		"parameters":   browserSessionParameters([]any{enrolment}, false),
		"responses":    errorsFor(map[string]any{"200": map[string]any{"description": "Status", "content": map[string]any{"application/json": map[string]any{"schema": status}}}, "403": map[string]any{"description": "fleet.read required"}}),
	}}
	paths[mdmLockReadinessPath] = map[string]any{"get": map[string]any{
		"summary":      "Read whether recovery may rely on the held Recovery Lock and Activation Lock credentials",
		"description":  "Requires a live browser session holding fleet.read and double-submit CSRF. Value-free. A credential from an earlier MDM Authenticate generation (re-enrolment or managed migration) is stale and never ready; only a verified Recovery Lock version and a bypass code escrowed from the device's current generation and active enrolment are ready.",
		"x-capability": string(recoverylock.StatusCapability),
		"parameters":   browserSessionParameters([]any{enrolment}, false),
		"responses": errorsFor(map[string]any{"200": map[string]any{"description": "Readiness", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"enrolmentId", "recoveryLock", "activationLock"}, map[string]any{
			"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "recoveryLock": readiness, "activationLock": readiness,
		})}}}, "403": map[string]any{"description": "fleet.read required"}}),
	}}
	paths[mdmRecoveryLockChangesPath] = map[string]any{"post": map[string]any{
		"summary":     "Queue a Recovery Lock set, rotation, clear, re-verification or adoption",
		"description": mdmFreshNativeOwnerOpenAPI + ", double-submit CSRF and canonical same-origin JSON, for an active Apple silicon macOS device-channel enrolment whose issued rights include DeviceLockAndRemovePasscode. The server generates every new password and seals it; the request never carries one and the queued command holds only a sealed placeholder built at delivery. set needs no held current version and a device that does not report a lock; rotate and clear present the current version's password; verify (with credentialId) re-checks an uncertain version; adopt (with credentialId) presents a version stored under an earlier MDM Authenticate generation or enrolment in VerifyRecoveryLock, for a Mac that re-enrolled without erase and kept its lock, and makes a current-generation copy of it current only on PasswordVerified=true. adopt is refused unless no current-generation version is held and the device reported its lock set in a SecurityInfo answer received during its current generation. Only adopt ever presents a stale password. One change may be open per device. 202 means queued, never executed. Idempotency-Key is actor-scoped; equal replay returns the original receipt, a different request conflicts.",
		"parameters":  []any{enrolment, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"operation"}, "properties": map[string]any{
			"operation":    map[string]any{"type": "string", "enum": []string{recoverylock.OperationSet, recoverylock.OperationRotate, recoverylock.OperationClear, recoverylock.OperationVerify, recoverylock.OperationAdopt}},
			"credentialId": map[string]any{"type": "string", "format": "uuid", "description": "Required for verify and adopt only."},
		}}}}},
		"responses": errorsFor(map[string]any{"202": map[string]any{"description": "Queued receipt (enrolmentId, credentialId, commandUuid, operation, state, requestedAt)"}, "403": map[string]any{"description": "Fresh native Owner or Admin session required"}}),
	}}
	paths[mdmRecoveryLockRevealPath] = map[string]any{"post": map[string]any{
		"summary":     "Reveal one Recovery Lock custody version's password",
		"description": mdmFreshNativeOwnerOpenAPI + ", double-submit CSRF and canonical same-origin JSON. A pending, verifying, current, uncertain or retiring version is revealable, including one from an earlier MDM Authenticate generation (generationCurrent false); a failed, superseded or cleared one is not. Only the enrolment that owns the version, including after it is disabled, checked out or retired, or the device's active enrolment reading a version stored under an earlier enrolment, may reveal it; any other enrolment id gets the unknown-enrolment 409. One mdm.recovery-lock.password-revealed audit event (version id, state, reason code, never the password) is appended in the reveal transaction; if it cannot be written the reveal fails and returns nothing. Response is Cache-Control: no-store.",
		"parameters":  []any{enrolment},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"credentialId", "reasonCode"}, "properties": map[string]any{
			"credentialId": map[string]any{"type": "string", "format": "uuid"}, "reasonCode": map[string]any{"type": "string", "enum": audit.MDMSecretRevealReasonCodes},
		}}}}},
		"responses": errorsFor(map[string]any{"200": map[string]any{"description": "The password", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"enrolmentId", "credentialId", "password", "state", "generationCurrent"}, map[string]any{
			"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "credentialId": map[string]any{"type": "string", "format": "uuid"},
			"password": map[string]any{"type": "string", "minLength": 1, "maxLength": 64}, "state": map[string]any{"type": "string", "enum": []string{recoverylock.StatePending, recoverylock.StateVerifying, recoverylock.StateCurrent, recoverylock.StateUncertain, recoverylock.StateRetiring}},
			"generationCurrent": map[string]any{"type": "boolean"},
		})}}}, "403": map[string]any{"description": "Fresh native Owner or Admin session required"}}),
	}}
}
