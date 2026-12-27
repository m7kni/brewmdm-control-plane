package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/go-chi/chi/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
)

type MDMDestructiveRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        *destructive.Service
	ExpectedOrigin string
}

const mdmDestructivePath = "/api/v1/mdm/enrolments/{enrolmentId}/destructive-commands"

var mdmReturnToServiceIntent = strictObject{fields: map[string]strictRule{
	"mode": {kind: strictString}, "wifiProfileId": {kind: strictString},
}, required: required("mode", "wifiProfileId")}

// MountMDMDestructiveRoutes registers Lock, Erase and ClearPasscode for one
// enrolment. The service re-proves device.destructive and the command's
// session policy inside its transaction; the route only admits the closed body.
func MountMDMDestructiveRoutes(router chi.Router, config MDMDestructiveRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM destructive command routes require browser dependencies and HTTPS origin")
	}
	browser := ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}
	handler := func(writer http.ResponseWriter, request *http.Request) {
		if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		id, ok := lostModeEnrolmentID(request)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		// RTS accepts references only. Apple wire keys and raw material are
		// never accepted from this route, including inside the RTS object.
		fields, ok := browser.strictBody(writer, request, strictObject{fields: map[string]strictRule{
			"command": {kind: strictString}, "confirmation": {kind: strictString}, "confirmationSerial": {kind: strictString},
			"message": {kind: strictString}, "phoneNumber": {kind: strictString}, "pin": {kind: strictString},
			"preserveDataPlan": {kind: strictBoolean}, "disallowProximitySetup": {kind: strictBoolean},
			"returnToService": {kind: strictObjectKind, object: mdmReturnToServiceIntent},
		}, required: required("command", "confirmation")})
		if !ok {
			return
		}
		var r destructive.Request
		for name, target := range map[string]*string{"command": &r.Command, "confirmation": &r.Confirmation, "confirmationSerial": &r.ConfirmationSerial, "message": &r.Message, "phoneNumber": &r.PhoneNumber, "pin": &r.PIN} {
			value, present := fields[name]
			if !present {
				continue
			}
			decoded, ok := decodeJSONString(value)
			if !ok || decoded == "" {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			*target = decoded
		}
		for name, target := range map[string]*bool{"preserveDataPlan": &r.PreserveDataPlan, "disallowProximitySetup": &r.DisallowProximitySetup} {
			value, present := fields[name]
			if present && json.Unmarshal(value, target) != nil {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
		}
		if raw, present := fields["returnToService"]; present {
			intent, err := decodeStrictObject(raw, mdmReturnToServiceIntent)
			if err != nil {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			mode, modeOK := decodeJSONString(intent["mode"])
			profile, profileOK := decodeJSONString(intent["wifiProfileId"])
			profileID, err := canonicalid.Read(profile)
			if !modeOK || !profileOK || err != nil {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			r.ReturnToService = &destructive.ReturnToServiceIntent{Mode: mode, WiFiProfileID: profileID}
		}
		key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
		if !ok || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || !destructive.ValidRequest(r) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		// Only an admitted agent may omit the serial. Cookie authentication
		// cannot opt out of the console confirmation by changing the body.
		if _, agent := auth.AdmittedAgent(request.Context()); !agent && r.ConfirmationSerial == "" {
			writeDestructiveFailure(writer, destructive.ErrConfirmation)
			return
		}
		result, err := config.Service.Enqueue(request.Context(), session, id, r, key)
		if err != nil {
			if r.ReturnToService != nil && errors.Is(err, destructive.ErrIneligible) {
				if cause := iosdestructive.ReturnToServiceRefusalMessage(err); cause != "" {
					writeNoStoreJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid-request", "cause": cause})
					return
				}
			}
			writeDestructiveFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusAccepted, result)
	}
	router.Method(http.MethodPost, mdmDestructivePath, agentOperation{authz.DeviceDestructive, handler})
	return nil
}

// Domain errors and refusal codes carry no request value, PIN or token.
func writeDestructiveFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, destructive.ErrConfirmation):
		writeFailure(writer, FailureSet{Schema: destructive.ErrConfirmation, Parameter: "confirmation"})
	case errors.Is(err, destructive.ErrInvalid), errors.Is(err, destructive.ErrIneligible):
		writeFailure(writer, FailureSet{Schema: destructive.ErrInvalid})
	case errors.Is(err, destructive.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: destructive.ErrForbidden})
	case errors.Is(err, destructive.ErrConflict):
		writeFailure(writer, FailureSet{State: destructive.ErrConflict})
	default:
		writeFailure(writer, FailureSet{Dependency: errors.New("destructive command dependency unavailable")})
	}
}

func addMDMDestructiveOpenAPI(document map[string]any) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	enrolment := map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	field := map[string]any{"type": "string", "minLength": 1, "maxLength": destructive.MaximumFieldLength}
	accepted := fmt.Sprintf("Command receipt (enrolmentId, commandUuid, command, state, requestedAt): queued, never executed. "+
		"For iPhone or iPad Lock or Erase without a fresh OS-version observation, the server attempts a refresh and may wait up to %d seconds for an answer. "+
		"If no fresh observation is available, an otherwise eligible command can still queue. A fresh observation can show the command is ineligible. "+
		"The receipt does not report observation freshness.", iosdestructive.Limits().OSFactRefreshWaitSeconds)
	paths["/api/v1/mdm/enrolments/{enrolmentId}/destructive-commands"] = map[string]any{"post": map[string]any{
		"summary": "Queue Lock, Erase or ClearPasscode for one enrolled Mac, iPhone or iPad",
		"description": "Requires device.destructive (Owner or Admin among presets), double-submit CSRF and canonical same-origin JSON. The serving router requires a live identity-provider session on an active identity and connection. Lock needs no step-up; Erase and ClearPasscode need current step-up. In the alternate passkey composition, a credential-backed session needs fresh proof (an Owner's credential must be native). Authority is rechecked inside the transaction after receipt and target locks. confirmation must equal exactly 'LOCK <enrolmentId>', 'ERASE <enrolmentId>' or 'CLEAR PASSCODE <enrolmentId>'. Browser sessions must also send confirmationSerial, the exact current serial of that enrolment, which must not be shared with another active device channel. Only an admitted agent credential may omit confirmationSerial. Mac (macOS 27 or later, Apple silicon, device channel, not User Enrollment): DeviceLock requires a six-digit pin and accepts message and phoneNumber; EraseDevice always sends ObliterationBehavior DoNotObliterate and takes no option. iPhone and iPad: DeviceLock accepts message and phoneNumber (not on Shared iPad); EraseDevice accepts preserveDataPlan and disallowProximitySetup; ClearPasscode needs an UnlockToken escrowed by the current enrolment and is refused for User Enrollment and Shared iPad. The issued access right is checked. The pin and the UnlockToken are never stored in clear, audited, logged or returned; pin enters the idempotency fingerprint only as a digest keyed by the instance data key. 202 means queued, never executed. Audit records the command and closed option flags only. Idempotency-Key is actor-scoped; equal replay returns the original receipt, and any differing request, including a different pin, conflicts. " +
			"An EraseDevice request carrying a returnToService intent requires the separate confirmation 'RETURN TO SERVICE <enrolmentId>'. The active, supervised iPhone or iPad needs a current supported OS observation, issued erase rights and an available stored Wi-Fi-only profile with no template variables. Mode ade requires a qualified unattended ADE assignment. Mode profile also requires Owner or Admin profile issuance authority and creates a single fresh enrolment profile for this device, without bootstrap escrow, app preservation or enrolment retry. User Enrollment and Shared iPad are refused. No profile or escrow content is accepted. This intent never queues or falls back to ordinary erase.",
		"x-capability": "device.destructive",
		"parameters":   []any{enrolment, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"command", "confirmation"}, "properties": map[string]any{
			"command": map[string]any{"type": "string", "enum": destructive.Commands}, "confirmation": map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
			"confirmationSerial": map[string]any{"type": "string", "minLength": 1, "maxLength": destructive.MaximumFieldLength, "pattern": "^[!-~]+$", "writeOnly": true},
			"message":            field, "phoneNumber": field, "pin": map[string]any{"type": "string", "pattern": "^[0-9]{6}$", "writeOnly": true},
			"preserveDataPlan": map[string]any{"type": "boolean"}, "disallowProximitySetup": map[string]any{"type": "boolean"},
			"returnToService": closedOpenAPIObject([]string{"mode", "wifiProfileId"}, map[string]any{
				"mode":          map[string]any{"type": "string", "enum": []string{destructive.ReturnToServiceADE, destructive.ReturnToServiceProfile}},
				"wifiProfileId": map[string]any{"type": "string", "format": "uuid"},
			}),
		}}}}},
		"responses": map[string]any{"202": map[string]any{"description": accepted}, "400": map[string]any{"description": "Invalid request, confirmation mismatch (parameter confirmation) or ineligible target"}, "401": map[string]any{"description": "Invalid browser session or CSRF"}, "403": map[string]any{"description": "device.destructive authority and the session proof required for the command"}, "409": map[string]any{"description": "Inactive or retired target, or idempotency conflict"}, "503": map[string]any{"description": "Unavailable"}},
	}}
}
