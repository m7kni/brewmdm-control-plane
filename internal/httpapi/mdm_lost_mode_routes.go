package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/lostmode"
)

type MDMLostModeRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        *lostmode.Service
	ExpectedOrigin string
}

const (
	mdmLostModePath = "/api/v1/mdm/enrolments/{enrolmentId}/lost-mode"
	mdmLocationPath = "/api/v1/mdm/enrolments/{enrolmentId}/location"
)

// MountMDMLostModeRoutes registers the supervised iPhone and iPad Lost Mode
// commands and the audited location read. Both re-prove fresh capability
// authority inside their own transaction.
func MountMDMLostModeRoutes(router chi.Router, config MDMLostModeRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM Lost Mode routes require browser dependencies and HTTPS origin")
	}
	browser := ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}
	enqueue := func(writer http.ResponseWriter, request *http.Request) {
		if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		id, ok := lostModeEnrolmentID(request)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		fields, ok := browser.strictBody(writer, request, strictObject{fields: map[string]strictRule{"command": {kind: strictString}, "message": {kind: strictString}, "phoneNumber": {kind: strictString}, "footnote": {kind: strictString}}, required: required("command")})
		if !ok {
			return
		}
		var r lostmode.Request
		for name, target := range map[string]*string{"command": &r.Command, "message": &r.Message, "phoneNumber": &r.PhoneNumber, "footnote": &r.Footnote} {
			value, present := fields[name]
			if !present {
				continue
			}
			decoded, ok := decodeJSONString(value)
			if !ok || (name != "command" && decoded == "") {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			*target = decoded
		}
		key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
		if !ok || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || !lostmode.ValidRequest(r) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		result, err := config.Service.Enqueue(request.Context(), session, id, r, key)
		if err != nil {
			writeLostModeFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusAccepted, result)
	}
	router.Method(http.MethodPost, mdmLostModePath, agentOperation{authz.MDMLostModeManage, enqueue})
	location := func(writer http.ResponseWriter, request *http.Request) {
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
		result, err := config.Service.ReadLocation(request.Context(), session, id)
		if err != nil {
			writeLostModeFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, result)
	}
	router.Method(http.MethodGet, mdmLocationPath, agentOperation{authz.MDMLocationRead, location})
	return nil
}

func lostModeEnrolmentID(request *http.Request) (uuid.UUID, bool) {
	raw := chi.URLParam(request, "enrolmentId")
	id, err := canonicalid.Read(raw)
	return id, err == nil
}

// Domain errors carry no request values, so none can reach a response or log.
func writeLostModeFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, lostmode.ErrInvalid), errors.Is(err, lostmode.ErrIneligible):
		writeFailure(writer, FailureSet{Schema: lostmode.ErrInvalid})
	case errors.Is(err, lostmode.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: lostmode.ErrForbidden})
	case errors.Is(err, lostmode.ErrConflict):
		writeFailure(writer, FailureSet{State: lostmode.ErrConflict})
	default:
		writeFailure(writer, FailureSet{Dependency: errors.New("lost mode dependency unavailable")})
	}
}

func addMDMLostModeOpenAPI(document map[string]any) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	enrolment := map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	field := map[string]any{"type": "string", "minLength": 1, "maxLength": lostmode.MaximumFieldLength}
	paths["/api/v1/mdm/enrolments/{enrolmentId}/lost-mode"] = map[string]any{"post": map[string]any{
		"summary":      "Queue a Lost Mode command for a supervised iPhone or iPad",
		"description":  "Requires a fresh credential-backed session holding mdm.lost-mode.manage (Owner with a native credential, or Admin), double-submit CSRF and canonical same-origin JSON. Rechecked inside the transaction after receipt and target locks. Only EnableLostMode, PlayLostModeSound, DeviceLocation and DisableLostMode are supported, on a supervised iOS or iPadOS device channel; User Enrollment is refused. EnableLostMode needs message or phoneNumber; footnote is optional; other commands take no text. 202 means queued, never executed. Audit records the command kind only: never the message, phone number or footnote. While in Lost Mode a device answers other commands with 12078 and the queue parks them with a lost-mode alarm. Idempotency-Key is actor-scoped; equal replay returns the original receipt, differing requests conflict.",
		"x-capability": "mdm.lost-mode.manage",
		"parameters":   []any{enrolment, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()}},
		"requestBody":  map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"command"}, "properties": map[string]any{"command": map[string]any{"type": "string", "enum": lostmode.Commands}, "message": field, "phoneNumber": field, "footnote": field}}}}},
		"responses":    map[string]any{"202": map[string]any{"description": "Queued command receipt (enrolmentId, commandUuid, command, state, requestedAt)"}, "400": map[string]any{"description": "Invalid request or ineligible target"}, "401": map[string]any{"description": "Invalid browser session or CSRF"}, "403": map[string]any{"description": "Fresh mdm.lost-mode.manage authority required"}, "409": map[string]any{"description": "Inactive target or idempotency conflict"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	number := map[string]any{"type": "number"}
	nullableNumber := map[string]any{"type": []string{"number", "null"}}
	location := closedOpenAPIObject([]string{"latitude", "longitude", "horizontalAccuracy", "verticalAccuracy", "altitude", "speed", "course", "reportedAt", "receivedAt", "retainedUntil"}, map[string]any{
		"latitude": number, "longitude": number, "horizontalAccuracy": nullableNumber, "verticalAccuracy": nullableNumber, "altitude": nullableNumber, "speed": nullableNumber, "course": nullableNumber,
		"reportedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"}, "receivedAt": map[string]any{"type": "string", "format": "date-time"}, "retainedUntil": map[string]any{"type": "string", "format": "date-time"},
	})
	paths["/api/v1/mdm/enrolments/{enrolmentId}/location"] = map[string]any{"get": map[string]any{
		"summary":      "Read the retained Lost Mode location fix",
		"description":  "Requires a fresh credential-backed session holding mdm.location.read (Owner with a native credential, or Admin) and double-submit CSRF. Only the last fix is retained, for the mdm.lostMode.locationRetentionSeconds runtime setting (default 7 days, 1 hour to 7 days); an expired fix is deleted and never returned. Every read, with or without a fix, appends one audit event that records only whether a fix was present.",
		"x-capability": "mdm.location.read",
		"parameters":   browserSessionParameters([]any{enrolment}, false),
		"responses":    map[string]any{"200": map[string]any{"description": "Retained fix or null", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"location"}, map[string]any{"location": map[string]any{"oneOf": []any{location, map[string]any{"type": "null"}}}})}}}, "400": map[string]any{"description": "Invalid request or ineligible target"}, "401": map[string]any{"description": "Invalid browser session or CSRF"}, "403": map[string]any{"description": "Fresh mdm.location.read authority required"}, "409": map[string]any{"description": "Unknown enrolment, or an inactive or retired holder (enrolment disabled or checked out, or its device channel retired); refused before any read or audit"}, "503": map[string]any{"description": "Unavailable"}},
	}}
}
