package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery/deliveryorigin"
)

// AgentManagedScriptReadinessRepository rechecks the active session, pair,
// platform and bound origin, and reconciles the inspected fence in one
// transaction. Results are returned only after commit. ErrUnauthorized masks
// authority mismatches; ErrConflict masks stale fences. An acknowledgement with
// a current fence and a different publication returns committed history-invalid.
type AgentManagedScriptReadinessRepository interface {
	ReconcileScriptReadiness(context.Context, endpoint.SessionTokenDigest, managedscript.ReadinessInput) (managedscript.ReadinessResult, error)
}

type managedScriptReadiness struct {
	repository AgentManagedScriptReadinessRepository
	origin     string
}

const scriptReadinessMember = "scriptReadiness"

func newManagedScriptReadiness(repository AgentManagedScriptReadinessRepository, origin string) (managedScriptReadiness, error) {
	if repository == nil {
		return managedScriptReadiness{}, nil
	}
	if _, _, err := deliveryorigin.Validate(origin); err != nil {
		return managedScriptReadiness{}, errors.New("script readiness requires the canonical bound agent origin")
	}
	return managedScriptReadiness{repository: repository, origin: origin}, nil
}

// Recognition is deliberately broader than acceptance: escaped and mis-cased
// spellings of the reserved member go to the closed decoder and never fall back.
// Unrelated objects go to the legacy decoder with their original bytes intact.
func selectsScriptReadiness(raw []byte) bool {
	raw = bytes.TrimPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("\xef\xbb\xbf"))
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	var discard json.RawMessage
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return false
		}
		if strings.EqualFold(key, scriptReadinessMember) {
			return true
		}
		if err := decoder.Decode(&discard); err != nil {
			return false
		}
	}
	return false
}

var scriptReadinessEnvelope = strictObject{
	fields:   map[string]strictRule{scriptReadinessMember: {kind: strictJSONObject}},
	required: required(scriptReadinessMember),
}

var scriptReadinessFields = strictObject{
	fields: map[string]strictRule{
		"instanceId": {kind: strictString}, "deviceId": {kind: strictString},
		"bindingGeneration": {kind: strictString}, "operation": {kind: strictString},
		"inspectionId": {kind: strictString}, "publicationId": {kind: strictString}, "reason": {kind: strictString},
	},
	required: required("instanceId", "deviceId", "bindingGeneration", "operation"),
}

func decodeScriptReadiness(raw []byte) (managedscript.ReadinessInput, bool) {
	// Every allowed key and value is literal ASCII. Escapes cannot be needed
	// here, and would disguise mis-spelled keys or non-canonical identifiers.
	if bytes.IndexByte(raw, '\\') >= 0 {
		return managedscript.ReadinessInput{}, false
	}
	outer, err := decodeStrictObject(raw, scriptReadinessEnvelope)
	if err != nil {
		return managedscript.ReadinessInput{}, false
	}
	fields, err := decodeStrictObject(outer[scriptReadinessMember], scriptReadinessFields)
	if err != nil {
		return managedscript.ReadinessInput{}, false
	}
	instance, instanceOK := scriptReadinessUUID(fields["instanceId"])
	device, deviceOK := scriptReadinessUUID(fields["deviceId"])
	generation, generationOK := scriptReadinessUUID(fields["bindingGeneration"])
	if !instanceOK || !deviceOK || !generationOK {
		return managedscript.ReadinessInput{}, false
	}
	operation, _ := decodeJSONString(fields["operation"])
	input := managedscript.ReadinessInput{InstanceID: instance, DeviceID: device, BindingGeneration: generation, Operation: operation}
	_, hasInspection := fields["inspectionId"]
	_, hasPublication := fields["publicationId"]
	_, hasReason := fields["reason"]
	switch operation {
	case "inspect":
		return input, !hasInspection && !hasPublication && !hasReason
	case "acknowledge":
		inspection, inspectionOK := scriptReadinessUUID(fields["inspectionId"])
		publication, publicationOK := scriptReadinessUUID(fields["publicationId"])
		input.InspectionID, input.PublicationID = inspection, publication
		return input, inspectionOK && publicationOK && !hasReason
	case "refuse":
		input.Reason, _ = decodeJSONString(fields["reason"])
		return input, !hasInspection && !hasPublication && validScriptReadinessReason(input.Reason)
	default:
		return managedscript.ReadinessInput{}, false
	}
}

func scriptReadinessUUID(raw json.RawMessage) (uuid.UUID, bool) {
	value, ok := decodeJSONString(raw)
	if !ok {
		return uuid.Nil, false
	}
	id, err := canonicalid.Read(value)
	return id, err == nil
}

func validScriptReadinessReason(reason string) bool {
	return reason == "history-missing" || reason == "history-invalid" || reason == "storage-unavailable"
}

func (routes managedScriptReadiness) reconcile(writer http.ResponseWriter, request *http.Request, digest endpoint.SessionTokenDigest, raw []byte) {
	// Only this alternative is bound to the agent host. Legacy result
	// submissions on the same route retain their original host handling.
	if !strings.EqualFold(request.Host, strings.TrimPrefix(routes.origin, "https://")) {
		writer.Header().Set("Cache-Control", "no-store")
		http.NotFound(writer, request)
		return
	}
	// net/http may move declared trailers out of Header; check both after
	// reading to EOF, when any undeclared chunked trailers are also visible.
	if len(request.Trailer) != 0 || headerPresent(request, "Trailer") {
		agentSchemaFailure(writer)
		return
	}
	input, valid := decodeScriptReadiness(raw)
	if !valid {
		agentSchemaFailure(writer)
		return
	}
	input.AgentOrigin = routes.origin
	result, err := routes.repository.ReconcileScriptReadiness(request.Context(), digest, input)
	switch {
	case errors.Is(err, managedscript.ErrUnauthorized):
		agentAuthenticationFailure(writer)
		return
	case errors.Is(err, managedscript.ErrConflict):
		writeFailure(writer, FailureSet{State: managedscript.ErrConflict})
		return
	case err != nil || !validScriptReadinessResult(input, result):
		writeFailure(writer, FailureSet{Dependency: managedscript.ErrUnavailable})
		return
	}
	payload := map[string]string{
		"instanceId": input.InstanceID.String(), "deviceId": input.DeviceID.String(),
		"bindingGeneration": input.BindingGeneration.String(), "state": result.State,
	}
	if result.InspectionID != uuid.Nil {
		payload["inspectionId"] = result.InspectionID.String()
	}
	if result.PublicationID != uuid.Nil {
		payload["publicationId"] = result.PublicationID.String()
	}
	if result.Reason != "" {
		payload["reason"] = result.Reason
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{scriptReadinessMember: payload})
}

func validScriptReadinessResult(input managedscript.ReadinessInput, result managedscript.ReadinessResult) bool {
	actionable := result.State == "pending" || result.State == "eligible"
	if (result.InspectionID != uuid.Nil) != (input.Operation == "inspect" && actionable) ||
		(result.PublicationID != uuid.Nil) != (result.State == "eligible") {
		return false
	}
	if input.Operation == "acknowledge" {
		// A current fence with a different publication records a terminal
		// refusal, not an eligible acknowledgement or a retryable error.
		if result.State == "refused" {
			return result.Reason == "history-invalid"
		}
		return result.State == "eligible" && result.PublicationID == input.PublicationID && result.Reason == ""
	}
	switch result.State {
	case "pending", "eligible":
		if input.Operation == "refuse" {
			// A terminal report cannot leave a known row pending or eligible.
			return input.Reason == "storage-unavailable" && result.Reason == "storage-unavailable"
		}
		return input.Operation == "inspect" && (result.Reason == "" || result.Reason == "storage-unavailable")
	case "refused":
		return result.Reason == "history-missing" || result.Reason == "history-invalid"
	case "unknown":
		return result.Reason == ""
	default:
		return false
	}
}
