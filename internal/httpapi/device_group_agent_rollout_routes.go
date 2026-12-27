package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

const deviceGroupAgentRolloutPath = "/api/v1/device-groups/{groupId}/agent-rollout"

// deviceGroupAgentRolloutBodyBytes bounds the closed request body: a switch,
// one group ID, one revision and their names.
const deviceGroupAgentRolloutBodyBytes = 512

// deviceGroupAgentRollouts reads and saves a device group's automatic agent
// rollout setting. The production group service implements it; each method
// repeats the actor's authority inside its own transaction.
type deviceGroupAgentRollouts interface {
	ReadAgentRollout(ctx context.Context, session auth.Session, groupID string) (groups.AgentRolloutView, error)
	SaveAgentRollout(ctx context.Context, session auth.Session, groupID string, enabled bool, targetGroupID *string, expectedRevision uint64) (groups.AgentRolloutChange, error)
}

func (routes deviceGroupRoutes) readAgentRollout(writer http.ResponseWriter, request *http.Request) {
	session, search, cursor, ok := routes.readRequest(writer, request)
	groupID := chi.URLParam(request, "groupId")
	if !ok {
		return
	}
	if search != "" || cursor != "" || !canonicalid.Valid(groupID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	service, ok := routes.config.Service.(deviceGroupAgentRollouts)
	if !ok {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	view, err := service.ReadAgentRollout(request.Context(), session, groupID)
	if err != nil {
		writeDeviceGroupAgentRolloutFailure(writer, err)
		return
	}
	if view.GroupID != groupID {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

// saveAgentRollout is PUT {"enabled": bool, "targetGroupId": uuid | null,
// "expectedRevision": n}. The request is naturally idempotent: asking for the
// setting the group already has succeeds without a change, so it takes no
// Idempotency-Key.
func (routes deviceGroupRoutes) saveAgentRollout(writer http.ResponseWriter, request *http.Request) {
	groupID := chi.URLParam(request, "groupId")
	if !canonicalid.Valid(groupID) || request.URL.RawQuery != "" || request.URL.ForceQuery || request.Body == nil || !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, deviceGroupAgentRolloutBodyBytes))
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		Enabled          json.RawMessage `json:"enabled"`
		TargetGroupID    *string         `json:"targetGroupId"`
		ExpectedRevision json.RawMessage `json:"expectedRevision"`
	}
	if !decodeExact(raw, &body, "enabled", "targetGroupId", "expectedRevision") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	enabled := string(body.Enabled) == "true"
	expected, valid := strictNonNegativeRevision(body.ExpectedRevision)
	// On needs a target and off takes none, so a client cannot believe it
	// kept a target the server dropped.
	if !valid || !enabled && string(body.Enabled) != "false" || enabled != (body.TargetGroupID != nil) || body.TargetGroupID != nil && !canonicalid.Valid(*body.TargetGroupID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(deviceGroupAgentRollouts)
	if !ok {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	result, err := service.SaveAgentRollout(request.Context(), session, groupID, enabled, body.TargetGroupID, expected)
	if err != nil {
		writeDeviceGroupAgentRolloutFailure(writer, err)
		return
	}
	if result.GroupID != groupID {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func writeDeviceGroupAgentRolloutFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, groups.ErrAgentRolloutChanged):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "agent-rollout-changed", "cause": "The automatic agent rollout setting changed after it was read. Reload and try again.", "retryable": false})
	case errors.Is(err, groups.ErrAgentRolloutTarget):
		writeNoStoreJSON(writer, http.StatusUnprocessableEntity, map[string]any{"error": "agent-rollout-target-unavailable", "cause": "New agents cannot be added to this group automatically. Choose a static group that no secret is delivered to.", "retryable": false})
	default:
		writeDeviceGroupFailure(writer, err)
	}
}
