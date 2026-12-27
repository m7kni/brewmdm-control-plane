package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"
)

const (
	deviceGroupAgentRolloutDeliveriesPath = deviceGroupAgentRolloutPath + "/deliveries"
	mdmAgentRolloutRetryPath              = "/api/v1/mdm/enrolments/{enrolmentId}/agent-rollout/retry"
)

// AgentRolloutDeliveryService lists the automatic agent enrolments a group's
// setting started and starts another for one Mac. Each method repeats the
// actor's authority inside its own transaction, and none returns a token.
type AgentRolloutDeliveryService interface {
	ListDeliveries(ctx context.Context, session auth.Session, groupID, cursor string) (agentrollout.DeliveryPage, error)
	Retry(ctx context.Context, session auth.Session, enrolmentID string) (agentrollout.DeliveryView, error)
}

func (routes deviceGroupRoutes) listAgentRolloutDeliveries(writer http.ResponseWriter, request *http.Request) {
	session, search, cursor, ok := routes.readRequest(writer, request)
	groupID := chi.URLParam(request, "groupId")
	if !ok {
		return
	}
	if search != "" || cursor != "" && !canonicalid.Valid(cursor) || !canonicalid.Valid(groupID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if routes.config.AgentRollouts == nil {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	page, err := routes.config.AgentRollouts.ListDeliveries(request.Context(), session, groupID, cursor)
	if err != nil {
		writeDeviceGroupAgentRolloutFailure(writer, err)
		return
	}
	routes.write(writer, http.StatusOK, page)
}

// retryAgentRollout takes no body and no Idempotency-Key: while the delivery it
// starts is running, a repeat is refused.
func (routes deviceGroupRoutes) retryAgentRollout(writer http.ResponseWriter, request *http.Request) {
	enrolmentID := chi.URLParam(request, "enrolmentId")
	if !canonicalid.Valid(enrolmentID) || !validBodylessBrowserMutation(request, routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if routes.config.AgentRollouts == nil {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	delivery, err := routes.config.AgentRollouts.Retry(request.Context(), session, enrolmentID)
	switch {
	case errors.Is(err, agentrollout.ErrInProgress):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "agent-rollout-in-progress", "cause": "An automatic agent enrolment is already in progress on this Mac.", "retryable": false})
	case errors.Is(err, agentrollout.ErrNotEligible):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "agent-rollout-not-eligible", "cause": "This Mac cannot be enrolled automatically now. It must be supervised, in a group with automatic agent rollout on, have the agent installed, and have no active agent linked to it.", "retryable": false})
	case err != nil:
		writeDeviceGroupAgentRolloutFailure(writer, err)
	default:
		writeNoStoreJSON(writer, http.StatusAccepted, delivery)
	}
}
