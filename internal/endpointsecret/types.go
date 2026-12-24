package endpointsecret

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

var (
	ErrInvalid     = errors.New("endpoint secret input is invalid")
	ErrForbidden   = errors.New("endpoint secret operation is forbidden")
	ErrNotFound    = errors.New("endpoint secret is not found")
	ErrConflict    = errors.New("endpoint secret state conflicts")
	ErrUnavailable = errors.New("endpoint secret service is unavailable")
)

// AgentRolloutTargetError is the ErrConflict of a secret for a group that an
// automatic agent rollout adds new agents to: agents that enrol with no
// approval would receive it. Saving a rollout refuses the same pair the other
// way round.
type AgentRolloutTargetError struct {
	// Rollout is the name of the group whose rollout it is.
	Rollout string
}

func (err AgentRolloutTargetError) Error() string {
	return fmt.Sprintf("%v: the automatic agent rollout of group %q adds agents to a target group", ErrConflict, err.Rollout)
}

func (AgentRolloutTargetError) Unwrap() error { return ErrConflict }

type Target struct {
	EndpointIDs []string `json:"endpointIds"`
	GroupIDs    []string `json:"groupIds"`
}

// MarshalJSON keeps both target collections present as arrays for owner API
// responses, including views that target only one kind of subject.
func (target Target) MarshalJSON() ([]byte, error) {
	endpointIDs := target.EndpointIDs
	if endpointIDs == nil {
		endpointIDs = []string{}
	}
	groupIDs := target.GroupIDs
	if groupIDs == nil {
		groupIDs = []string{}
	}
	return json.Marshal(struct {
		EndpointIDs []string `json:"endpointIds"`
		GroupIDs    []string `json:"groupIds"`
	}{EndpointIDs: endpointIDs, GroupIDs: groupIDs})
}

type SetInput struct {
	DisplayName             string `json:"displayName"`
	EnvironmentVariableName string `json:"environmentVariableName"`
	Value                   string `json:"value"`
	Targets                 Target `json:"targets"`
}

type View struct {
	ID                      string     `json:"id"`
	RevisionID              *string    `json:"revisionId"`
	DisplayName             string     `json:"displayName"`
	EnvironmentVariableName string     `json:"environmentVariableName"`
	Targets                 Target     `json:"targets"`
	CreatedAt               time.Time  `json:"createdAt"`
	RotatedAt               *time.Time `json:"rotatedAt"`
	DeletedAt               *time.Time `json:"deletedAt"`
	// SkippedTargets names the members of a target group whose platform takes no secret.
	SkippedTargets []targetplatform.Skipped `json:"skippedTargets,omitempty"`
}

type DeliveryCorrelation struct {
	OperationID       string
	DeliveryAttemptID string
	OfferDigest       string
}
