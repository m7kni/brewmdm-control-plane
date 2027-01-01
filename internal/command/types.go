package command

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// ErrVersionCeiling reports that a signed version ceiling does not admit the
// package for at least one target. It is a kind of ErrConflict.
var ErrVersionCeiling = fmt.Errorf("%w: a version ceiling holds the package back", ErrConflict)

var (
	ErrForbidden    = errors.New("operation authority is unavailable")
	ErrUnauthorized = errors.New("operation device authority is unavailable")
	ErrInvalid      = errors.New("operation input is invalid")
	ErrNotFound     = errors.New("operation is unavailable")
	ErrConflict     = errors.New("operation state conflicts")
	ErrExpired      = errors.New("operation expiration elapsed before persistence")
	ErrUnavailable  = errors.New("operation store is unavailable")
)

type CreateInput struct {
	OwnerUserID string
	SessionID   string
	// Agent is the admitted agent grant that issues the request in place of a
	// browser session; SessionID is then empty.
	Agent              *auth.Session
	IdempotencyDigest  []byte
	RequestFingerprint []byte
	Operation          protocol.HomebrewPolicyOperationV1
	Target             protocol.HomebrewPackageReferenceV1
	CaskUpgradePolicy  *protocol.HomebrewCaskUpgradePolicyV1
	TargetEndpointIDs  []string
}

// RevalidationCoordinates identify policy authority already locked by the
// command store before mutable evidence is checked.
type RevalidationCoordinates struct {
	BaselineRevision int64
	SigningEpoch     int64
}

// RevalidationResolver checks mutable evidence after the store has acquired
// quota, policy, and target locks in the canonical materialization order.
type RevalidationResolver func(context.Context, pgx.Tx, RevalidationCoordinates) error

// MaterializeInput is the session-independent operation persistence contract.
// The caller must establish current actor authority in the same transaction
// before calling Store.MaterializeAuthorizedInTx.
type MaterializeInput struct {
	Agent              *auth.Session
	CreatorUserID      string
	IdempotencyDigest  []byte
	RequestFingerprint []byte
	Operation          protocol.HomebrewPolicyOperationV1
	Target             protocol.HomebrewPackageReferenceV1
	CaskUpgradePolicy  *protocol.HomebrewCaskUpgradePolicyV1
	TargetEndpointIDs  []string
	GroupProvenance    *GroupProvenance
	ExpiresAt          time.Time
}

// GroupProvenance identifies the immutable static-group revision that selected
// an operation's explicit endpoint snapshot. Delivery never re-resolves it.
type GroupProvenance struct {
	GroupID          string
	Revision         uint64
	Name             string
	MembershipDigest string
	// Skipped is the group members this action left out.
	Skipped []targetplatform.Skipped `json:"skippedTargets,omitempty"`
}

// CampaignChild identifies the campaign materialization that owns an
// operation. Direct operations have no campaign child.
type CampaignChild struct {
	CampaignID  string
	StageNumber uint64
	BatchNumber uint64
}

type CreateResult struct {
	Request   protocol.OperationRequestV1
	Targets   []protocol.OperationTargetSnapshotEntryV1
	ExpiresAt time.Time
	Replayed  bool
	Group     *GroupProvenance
	// LeftOut names requested Macs with no target. A replay does not repeat it.
	LeftOut []policyservice.LeftOutMac
}

type DeviceBinding struct {
	EndpointID string
	KeyID      string
	SessionID  string
}

type CancelInput struct {
	OwnerUserID        string
	SessionID          string
	Agent              *auth.Session
	OperationID        string
	IdempotencyDigest  []byte
	RequestFingerprint []byte
}

type CancelResult struct {
	OperationID string
	CancelledAt time.Time
	Replayed    bool
}

type AuthorityTerminalization struct {
	EndpointID string
	At         time.Time
}

type FailureCause struct {
	Outcome         string `json:"outcome"`
	Platform        string `json:"platform"`
	PolicyUnchanged bool   `json:"policyUnchanged"`
}

type FailureGroup struct {
	FailureCause
	Count int64 `json:"count"`
}

type TargetView struct {
	FailureCause        *FailureCause
	EndpointName        string
	EndpointID          string
	State               TargetState
	AttemptCount        int64
	InitialQueuedAt     time.Time
	AcknowledgedAt      time.Time
	TerminalAt          time.Time
	OfferBlockReason    *string
	TerminalDisposition *string
	Manifest            *protocol.OperationOutputManifestV1
	OutputSummary       *protocol.OperationOutputSummaryV1
}

type TargetCounts struct {
	Queued, Offered, Acknowledged, Running int64
	Succeeded, Failed, Cancelled, Expired  int64
	AuthorityRevoked                       int64
}

type OperationView struct {
	FailureGroups    []FailureGroup
	Request          protocol.OperationRequestV1
	ExpiresAt        time.Time
	Counts           TargetCounts
	Targets          []TargetView
	NextTargetCursor *string
	Group            *GroupProvenance
	Campaign         *CampaignChild
}

type ReadInput struct {
	OwnerUserID string
	SessionID   string
	OperationID string
	Targets     TargetListFilter
	PageItems   uint64
}

type ListInput struct {
	OwnerUserID       string
	SessionID         string
	BeforeOperationID string
	Filter            ListFilter
	PageItems         uint64
}

// ListFilter is the closed server-side operation-list filter set. Its
// cursor coordinate remains separate in ListInput so it cannot be confused
// with a caller supplied temporal boundary.
type ListFilter struct {
	State                 string
	EndpointID            string
	From, To, CompletedBy *time.Time
	Search                string
	Sort                  OperationListSort
	Direction             OperationSortDirection
}

type OperationListSort string

const (
	OperationListSortCreatedAt       OperationListSort = "createdAt"
	OperationListSortPackageIdentity OperationListSort = "packageIdentity"
)

type OperationTargetListSort string

const (
	OperationTargetListSortEndpointID OperationTargetListSort = "endpointId"
)

type OperationSortDirection string

const (
	OperationSortAscending  OperationSortDirection = "asc"
	OperationSortDescending OperationSortDirection = "desc"
)

// TargetListFilter is the closed direct-operation target list grammar.
// Cursor remains opaque at the HTTP boundary and carries this full query.
type TargetListFilter struct {
	Search              string
	State               string
	TerminalDisposition string
	Sort                OperationTargetListSort
	Direction           OperationSortDirection
	Cursor              string
}

// ClosedTap is the public summary of one permanently closed target.
type ClosedTap struct {
	OperationID string `json:"operationId"`
	EndpointID  string `json:"endpointId"`
	TapName     string `json:"tapName"`
	Reason      string `json:"reason"`
}

type ListResult struct {
	ClosedTaps      []ClosedTap
	Operations      []OperationView
	NextOperationID *string
}
