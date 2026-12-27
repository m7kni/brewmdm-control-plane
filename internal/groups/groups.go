// Package groups owns revisioned device groups and their immutable
// resolution boundary for command materialization.
package groups

import (
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

var (
	ErrForbidden   = errors.New("device group authority is unavailable")
	ErrNotFound    = errors.New("device group is unavailable")
	ErrInvalid     = errors.New("device group input is invalid")
	ErrConflict    = errors.New("device group conflicts")
	ErrUnavailable = errors.New("device group service is unavailable")
)

// Limits are supplied by the integration-owned limits source. No fallback is
// permitted because all externally reachable bounds belong to that source.
type Limits struct {
	PageItems            uint64
	CursorUTF8Bytes      uint64
	ResponseBytes        uint64
	NameUTF8Bytes        uint64
	DescriptionUTF8Bytes uint64
	MaximumTargets       uint64
}

type Service struct {
	pool   *pgxpool.Pool
	limits Limits
}

func NewService(pool *pgxpool.Pool, limits Limits) *Service {
	return &Service{pool: pool, limits: limits}
}

type CreateInput struct {
	UserID, SessionID                     string
	Name                                  string
	Description                           *string
	EndpointIDs                           []string
	EnrolmentIDs                          []string
	IdempotencyDigest, RequestFingerprint []byte
}

type ReviseInput struct {
	UserID, SessionID string
	GroupID           string
	Name              string
	Description       *string
	EndpointIDs       []string
	// Nil keeps current MDM members. A non-nil slice replaces them on a static group.
	EnrolmentIDs                          []string
	IdempotencyDigest, RequestFingerprint []byte
}

type Group struct {
	Ownership                *codeownership.Metadata `json:"ownership"`
	ID                       string                  `json:"id"`
	Name                     string                  `json:"name"`
	Description              *string                 `json:"description"`
	Kind                     string                  `json:"kind"`
	CurrentRevision          uint64                  `json:"currentRevision"`
	MemberCount              uint64                  `json:"memberCount"`
	EndpointCount            uint64                  `json:"endpointCount"`
	DeviceReportedMembership bool                    `json:"deviceReportedMembership,omitempty"`
	CreatedAt                time.Time               `json:"createdAt"`
	UpdatedAt                time.Time               `json:"updatedAt"`
}

type Revision struct {
	GroupID          string    `json:"groupId"`
	Revision         uint64    `json:"revision"`
	Name             string    `json:"name"`
	Description      *string   `json:"description"`
	MembershipDigest string    `json:"membershipDigest"`
	EndpointIDs      []string  `json:"endpointIds"`
	CreatedByUserID  string    `json:"createdByUserId"`
	CreatedAt        time.Time `json:"createdAt"`
	// AgentlessEnrolmentIDs are the MDM enrolments (no active agent endpoint) a
	// this revision holds. Internal targeting can use these
	// separately from EndpointIDs, which remains the agent membership only.
	AgentlessEnrolmentIDs []string    `json:"-"`
	MDMMembers            []MDMMember `json:"mdmMembers"`
}

// MDMMember identifies a revision member without an active agent endpoint.
// It carries no device facts, and never appears in EndpointIDs.
type MDMMember struct {
	EnrolmentID string `json:"enrolmentId"`
	Source      string `json:"source"`
}

const (
	KindStatic      = "static"
	KindDynamic     = "dynamic"
	MemberSourceMDM = "mdm"
)

// EndpointMember is the minimal live display data for an agent member. It
// belongs to the current detail read, never the immutable revision itself.
type EndpointMember struct {
	DeviceName  *string `json:"deviceName,omitempty"`
	LogicalName *string `json:"logicalName,omitempty"`
	ModelName   *string `json:"modelName,omitempty"`
	EndpointID  string  `json:"endpointId"`
	Name        string  `json:"name"`
	Platform    string  `json:"platform"`
	Liveness    *string `json:"liveness"`
}

type MutationResult struct {
	MDMDisplay                 map[string]inventory.EnrolmentDisplay `json:"mdmDisplay,omitempty"`
	Group                      Group                                 `json:"group"`
	Revision                   Revision                              `json:"revision"`
	Replayed                   bool                                  `json:"replayed"`
	EndpointMembers            []EndpointMember                      `json:"endpointMembers,omitempty"`
	EndpointMembersIncomplete  bool                                  `json:"-"`
	DirectoryMembers           []DirectoryMemberEvidence             `json:"directoryMembers,omitempty"`
	DirectoryMembersIncomplete bool                                  `json:"-"`
}

// CurrentDetail is the current group read envelope. Its exact revision takes
// priority over optional live display data in the response budget.
type CurrentDetail struct {
	Result MutationResult `json:"result"`
}

// FrozenRevision is the exact immutable operation-target provenance returned
// to the root-owned command transaction. It intentionally has no "current"
// resolver: operation authority must provide the revision explicitly.
type FrozenRevision struct {
	GroupID          string
	Revision         uint64
	Name             string
	Description      *string
	MembershipDigest string
	EndpointIDs      []string
}

type ListInput struct {
	UserID, SessionID string
	Search, Cursor    string
}

type Page struct {
	Items      []Group `json:"items"`
	NextCursor *string `json:"nextCursor"`
}
