package catalogue

import (
	"crypto/sha256"
	"errors"
	"sort"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var (
	ErrInvalidRequest  = errors.New("catalogue request is invalid")
	ErrTerminalRequest = errors.New("catalogue request is terminal")
	ErrForbidden       = errors.New("catalogue request is forbidden")
	ErrNotFound        = errors.New("catalogue request is not found")
	ErrConflict        = errors.New("catalogue request conflicts")
	ErrUnavailable     = errors.New("catalogue request is unavailable")
)

type RequestState string

const (
	RequestPending   RequestState = "pending"
	RequestApproved  RequestState = "approved"
	RequestRejected  RequestState = "rejected"
	RequestWithdrawn RequestState = "withdrawn"
)

type Creator struct {
	Kind           string  `json:"kind"`
	UserID         *string `json:"userId,omitempty"`
	DeviceID       *string `json:"deviceId,omitempty"`
	LocalUID       *uint64 `json:"localUid,omitempty"`
	AuditSessionID *int64  `json:"auditSessionId,omitempty"`
}

type Request struct {
	ID                       string            `json:"id"`
	Kind                     string            `json:"kind"`
	Identity                 string            `json:"identity"`
	Creator                  Creator           `json:"creator"`
	Justification            string            `json:"justification"`
	State                    RequestState      `json:"state"`
	CreatedAt                time.Time         `json:"createdAt"`
	StateChangedAt           time.Time         `json:"stateChangedAt"`
	StateChangedByUserID     *string           `json:"stateChangedByUserId"`
	RejectionReason          *string           `json:"rejectionReason"`
	ProposedPolicyRevisionID *string           `json:"proposedPolicyRevisionId"`
	GlobalPopularity         *GlobalPopularity `json:"-"`
	ActivatedPolicyRevision  *int64            `json:"-"`
}

// Proposal is a draft only. It has no operation ID and has not been inserted
// into policy_baselines; only the Owner policy activation path can do that.
type Proposal struct {
	ID                     string
	RequestID              string
	ActiveBaselineID       string
	ActiveBaselineRevision uint64
	CanonicalPayload       []byte
	CanonicalPayloadDigest []byte
	ProposedByUserID       string
	ProposedAt             time.Time
}

// RequestService owns pure lifecycle transitions. Persistence binds these
// transitions to locks, receipt replay and quota admission in one transaction.
type RequestService struct{}

func (RequestService) NewPending(id, kind, identity string, creator Creator, justification string, now time.Time) (Request, error) {
	if !canonicalID(id) || !validRequestKind(kind) || identity == "" || !validCreator(creator) || justification == "" || now.IsZero() {
		return Request{}, ErrInvalidRequest
	}
	now = now.UTC()
	return Request{ID: id, Kind: kind, Identity: identity, Creator: copyCreator(creator), Justification: justification, State: RequestPending, CreatedAt: now, StateChangedAt: now}, nil
}

func (RequestService) Approve(request Request, approverID, proposalID, activeBaselineID string, activeRevision uint64, active protocol.EffectivePolicyPayloadV2, now time.Time) (Request, Proposal, error) {
	if !validRequest(request) || request.State != RequestPending || !canonicalID(approverID) || !canonicalID(proposalID) || !canonicalID(activeBaselineID) || activeRevision == 0 || now.IsZero() {
		if validRequest(request) && request.State != RequestPending {
			return Request{}, Proposal{}, ErrTerminalRequest
		}
		return Request{}, Proposal{}, ErrInvalidRequest
	}
	proposal, changed, err := buildProposal(request, approverID, proposalID, activeBaselineID, activeRevision, active, now)
	if err != nil {
		return Request{}, Proposal{}, err
	}
	request.State = RequestApproved
	request.StateChangedAt = changed
	request.StateChangedByUserID = stringPointer(approverID)
	request.ProposedPolicyRevisionID = stringPointer(proposalID)
	return request, proposal, nil
}

// Rebase builds a fresh unactivated draft against activeRevision for an
// approved request whose current draft is based on an older revision.
func (RequestService) Rebase(request Request, currentProposalBaseRevision uint64, activated bool, rebaserID, proposalID, activeBaselineID string, activeRevision uint64, active protocol.EffectivePolicyPayloadV2, now time.Time) (Request, Proposal, error) {
	if !validRequest(request) || !canonicalID(rebaserID) || !canonicalID(proposalID) || !canonicalID(activeBaselineID) || activeRevision == 0 || currentProposalBaseRevision == 0 || now.IsZero() {
		return Request{}, Proposal{}, ErrInvalidRequest
	}
	if request.State != RequestApproved {
		return Request{}, Proposal{}, ErrTerminalRequest
	}
	if activated || currentProposalBaseRevision >= activeRevision {
		return Request{}, Proposal{}, ErrConflict
	}
	proposal, _, err := buildProposal(request, rebaserID, proposalID, activeBaselineID, activeRevision, active, now)
	if err != nil {
		return Request{}, Proposal{}, ErrConflict
	}
	request.ProposedPolicyRevisionID = stringPointer(proposalID)
	return request, proposal, nil
}

func buildProposal(request Request, proposerID, proposalID, activeBaselineID string, activeRevision uint64, active protocol.EffectivePolicyPayloadV2, now time.Time) (Proposal, time.Time, error) {
	payload, err := proposalPayload(active, request.Kind, request.Identity)
	if err != nil {
		return Proposal{}, time.Time{}, ErrInvalidRequest
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		return Proposal{}, time.Time{}, ErrInvalidRequest
	}
	digest := sha256.Sum256(canonical)
	changed := now.UTC()
	return Proposal{
		ID: proposalID, RequestID: request.ID, ActiveBaselineID: activeBaselineID, ActiveBaselineRevision: activeRevision,
		CanonicalPayload: append([]byte(nil), canonical...), CanonicalPayloadDigest: append([]byte(nil), digest[:]...),
		ProposedByUserID: proposerID, ProposedAt: changed,
	}, changed, nil
}

func (RequestService) Reject(request Request, approverID, reason string, now time.Time) (Request, error) {
	if !validRequest(request) || request.State != RequestPending || !canonicalID(approverID) || reason == "" || now.IsZero() {
		if validRequest(request) && request.State != RequestPending {
			return Request{}, ErrTerminalRequest
		}
		return Request{}, ErrInvalidRequest
	}
	request.State = RequestRejected
	request.StateChangedAt = now.UTC()
	request.StateChangedByUserID = stringPointer(approverID)
	request.RejectionReason = stringPointer(reason)
	return request, nil
}

func (RequestService) Withdraw(request Request, creator Creator, now time.Time) (Request, error) {
	if !validRequest(request) || request.State != RequestPending || !sameCreator(request.Creator, creator) || now.IsZero() {
		if validRequest(request) && request.State != RequestPending {
			return Request{}, ErrTerminalRequest
		}
		return Request{}, ErrInvalidRequest
	}
	request.State = RequestWithdrawn
	request.StateChangedAt = now.UTC()
	return request, nil
}

func proposalPayload(active protocol.EffectivePolicyPayloadV2, kind, identity string) (protocol.EffectivePolicyPayloadV2, error) {
	if _, err := protocol.CanonicalizeEffectivePolicyPayloadV2(active); err != nil || !validRequestKind(kind) || identity == "" {
		return protocol.EffectivePolicyPayloadV2{}, ErrInvalidRequest
	}
	identity = policyname.Package(identity)
	// Copy the sections we may edit; all other policy terms stay unchanged.
	result := active
	result.Formulae, result.Casks = copyPolicySection(active.Formulae), copyPolicySection(active.Casks)
	section := &result.Formulae
	if kind == "cask" {
		section = &result.Casks
	}
	if section.Admission == protocol.EffectivePolicyAdmissionV2Open {
		// A request may only be created for a package outside active policy. An
		// open section already permits it and therefore has no honest draft.
		return protocol.EffectivePolicyPayloadV2{}, ErrInvalidRequest
	}
	if contains(section.Prohibited, identity) {
		return protocol.EffectivePolicyPayloadV2{}, ErrInvalidRequest
	}
	section.Allowed = appendSortedUnique(section.Allowed, identity)
	return result, nil
}

func copyPolicySection(value protocol.EffectivePolicySectionV2) protocol.EffectivePolicySectionV2 {
	return protocol.EffectivePolicySectionV2{Admission: value.Admission, Allowed: append([]string(nil), value.Allowed...), Required: append([]string(nil), value.Required...), Prohibited: append([]string(nil), value.Prohibited...)}
}

func appendSortedUnique(values []string, wanted string) []string {
	result := append([]string(nil), values...)
	index := sort.SearchStrings(result, wanted)
	if index < len(result) && result[index] == wanted {
		return result
	}
	result = append(result, "")
	copy(result[index+1:], result[index:])
	result[index] = wanted
	return result
}

func validRequest(value Request) bool {
	if !canonicalID(value.ID) || !validRequestKind(value.Kind) || value.Identity == "" || !validCreator(value.Creator) || value.Justification == "" || value.CreatedAt.IsZero() || value.StateChangedAt.Before(value.CreatedAt) {
		return false
	}
	switch value.State {
	case RequestPending, RequestWithdrawn:
		return value.StateChangedByUserID == nil && value.RejectionReason == nil && value.ProposedPolicyRevisionID == nil
	case RequestApproved:
		return textID(value.StateChangedByUserID) && value.RejectionReason == nil && textID(value.ProposedPolicyRevisionID)
	case RequestRejected:
		return textID(value.StateChangedByUserID) && value.RejectionReason != nil && *value.RejectionReason != "" && value.ProposedPolicyRevisionID == nil
	default:
		return false
	}
}

func validCreator(value Creator) bool {
	switch value.Kind {
	case "console-user":
		return textID(value.UserID) && value.DeviceID == nil && value.LocalUID == nil && value.AuditSessionID == nil
	case "device-self-service":
		return value.UserID == nil && textID(value.DeviceID) && value.LocalUID != nil && *value.LocalUID > 0 && value.AuditSessionID != nil && *value.AuditSessionID >= 0
	default:
		return false
	}
}

func sameCreator(left, right Creator) bool {
	if left.Kind != right.Kind {
		return false
	}
	if left.Kind == "console-user" {
		return textEqual(left.UserID, right.UserID)
	}
	return textEqual(left.DeviceID, right.DeviceID) && uintEqual(left.LocalUID, right.LocalUID) && intEqual(left.AuditSessionID, right.AuditSessionID)
}

func copyCreator(value Creator) Creator {
	return Creator{Kind: value.Kind, UserID: copyText(value.UserID), DeviceID: copyText(value.DeviceID), LocalUID: copyUint(value.LocalUID), AuditSessionID: copyInt(value.AuditSessionID)}
}
func copyUint(value *uint64) *uint64 {
	if value == nil {
		return nil
	}
	result := *value
	return &result
}
func copyInt(value *int64) *int64 {
	if value == nil {
		return nil
	}
	result := *value
	return &result
}
func stringPointer(value string) *string { result := value; return &result }
func textID(value *string) bool          { return value != nil && canonicalID(*value) }
func textEqual(left, right *string) bool { return left != nil && right != nil && *left == *right }
func uintEqual(left, right *uint64) bool { return left != nil && right != nil && *left == *right }
func intEqual(left, right *int64) bool   { return left != nil && right != nil && *left == *right }
func validRequestKind(value string) bool { return value == "formula" || value == "cask" }
func canonicalID(value string) bool      { return canonicalid.Valid(value) }
