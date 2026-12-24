// Package mirrorassignment owns immutable Homebrew mirror assignment delivery
// and endpoint evidence transitions.
package mirrorassignment

import (
	"bytes"
	"context"
	"errors"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

var (
	ErrInvalidInput = errors.New("invalid mirror assignment input")
	ErrUnauthorized = errors.New("mirror assignment authority refused")
	ErrConflict     = errors.New("mirror assignment state conflicts")
	ErrUnavailable  = errors.New("mirror assignment storage unavailable")
	// ErrNoCurrentAssignment means the endpoint has no current assignment. The
	// agent route answers it with 204 so an endpoint can tell "no mirror" apart
	// from a lost session (protocol batch 2026-11-29).
	ErrNoCurrentAssignment = errors.New("no current mirror assignment")
)

// AgentAuthority is the transaction-verified identity of the exact agent
// session that is attempting to mutate mirror assignment state.
type AgentAuthority struct {
	InstanceID string
	EndpointID string
	KeyID      string
}

// Repository is deliberately transaction-shaped: mutations cannot use a
// request-time authority result after the transaction begins.
type Repository interface {
	WithinTransaction(context.Context, func(Transaction) error) error
}

type Transaction interface {
	AuthorizeOwner(context.Context, auth.Session) (string, error)
	PublishAssignment(context.Context, Publication) error
	WithdrawAssignment(context.Context, auth.Session, WithdrawalRequest) (Withdrawal, error)
	ReadTarget(context.Context, auth.Session, string) (TargetStatus, error)
	ObserveWithdrawalClear(context.Context, StoredEvent, StoredAssignment) error
	AuthorizeAgent(context.Context, []byte) (AgentAuthority, error)
	CurrentAssignment(context.Context, string) (StoredAssignment, error)
	Assignment(context.Context, string, string, uint64) (StoredAssignment, error)
	Event(context.Context, string) (StoredEvent, bool, error)
	RememberEvent(context.Context, StoredEvent) error
	EndpointState(context.Context, string, StoredAssignment) (EndpointState, error)
	SaveEndpointState(context.Context, EndpointState) error
}

type Service struct{ repository Repository }

func NewService(repository Repository) *Service { return &Service{repository: repository} }

type Publication struct {
	Assignment            StoredAssignment
	InstanceID            string
	MaterialisationPlanID string
	MaterialisationDigest string
	CreatedByOwnerUserID  string
	EndpointIDs           []string
	IdempotencyDigest     []byte
	RequestFingerprint    []byte
}

// PublishMirrorAssignment preserves the owner's exact protocol bytes and a
// frozen target snapshot after repeating browser authority in the transaction.
func (service *Service) PublishMirrorAssignment(ctx context.Context, session auth.Session, raw []byte, endpointIDs []string, idempotencyDigest, requestFingerprint []byte) error {
	if service == nil || service.repository == nil || ctx == nil || len(endpointIDs) == 0 || len(idempotencyDigest) != 32 || len(requestFingerprint) != 32 {
		return ErrInvalidInput
	}
	assignment, err := protocol.DecodeHomebrewMirrorAssignmentV1(raw)
	if err != nil {
		return ErrInvalidInput
	}
	seen := make(map[string]struct{}, len(endpointIDs))
	for _, endpointID := range endpointIDs {
		if !canonicalid.Valid(endpointID) {
			return ErrInvalidInput
		}
		if _, exists := seen[endpointID]; exists {
			return ErrInvalidInput
		}
		seen[endpointID] = struct{}{}
	}
	publication := Publication{
		Assignment: StoredAssignment{Raw: append([]byte(nil), raw...), Digest: protocol.AssignmentDigestV1(raw), ID: assignment.AssignmentID, Revision: assignment.AssignmentRevision},
		InstanceID: assignment.InstanceID, MaterialisationPlanID: assignment.MaterialisationPlanID, MaterialisationDigest: assignment.MaterialisationPlanDigest,
		EndpointIDs: append([]string(nil), endpointIDs...), IdempotencyDigest: append([]byte(nil), idempotencyDigest...), RequestFingerprint: append([]byte(nil), requestFingerprint...),
	}
	return service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		actor, err := tx.AuthorizeOwner(ctx, session)
		if err != nil {
			return err
		}
		if actor == "" || actor != session.UserID {
			return ErrUnauthorized
		}
		publication.CreatedByOwnerUserID = actor
		return tx.PublishAssignment(ctx, publication)
	})
}

// Resolve returns the frozen, exact assignment bytes for the revalidated
// endpoint session. It does not serialize a replacement representation.
func (service *Service) Resolve(ctx context.Context, token []byte) ([]byte, error) {
	if service == nil || service.repository == nil || ctx == nil {
		return nil, ErrUnavailable
	}
	var raw []byte
	// The no-assignment sentinel is an outcome, not a failure: it is recorded
	// inside the closure and returned after the transaction commits, so the
	// transaction is not logged as failed.
	var noAssignment bool
	err := service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		authority, err := tx.AuthorizeAgent(ctx, token)
		if err != nil {
			return err
		}
		if authority.KeyID == "" {
			return ErrUnauthorized
		}
		assignment, err := tx.CurrentAssignment(ctx, authority.EndpointID)
		if errors.Is(err, ErrNoCurrentAssignment) {
			noAssignment = true
			return nil
		}
		if err != nil {
			return err
		}
		value, err := protocol.DecodeHomebrewMirrorAssignmentV1(assignment.Raw)
		if err != nil || value.InstanceID != authority.InstanceID || value.AssignmentID != assignment.ID || value.AssignmentRevision != assignment.Revision || !protocol.VerifyHomebrewMirrorAssignmentDigestV1(assignment.Raw, assignment.Digest) {
			return ErrUnavailable
		}
		raw = append([]byte(nil), assignment.Raw...)
		return nil
	})
	if err == nil && noAssignment {
		return nil, ErrNoCurrentAssignment
	}
	return raw, err
}

// ReportEffective records one strict protocol effective-state report.
func (service *Service) ReportEffective(ctx context.Context, token, raw []byte) error {
	if service == nil || service.repository == nil || ctx == nil {
		return ErrUnavailable
	}
	report, err := protocol.DecodeHomebrewMirrorEffectiveReportV1(raw)
	if err != nil {
		return ErrInvalidInput
	}
	return service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		authority, err := tx.AuthorizeAgent(ctx, token)
		if err != nil {
			return err
		}
		if report.InstanceID != authority.InstanceID || report.DeviceID != authority.EndpointID || authority.KeyID == "" {
			return ErrUnauthorized
		}
		assignment, err := tx.Assignment(ctx, authority.EndpointID, report.AssignmentID, report.AssignmentRevision)
		if err != nil {
			return err
		}
		decoded, err := protocol.DecodeHomebrewMirrorAssignmentV1(assignment.Raw)
		if err != nil || !protocol.MatchesHomebrewMirrorAssignmentIdentityV1(decoded, assignment.Digest, report, authority.EndpointID) {
			return ErrConflict
		}
		existing, found, err := tx.Event(ctx, report.ReportID)
		if err != nil {
			return err
		}
		if found {
			if existing.EndpointID == authority.EndpointID && existing.Kind == "effective" && bytes.Equal(existing.Raw, raw) {
				return nil
			}
			return ErrConflict
		}
		event := StoredEvent{InstanceID: authority.InstanceID, EndpointID: authority.EndpointID, Kind: "effective", ID: report.ReportID, Raw: append([]byte(nil), raw...)}
		current, err := tx.CurrentAssignment(ctx, authority.EndpointID)
		if errors.Is(err, ErrNoCurrentAssignment) {
			if err := tx.RememberEvent(ctx, event); err != nil {
				return err
			}
			if report.EffectiveState == protocol.HomebrewMirrorEffectiveStateClearedV1 {
				return tx.ObserveWithdrawalClear(ctx, event, assignment)
			}
			return nil
		}
		if err != nil {
			return err
		}
		if !sameAssignment(current, assignment) {
			return tx.RememberEvent(ctx, event)
		}
		state, err := tx.EndpointState(ctx, authority.EndpointID, assignment)
		if err != nil {
			return err
		}
		next, err := transition(state, assignment, report)
		if err != nil {
			return err
		}
		if err := tx.SaveEndpointState(ctx, next); err != nil {
			return err
		}
		return tx.RememberEvent(ctx, event)
	})
}

// ReportReceipt records a durable-retention acknowledgement against the same
// endpoint watermark used by effective-state reports.
func (service *Service) ReportReceipt(ctx context.Context, token, raw []byte) error {
	if service == nil || service.repository == nil || ctx == nil {
		return ErrUnavailable
	}
	receipt, err := protocol.DecodeHomebrewMirrorAssignmentReceiptV1(raw)
	if err != nil {
		return ErrInvalidInput
	}
	return service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		authority, err := tx.AuthorizeAgent(ctx, token)
		if err != nil {
			return err
		}
		if receipt.InstanceID != authority.InstanceID || receipt.DeviceID != authority.EndpointID || authority.KeyID == "" {
			return ErrUnauthorized
		}
		assignment, err := tx.Assignment(ctx, authority.EndpointID, receipt.AssignmentID, receipt.AssignmentRevision)
		if err != nil {
			return err
		}
		decoded, err := protocol.DecodeHomebrewMirrorAssignmentV1(assignment.Raw)
		if err != nil || !protocol.MatchesHomebrewMirrorAssignmentIdentityV1(decoded, assignment.Digest, receipt, authority.EndpointID) {
			return ErrConflict
		}
		existing, found, err := tx.Event(ctx, receipt.ReceiptID)
		if err != nil {
			return err
		}
		if found {
			if existing.EndpointID == authority.EndpointID && existing.Kind == "receipt" && bytes.Equal(existing.Raw, raw) {
				return nil
			}
			return ErrConflict
		}
		event := StoredEvent{InstanceID: authority.InstanceID, EndpointID: authority.EndpointID, Kind: "receipt", ID: receipt.ReceiptID, Raw: append([]byte(nil), raw...)}
		current, err := tx.CurrentAssignment(ctx, authority.EndpointID)
		if errors.Is(err, ErrNoCurrentAssignment) {
			return tx.RememberEvent(ctx, event)
		}
		if err != nil {
			return err
		}
		if !sameAssignment(current, assignment) {
			return tx.RememberEvent(ctx, event)
		}
		state, err := tx.EndpointState(ctx, authority.EndpointID, assignment)
		if err != nil {
			return err
		}
		next, err := advanceWatermark(state, assignment)
		if err != nil {
			return err
		}
		if err := tx.SaveEndpointState(ctx, next); err != nil {
			return err
		}
		return tx.RememberEvent(ctx, event)
	})
}

// StoredAssignment preserves the exact client-visible bytes and digest that
// identity-bearing receipts and effective reports must match.
type StoredAssignment struct {
	Raw      []byte
	Digest   string
	ID       string
	Revision uint64
}

type StoredEvent struct {
	InstanceID string
	EndpointID string
	Kind       string
	ID         string
	Raw        []byte
}

type EndpointState struct {
	EndpointID string
	Assignment StoredAssignment
	State      protocol.HomebrewMirrorEffectiveStateV1
}

func sameAssignment(left, right StoredAssignment) bool {
	return left.ID == right.ID && left.Revision == right.Revision && left.Digest == right.Digest && bytes.Equal(left.Raw, right.Raw)
}

func transition(current EndpointState, assignment StoredAssignment, report protocol.HomebrewMirrorEffectiveReportV1) (EndpointState, error) {
	next := EndpointState{EndpointID: current.EndpointID, Assignment: assignment, State: report.EffectiveState}
	if current.Assignment.Revision == 0 {
		return next, nil
	}
	if assignment.Revision < current.Assignment.Revision {
		return EndpointState{}, ErrConflict
	}
	if assignment.Revision > current.Assignment.Revision {
		return next, nil
	}
	if assignment.ID != current.Assignment.ID || assignment.Digest != current.Assignment.Digest {
		return EndpointState{}, ErrConflict
	}
	if current.State == protocol.HomebrewMirrorEffectiveStateClearedV1 && report.EffectiveState == protocol.HomebrewMirrorEffectiveStateSelectedV1 {
		return EndpointState{}, ErrConflict
	}
	return next, nil
}

func advanceWatermark(current EndpointState, assignment StoredAssignment) (EndpointState, error) {
	if current.Assignment.Revision == 0 || assignment.Revision > current.Assignment.Revision {
		return EndpointState{EndpointID: current.EndpointID, Assignment: assignment}, nil
	}
	if assignment.Revision < current.Assignment.Revision || assignment.ID != current.Assignment.ID || assignment.Digest != current.Assignment.Digest {
		return EndpointState{}, ErrConflict
	}
	return current, nil
}
