package audit

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	// AccessDeliveryDecision records a queued work delivery access decision.
	AccessDeliveryDecision FoundationEventName = "access.delivery.decision"
	// AccessPlanConfirmed records an Owner confirming the release A upgrade plan.
	AccessPlanConfirmed FoundationEventName = "access.plan.confirmed"
	// AccessReleaseGains records the per-release access gains once at upgrade.
	AccessReleaseGains FoundationEventName = "access.release.gains"
)

// AccessDeliveryDecisionReason is the closed set of delivery decision outcomes
// admitted by the database access_decision_shape constraint.
type AccessDeliveryDecisionReason string

const (
	AccessDeliveryAllowed         AccessDeliveryDecisionReason = "allowed"
	AccessDeliveryScopeEnded      AccessDeliveryDecisionReason = "scope-ended"
	AccessDeliveryCredentialEnded AccessDeliveryDecisionReason = "credential-ended" // #nosec G101 -- closed audit delivery reason, not a credential.
	AccessDeliveryRequesterEnded  AccessDeliveryDecisionReason = "requester-ended"
	AccessDeliveryApprovalEnded   AccessDeliveryDecisionReason = "approval-ended"
	AccessDeliveryArchived        AccessDeliveryDecisionReason = "archived"
	AccessDeliveryExpired         AccessDeliveryDecisionReason = "expired"
	AccessDeliveryOfferEnded      AccessDeliveryDecisionReason = "offer-ended"
)

func validAccessDeliveryReason(reason AccessDeliveryDecisionReason) bool {
	switch reason {
	case AccessDeliveryAllowed,
		AccessDeliveryScopeEnded,
		AccessDeliveryCredentialEnded,
		AccessDeliveryRequesterEnded,
		AccessDeliveryApprovalEnded,
		AccessDeliveryArchived,
		AccessDeliveryExpired,
		AccessDeliveryOfferEnded:
		return true
	default:
		return false
	}
}

// AccessDeliveryDecisionFact holds the secret-free audit facts for one
// access.delivery.decision row. Subject is RequestID; Actor may be null only
// for explicit system work (which must also leave Assignment null).
type AccessDeliveryDecisionFact struct {
	Actor      uuid.NullUUID
	RequestID  uuid.UUID
	Target     uuid.UUID
	Assignment uuid.NullUUID
	Approval   uuid.NullUUID
	TokenUse   uuid.NullUUID
	Reason     AccessDeliveryDecisionReason
	At         time.Time
}

type accessDeliveryDecisionEntry struct {
	fact AccessDeliveryDecisionFact
}

func (accessDeliveryDecisionEntry) auditEntry() {}

// NewAccessDeliveryDecision validates and constructs an access.delivery.decision entry.
func NewAccessDeliveryDecision(fact AccessDeliveryDecisionFact) (Entry, error) {
	entry := accessDeliveryDecisionEntry{fact: fact}
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

func nullableUUIDString(id uuid.NullUUID) *string {
	if !id.Valid {
		return nil
	}
	value := id.UUID.String()
	return &value
}

func (entry accessDeliveryDecisionEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("access delivery decision audit entry is invalid")
	f := entry.fact
	if !validAuditOccurredAt(f.At) || f.RequestID == uuid.Nil || f.Target == uuid.Nil || !validAccessDeliveryReason(f.Reason) {
		return postgresAuditRecord{}, invalid
	}
	if f.Actor.Valid && f.Actor.UUID == uuid.Nil {
		return postgresAuditRecord{}, invalid
	}
	if !f.Actor.Valid && f.Assignment.Valid {
		return postgresAuditRecord{}, invalid
	}
	if (f.Assignment.Valid && f.Assignment.UUID == uuid.Nil) ||
		(f.Approval.Valid && f.Approval.UUID == uuid.Nil) ||
		(f.TokenUse.Valid && f.TokenUse.UUID == uuid.Nil) {
		return postgresAuditRecord{}, invalid
	}
	data, err := json.Marshal(struct {
		Target     string  `json:"target"`
		Assignment *string `json:"assignment"`
		Approval   *string `json:"approval"`
		TokenUse   *string `json:"tokenUse"`
		Reason     string  `json:"reason"`
	}{
		Target:     f.Target.String(),
		Assignment: nullableUUIDString(f.Assignment),
		Approval:   nullableUUIDString(f.Approval),
		TokenUse:   nullableUUIDString(f.TokenUse),
		Reason:     string(f.Reason),
	})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	var actor pgtype.UUID
	if f.Actor.Valid {
		actor = pgtype.UUID{Bytes: f.Actor.UUID, Valid: true}
	}
	return postgresAuditRecord{
		eventType:  string(AccessDeliveryDecision),
		actor:      actor,
		subject:    pgtype.UUID{Bytes: f.RequestID, Valid: true},
		occurredAt: f.At,
		data:       data,
	}, nil
}

type accessPlanConfirmedEntry struct {
	actor uuid.UUID
	at    time.Time
}

func (accessPlanConfirmedEntry) auditEntry() {}

// NewAccessPlanConfirmed validates and constructs an access.plan.confirmed entry.
func NewAccessPlanConfirmed(actor uuid.UUID, at time.Time) (Entry, error) {
	entry := accessPlanConfirmedEntry{actor: actor, at: at}
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (entry accessPlanConfirmedEntry) record() (postgresAuditRecord, error) {
	if !validAuditOccurredAt(entry.at) || entry.actor == uuid.Nil {
		return postgresAuditRecord{}, errors.New("access plan confirmed audit entry is invalid")
	}
	return postgresAuditRecord{
		eventType:  string(AccessPlanConfirmed),
		actor:      pgtype.UUID{Bytes: entry.actor, Valid: true},
		occurredAt: entry.at,
		data:       []byte(`{}`),
	}, nil
}

// AccessReleaseGain records one user's gained roles or capabilities for a
// release transition. Never includes personal names, emails or credentials.
type AccessReleaseGain struct {
	UserID            uuid.UUID `json:"userId"`
	AddedRoles        []string  `json:"addedRoles,omitempty"`
	AddedCapabilities []string  `json:"addedCapabilities,omitempty"`
}

type accessReleaseGainsEntry struct {
	release string
	gains   []AccessReleaseGain
	at      time.Time
}

func (accessReleaseGainsEntry) auditEntry() {}

// NewAccessReleaseGains validates and constructs an access.release.gains entry
// for release "09" or "10".
func NewAccessReleaseGains(release string, gains []AccessReleaseGain, at time.Time) (Entry, error) {
	cloned := make([]AccessReleaseGain, len(gains))
	for i, gain := range gains {
		cloned[i] = AccessReleaseGain{
			UserID:            gain.UserID,
			AddedRoles:        slices.Clone(gain.AddedRoles),
			AddedCapabilities: slices.Clone(gain.AddedCapabilities),
		}
	}
	entry := accessReleaseGainsEntry{release: release, gains: cloned, at: at}
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (entry accessReleaseGainsEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("access release gains audit entry is invalid")
	if !validAuditOccurredAt(entry.at) || (entry.release != "09" && entry.release != "10") {
		return postgresAuditRecord{}, invalid
	}
	wireGains := make([]struct {
		UserID            string   `json:"userId"`
		AddedRoles        []string `json:"addedRoles,omitempty"`
		AddedCapabilities []string `json:"addedCapabilities,omitempty"`
	}, 0, len(entry.gains))
	for _, gain := range entry.gains {
		if gain.UserID == uuid.Nil {
			return postgresAuditRecord{}, invalid
		}
		for _, value := range gain.AddedRoles {
			if strings.TrimSpace(value) == "" {
				return postgresAuditRecord{}, invalid
			}
		}
		for _, value := range gain.AddedCapabilities {
			if strings.TrimSpace(value) == "" {
				return postgresAuditRecord{}, invalid
			}
		}
		wireGains = append(wireGains, struct {
			UserID            string   `json:"userId"`
			AddedRoles        []string `json:"addedRoles,omitempty"`
			AddedCapabilities []string `json:"addedCapabilities,omitempty"`
		}{
			UserID:            gain.UserID.String(),
			AddedRoles:        gain.AddedRoles,
			AddedCapabilities: gain.AddedCapabilities,
		})
	}
	data, err := json.Marshal(struct {
		Release string `json:"release"`
		Gains   any    `json:"gains"`
	}{
		Release: entry.release,
		Gains:   wireGains,
	})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType:  string(AccessReleaseGains),
		occurredAt: entry.at,
		data:       data,
	}, nil
}
