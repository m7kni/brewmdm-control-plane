package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// PreauthorizedEnrollmentPriorState is the only state that can be changed by
// the Owner revoke operation.
type PreauthorizedEnrollmentPriorState string

const (
	PreauthorizedEnrollmentPriorStateActive   PreauthorizedEnrollmentPriorState = "active"
	PreauthorizedEnrollmentPriorStateReserved PreauthorizedEnrollmentPriorState = "reserved"
)

// PreauthorizedEnrollmentMintRefusal is the closed reason vocabulary for a
// refused Owner mint.
type PreauthorizedEnrollmentMintRefusal string

const (
	PreauthorizedEnrollmentMintRefusalAuthorityRefused       PreauthorizedEnrollmentMintRefusal = "authority-refused"
	PreauthorizedEnrollmentMintRefusalTargetGroupNotFound    PreauthorizedEnrollmentMintRefusal = "target-group-not-found"
	PreauthorizedEnrollmentMintRefusalTargetGroupUnavailable PreauthorizedEnrollmentMintRefusal = "target-group-unavailable"
	PreauthorizedEnrollmentMintRefusalExpiryRefused          PreauthorizedEnrollmentMintRefusal = "expiry-refused"
)

// PreauthorizedEnrollmentListRefusal is the closed reason vocabulary for a
// refused Owner list.
type PreauthorizedEnrollmentListRefusal string

const PreauthorizedEnrollmentListRefusalAuthorityRefused PreauthorizedEnrollmentListRefusal = "authority-refused"

// PreauthorizedEnrollmentRevokeRefusal is the closed reason vocabulary for a
// refused Owner revoke.
type PreauthorizedEnrollmentRevokeRefusal string

const (
	PreauthorizedEnrollmentRevokeRefusalAuthorityRefused      PreauthorizedEnrollmentRevokeRefusal = "authority-refused"
	PreauthorizedEnrollmentRevokeRefusalAuthorizationNotFound PreauthorizedEnrollmentRevokeRefusal = "authorization-not-found"
	PreauthorizedEnrollmentRevokeRefusalTerminalState         PreauthorizedEnrollmentRevokeRefusal = "terminal-state"
)

type preauthorizedEnrollmentEntry struct {
	name        FoundationEventName
	actor       uuid.UUID
	subject     uuid.UUID
	batchID     uuid.UUID
	resultCount uint64
	priorState  PreauthorizedEnrollmentPriorState
	reason      string
	occurredAt  time.Time
}

func (preauthorizedEnrollmentEntry) auditEntry() {}

func NewPreauthorizedEnrollmentMinted(actorUserID, authorizationID, batchID string, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	authorization, authorizationErr := parseCanonicalAuditUUID(authorizationID)
	batch, batchErr := parseCanonicalAuditUUID(batchID)
	if actorErr != nil || authorizationErr != nil || batchErr != nil || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("preauthorized enrollment minted audit entry is invalid")
	}
	return preauthorizedEnrollmentEntry{
		name: DeviceEnrollmentPreauthorizationMinted, actor: actor, subject: authorization,
		batchID: batch, occurredAt: occurredAt,
	}, nil
}

func NewPreauthorizedEnrollmentListed(actorUserID string, resultCount uint64, occurredAt time.Time) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil || resultCount > 500 || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("preauthorized enrollment listed audit entry is invalid")
	}
	return preauthorizedEnrollmentEntry{
		name: DeviceEnrollmentPreauthorizationListed, actor: actor,
		resultCount: resultCount, occurredAt: occurredAt,
	}, nil
}

func NewPreauthorizedEnrollmentRevoked(actorUserID, authorizationID string, priorState PreauthorizedEnrollmentPriorState, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	authorization, authorizationErr := parseCanonicalAuditUUID(authorizationID)
	if actorErr != nil || authorizationErr != nil || !validPreauthorizedEnrollmentPriorState(priorState) || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("preauthorized enrollment revoked audit entry is invalid")
	}
	return preauthorizedEnrollmentEntry{
		name: DeviceEnrollmentPreauthorizationRevoked, actor: actor, subject: authorization,
		priorState: priorState, occurredAt: occurredAt,
	}, nil
}

func NewPreauthorizedEnrollmentMintRefused(actorUserID string, reason PreauthorizedEnrollmentMintRefusal, occurredAt time.Time) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil || !validPreauthorizedEnrollmentMintRefusal(reason) || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("preauthorized enrollment mint refusal audit entry is invalid")
	}
	return preauthorizedEnrollmentEntry{
		name: DeviceEnrollmentPreauthorizationMintRefused, actor: actor,
		reason: string(reason), occurredAt: occurredAt,
	}, nil
}

func NewPreauthorizedEnrollmentListRefused(actorUserID string, reason PreauthorizedEnrollmentListRefusal, occurredAt time.Time) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil || reason != PreauthorizedEnrollmentListRefusalAuthorityRefused || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("preauthorized enrollment list refusal audit entry is invalid")
	}
	return preauthorizedEnrollmentEntry{
		name: DeviceEnrollmentPreauthorizationListRefused, actor: actor,
		reason: string(reason), occurredAt: occurredAt,
	}, nil
}

func NewPreauthorizedEnrollmentRevokeRefused(actorUserID, authorizationID string, reason PreauthorizedEnrollmentRevokeRefusal, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	authorization, authorizationErr := parseCanonicalAuditUUID(authorizationID)
	if actorErr != nil || authorizationErr != nil || !validPreauthorizedEnrollmentRevokeRefusal(reason) || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("preauthorized enrollment revoke refusal audit entry is invalid")
	}
	return preauthorizedEnrollmentEntry{
		name: DeviceEnrollmentPreauthorizationRevokeRefused, actor: actor, subject: authorization,
		reason: string(reason), occurredAt: occurredAt,
	}, nil
}

func validPreauthorizedEnrollmentPriorState(value PreauthorizedEnrollmentPriorState) bool {
	return value == PreauthorizedEnrollmentPriorStateActive || value == PreauthorizedEnrollmentPriorStateReserved
}

func validPreauthorizedEnrollmentMintRefusal(value PreauthorizedEnrollmentMintRefusal) bool {
	switch value {
	case PreauthorizedEnrollmentMintRefusalAuthorityRefused,
		PreauthorizedEnrollmentMintRefusalTargetGroupNotFound,
		PreauthorizedEnrollmentMintRefusalTargetGroupUnavailable,
		PreauthorizedEnrollmentMintRefusalExpiryRefused:
		return true
	default:
		return false
	}
}

func validPreauthorizedEnrollmentRevokeRefusal(value PreauthorizedEnrollmentRevokeRefusal) bool {
	switch value {
	case PreauthorizedEnrollmentRevokeRefusalAuthorityRefused,
		PreauthorizedEnrollmentRevokeRefusalAuthorizationNotFound,
		PreauthorizedEnrollmentRevokeRefusalTerminalState:
		return true
	default:
		return false
	}
}

func postgresPreauthorizedEnrollmentEvent(typed preauthorizedEnrollmentEntry) (postgresAuditRecord, error) {
	if typed.actor == uuid.Nil || !validAuditOccurredAt(typed.occurredAt) {
		return postgresAuditRecord{}, errors.New("preauthorized enrollment audit actor or time is invalid")
	}
	var data []byte
	subject := pgtype.UUID{}
	switch typed.name {
	case DeviceEnrollmentPreauthorizationMinted:
		if typed.subject == uuid.Nil || typed.batchID == uuid.Nil {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment minted audit identity is invalid")
		}
		var err error
		data, err = json.Marshal(struct {
			SchemaVersion uint8  `json:"schemaVersion"`
			BatchID       string `json:"batchId"`
		}{SchemaVersion: 1, BatchID: typed.batchID.String()})
		if err != nil {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment minted audit data is invalid")
		}
		subject = pgtype.UUID{Bytes: typed.subject, Valid: true}
	case DeviceEnrollmentPreauthorizationListed:
		if typed.resultCount > 500 {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment listed audit count is invalid")
		}
		var err error
		data, err = json.Marshal(struct {
			SchemaVersion uint8  `json:"schemaVersion"`
			ResultCount   uint64 `json:"resultCount"`
		}{SchemaVersion: 1, ResultCount: typed.resultCount})
		if err != nil {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment listed audit data is invalid")
		}
	case DeviceEnrollmentPreauthorizationRevoked:
		if typed.subject == uuid.Nil || !validPreauthorizedEnrollmentPriorState(typed.priorState) {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment revoked audit identity is invalid")
		}
		var err error
		data, err = json.Marshal(struct {
			SchemaVersion uint8                             `json:"schemaVersion"`
			PriorState    PreauthorizedEnrollmentPriorState `json:"priorState"`
		}{SchemaVersion: 1, PriorState: typed.priorState})
		if err != nil {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment revoked audit data is invalid")
		}
		subject = pgtype.UUID{Bytes: typed.subject, Valid: true}
	case DeviceEnrollmentPreauthorizationMintRefused:
		if !validPreauthorizedEnrollmentMintRefusal(PreauthorizedEnrollmentMintRefusal(typed.reason)) {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment mint refusal audit reason is invalid")
		}
		var err error
		data, err = json.Marshal(struct {
			SchemaVersion uint8  `json:"schemaVersion"`
			Reason        string `json:"reason"`
		}{SchemaVersion: 1, Reason: typed.reason})
		if err != nil {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment mint refusal audit data is invalid")
		}
	case DeviceEnrollmentPreauthorizationListRefused:
		if typed.reason != string(PreauthorizedEnrollmentListRefusalAuthorityRefused) {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment list refusal audit reason is invalid")
		}
		var err error
		data, err = json.Marshal(struct {
			SchemaVersion uint8  `json:"schemaVersion"`
			Reason        string `json:"reason"`
		}{SchemaVersion: 1, Reason: typed.reason})
		if err != nil {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment list refusal audit data is invalid")
		}
	case DeviceEnrollmentPreauthorizationRevokeRefused:
		if typed.subject == uuid.Nil || !validPreauthorizedEnrollmentRevokeRefusal(PreauthorizedEnrollmentRevokeRefusal(typed.reason)) {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment revoke refusal audit identity is invalid")
		}
		var err error
		data, err = json.Marshal(struct {
			SchemaVersion uint8  `json:"schemaVersion"`
			Reason        string `json:"reason"`
		}{SchemaVersion: 1, Reason: typed.reason})
		if err != nil {
			return postgresAuditRecord{}, errors.New("preauthorized enrollment revoke refusal audit data is invalid")
		}
		subject = pgtype.UUID{Bytes: typed.subject, Valid: true}
	default:
		return postgresAuditRecord{}, errors.New("preauthorized enrollment audit event is invalid")
	}
	return postgresAuditRecord{
		eventType: string(typed.name), actor: pgtype.UUID{Bytes: typed.actor, Valid: true},
		subject: subject, occurredAt: typed.occurredAt, data: data,
	}, nil
}
