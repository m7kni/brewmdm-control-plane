package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/auditdb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/outboxdb"
)

// Authorised Ubuntu 24.04 security update lifecycle audit events. Names match
// public.audit_event_types and audit_events_ubuntu_security_update_check.
const (
	UbuntuSecurityUpdateRequested FoundationEventName = "ubuntu.security-update.requested"
	UbuntuSecurityUpdateDelivered FoundationEventName = "ubuntu.security-update.delivered"
	UbuntuSecurityUpdateCompleted FoundationEventName = "ubuntu.security-update.completed"
	UbuntuSecurityUpdateCancelled FoundationEventName = "ubuntu.security-update.cancelled"
	UbuntuSecurityUpdateClosed    FoundationEventName = "ubuntu.security-update.closed"
	UbuntuSecurityUpdateExpired   FoundationEventName = "ubuntu.security-update.expired"
)

const (
	UbuntuSecurityUpdateClosedReasonRequesterEnded = "requester-ended"
	UbuntuSecurityUpdateExpiredReasonWindowExpired = "window-expired"
)

// UbuntuSecurityUpdate is one closed audit fact for the Ubuntu security update
// lifecycle. Subject is RunID; Actor is set only on human/agent-credential
// initiated events (Requested, Cancelled).
type UbuntuSecurityUpdate struct {
	Event           FoundationEventName
	Actor           uuid.UUID
	RunID           uuid.UUID
	DeviceID        uuid.UUID
	ObservationID   uuid.UUID
	PackageCount    int
	AgentUseID      uuid.UUID
	SigningKeyEpoch int64
	Outcome         string
	RefusalReason   string
	Reason          string
	At              time.Time
}

// AppendUbuntuSecurityUpdate validates and appends one Ubuntu security update
// audit event inside the caller's database transaction and enqueues its outbox
// notification. It never commits independently.
func AppendUbuntuSecurityUpdate(ctx context.Context, tx pgx.Tx, fact UbuntuSecurityUpdate) error {
	if ctx == nil || tx == nil {
		return errors.New("ubuntu security update audit transaction is required")
	}
	record, err := fact.record()
	if err != nil {
		return err
	}
	now := record.occurredAt
	if now.IsZero() {
		now, err = storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
	}
	eventID, err := auditdb.New(tx).AppendAuditEvent(ctx, auditdb.AppendAuditEventParams{
		EventType:     record.eventType,
		ActorUserID:   record.actor,
		ActorDeviceID: record.actorDevice,
		SubjectID:     record.subject,
		OccurredAt:    pgtype.Timestamptz{Time: now.UTC(), Valid: true},
		Data:          record.data,
	})
	if err != nil || !eventID.Valid {
		if err == nil {
			err = errors.New("audit event ID is unavailable")
		}
		return err
	}
	if use, ok := ctx.Value(agentUseKey{}).(uuid.UUID); ok && use != uuid.Nil {
		if _, err := tx.Exec(ctx, `INSERT INTO api_agent_domain_events(event_id,use_event_id) VALUES ($1,$2)`, eventID, use); err != nil {
			return err
		}
	}
	payload := []byte(fmt.Sprintf(`{"auditEventId":"%s"}`, uuid.UUID(eventID.Bytes).String()))
	outboxQueries := outboxdb.New(tx)
	outboxID, err := outboxQueries.EnqueueOutboxEvent(ctx, outboxdb.EnqueueOutboxEventParams{
		Topic:       "audit.event-recorded",
		Payload:     payload,
		CreatedAt:   pgtype.Timestamptz{Time: now.UTC(), Valid: true},
		AvailableAt: pgtype.Timestamptz{Time: now.UTC(), Valid: true},
	})
	if err != nil {
		return err
	}
	if UrgentEvent(record.eventType) {
		if err := outboxQueries.MarkOutboxEventUrgent(ctx, outboxID); err != nil {
			return err
		}
	}
	return nil
}

func validUbuntuSecurityUpdateOutcome(outcome string) bool {
	switch outcome {
	case "succeeded", "already-installed", "refused", "unavailable", "failed", "outcome-unknown":
		return true
	default:
		return false
	}
}

func (f UbuntuSecurityUpdate) record() (postgresAuditRecord, error) {
	if f.RunID == uuid.Nil || f.DeviceID == uuid.Nil {
		return postgresAuditRecord{}, errors.New("invalid ubuntu security update audit")
	}
	if !f.At.IsZero() && !validAuditOccurredAt(f.At) {
		return postgresAuditRecord{}, errors.New("invalid ubuntu security update audit timestamp")
	}
	data := map[string]any{
		"schemaVersion": 1,
		"deviceId":      f.DeviceID.String(),
	}
	var actor pgtype.UUID
	switch f.Event {
	case UbuntuSecurityUpdateRequested:
		if f.Actor == uuid.Nil || f.ObservationID == uuid.Nil || f.PackageCount < 1 {
			return postgresAuditRecord{}, errors.New("invalid ubuntu security update requested audit")
		}
		actor = pgtype.UUID{Bytes: f.Actor, Valid: true}
		data["observationId"] = f.ObservationID.String()
		data["packageCount"] = f.PackageCount
		if f.AgentUseID != uuid.Nil {
			data["agentUseId"] = f.AgentUseID.String()
		}
	case UbuntuSecurityUpdateDelivered:
		if f.Actor != uuid.Nil || f.SigningKeyEpoch < 1 {
			return postgresAuditRecord{}, errors.New("invalid ubuntu security update delivered audit")
		}
		data["signingKeyEpoch"] = f.SigningKeyEpoch
	case UbuntuSecurityUpdateCompleted:
		if f.Actor != uuid.Nil || !validUbuntuSecurityUpdateOutcome(f.Outcome) {
			return postgresAuditRecord{}, errors.New("invalid ubuntu security update completed audit")
		}
		needsRefusal := f.Outcome == "refused" || f.Outcome == "unavailable"
		if needsRefusal && f.RefusalReason == "" {
			return postgresAuditRecord{}, errors.New("ubuntu security update completed audit requires refusalReason")
		}
		if !needsRefusal && f.RefusalReason != "" {
			return postgresAuditRecord{}, errors.New("ubuntu security update completed audit forbids refusalReason")
		}
		data["outcome"] = f.Outcome
		if needsRefusal {
			data["refusalReason"] = f.RefusalReason
		}
	case UbuntuSecurityUpdateCancelled:
		if f.Actor == uuid.Nil {
			return postgresAuditRecord{}, errors.New("invalid ubuntu security update cancelled audit")
		}
		actor = pgtype.UUID{Bytes: f.Actor, Valid: true}
		if f.AgentUseID != uuid.Nil {
			data["agentUseId"] = f.AgentUseID.String()
		}
	case UbuntuSecurityUpdateClosed:
		if f.Actor != uuid.Nil || f.Reason != UbuntuSecurityUpdateClosedReasonRequesterEnded {
			return postgresAuditRecord{}, errors.New("invalid ubuntu security update closed audit")
		}
		data["reason"] = f.Reason
	case UbuntuSecurityUpdateExpired:
		if f.Actor != uuid.Nil || f.Reason != UbuntuSecurityUpdateExpiredReasonWindowExpired {
			return postgresAuditRecord{}, errors.New("invalid ubuntu security update expired audit")
		}
		data["reason"] = f.Reason
	default:
		return postgresAuditRecord{}, errors.New("unknown ubuntu security update audit event")
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType:  string(f.Event),
		actor:      actor,
		subject:    pgtype.UUID{Bytes: f.RunID, Valid: true},
		occurredAt: f.At,
		data:       encoded,
	}, nil
}
