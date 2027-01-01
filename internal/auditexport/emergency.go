package auditexport

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type EmergencyAccessEvent struct {
	EventID    string    `json:"eventId"`
	Kind       string    `json:"kind"`
	OccurredAt time.Time `json:"occurredAt"`
}

type EmergencyAccessPage struct {
	Events  []EmergencyAccessEvent `json:"events"`
	HasMore bool                   `json:"hasMore"`
}

// OpenEmergencyAccess returns outstanding emergency use, independent of the
// general timeline's page and window. Acknowledgement keeps the Audit row.
func (service *Service) OpenEmergencyAccess(ctx context.Context, session auth.Session) (EmergencyAccessPage, error) {
	result := EmergencyAccessPage{Events: []EmergencyAccessEvent{}}
	if devicescope.Narrowed(ctx) || session.AgentGrant != nil || session.ReadGrant != nil || session.SelectedGrant != nil {
		return result, auth.ErrSessionUnavailable
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return result, ErrUnavailable
	}
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.AuditRead); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT e.id, CASE e.event_type WHEN 'oidc.emergency.signed-in' THEN 'sign-in' ELSE 'confirmation' END, e.occurred_at
			FROM audit_events AS e
			WHERE e.event_type IN ('oidc.emergency.signed-in', 'oidc.emergency.elevated')
			  AND NOT EXISTS (SELECT FROM audit_events AS receipt
			      WHERE receipt.event_type = 'oidc.emergency.acknowledged' AND receipt.subject_id = e.id)
			ORDER BY e.occurred_at DESC, e.id DESC LIMIT $1`, limits.PageItems+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if uint64(len(result.Events)) == limits.PageItems {
				result.HasMore = true
				break
			}
			var event EmergencyAccessEvent
			if err := rows.Scan(&event.EventID, &event.Kind, &event.OccurredAt); err != nil {
				return err
			}
			event.OccurredAt = event.OccurredAt.UTC()
			result.Events = append(result.Events, event)
		}
		return rows.Err()
	})
	return result, err
}

// AcknowledgeEmergencyAccess records one receipt globally, even when Owners
// acknowledge the same event concurrently or retry after a lost response.
func (service *Service) AcknowledgeEmergencyAccess(ctx context.Context, session auth.Session, eventID string) error {
	id, err := canonicalid.Read(eventID)
	if err != nil {
		return ErrInvalidRequest
	}
	if session.AgentGrant != nil || session.ReadGrant != nil || session.SelectedGrant != nil {
		return auth.ErrOwnerSessionForbidden
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := auth.RequireOwnerSession(ctx, tx, session.UserID, session.ID); err != nil {
			return err
		}
		// The audit relation is append-only. Serialise on this exact event
		// without asking the application role for row-update privileges.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('emergency-ack:' || $1::text, 0))`, eventID); err != nil {
			return err
		}
		var eligible, acknowledged bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT FROM audit_events WHERE id = $1 AND event_type IN ('oidc.emergency.signed-in', 'oidc.emergency.elevated')),
			       EXISTS (SELECT FROM audit_events WHERE subject_id = $1 AND event_type = 'oidc.emergency.acknowledged')`, id).Scan(&eligible, &acknowledged); err != nil {
			return err
		}
		if acknowledged {
			return nil
		}
		if !eligible {
			return ErrNotFound
		}
		entry, err := audit.NewOIDCEmergencyAcknowledgement(session.UserID, eventID)
		if err != nil {
			return err
		}
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	})
}
