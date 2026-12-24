package profiles

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Route audit facts distinguish the user's immutable intent from subsequent
// system reconciliation. They contain identities and route metadata, not bytes.
func recordProfileRouteAuditTx(ctx context.Context, tx pgx.Tx, event string, actor, assignment uuid.UUID, generation int64, route Route) error {
	return recordProfileRouteAuditsTx(ctx, tx, event, actor, []routeAuditSubject{{assignment: assignment, generation: generation, route: route}})
}

// routeAuditSubject is one assignment at the generation an audit event names.
type routeAuditSubject struct {
	assignment uuid.UUID
	generation int64
	route      Route
}

// recordProfileRouteAuditsTx records the same event for each assignment. Its
// statements do not grow with the assignments.
func recordProfileRouteAuditsTx(ctx context.Context, tx pgx.Tx, event string, actor uuid.UUID, subjects []routeAuditSubject) error {
	userEvent := false
	switch event {
	case "mdm.profile.intent-saved", "mdm.profile.route-selected", "mdm.profile.pppc-saved", "mdm.profile.filevault-saved":
		userEvent = true
	case "mdm.profile.route-reselected", "mdm.profile.generation-retired", "mdm.profile.declarative-removal":
	default:
		return errors.New("invalid profile route audit event")
	}
	if tx == nil || userEvent != (actor != uuid.Nil) {
		return errors.New("invalid profile route audit authority")
	}
	if len(subjects) == 0 {
		return nil
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	entries := make([]audit.Entry, len(subjects))
	ids, assignments := make([]uuid.UUID, len(subjects)), make([]uuid.UUID, len(subjects))
	generations, routes := make([]int64, len(subjects)), make([]string, len(subjects))
	for i, subject := range subjects {
		if subject.assignment == uuid.Nil || subject.generation < 1 || (subject.route != RouteImperative && subject.route != RouteDeclarative) {
			return errors.New("invalid profile route audit authority")
		}
		if userEvent {
			entries[i], err = audit.NewMDMProfileIntentEvent(audit.FoundationEventName(event), actor.String(), subject.assignment.String(), subject.generation, string(subject.route), now)
		} else {
			entries[i], err = audit.NewMDMProfileReconciliationEvent(audit.Server(), audit.FoundationEventName(event), subject.assignment.String(), subject.generation, string(subject.route), now)
		}
		if err != nil {
			return err
		}
		ids[i], assignments[i], generations[i], routes[i] = uuid.New(), subject.assignment, subject.generation, string(subject.route)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_route_audit(id,event_type,actor_user_id,assignment_id,generation,route,occurred_at)
SELECT event.id,$1,$2,event.assignment,event.generation,event.route,$3 FROM unnest($4::uuid[],$5::uuid[],$6::bigint[],$7::text[]) AS event(id,assignment,generation,route)`, event, nullableUUID(actor), now, ids, assignments, generations, routes); err != nil {
		return err
	}
	// Both append-only projections and the notification outbox use the business
	// transaction. Failure of any append rolls back the owning profile mutation.
	return audit.NewPostgresAppender().AppendSet(ctx, tx, entries)
}
