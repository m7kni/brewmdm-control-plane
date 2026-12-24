package appsbooks

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
)

// appsAuditActor names who made a change: a person by their session, or an
// agent credential by its grant. The person is the actor in both cases.
type appsAuditActor struct {
	user, session uuid.UUID
	grant         *auth.AgentGrant
}

func applyAuditActor(by codeownership.ApplyActor) appsAuditActor {
	who := appsAuditActor{user: by.UserID, session: by.SessionID}
	if by.TokenID != uuid.Nil {
		who.grant = &auth.AgentGrant{TokenID: by.TokenID, UseID: by.TokenUseID}
	}
	return who
}

// auditGroupAssignment records one group's change to an app, in the transaction
// that makes it. A zero old is a new assignment and a zero next a withdrawal.
// Credential references are never recorded, only that they changed.
func auditGroupAssignment(ctx context.Context, tx pgx.Tx, who appsAuditActor, unit uuid.UUID, asset Asset, now time.Time, old, next groupIntent) error {
	options := func(intent groupIntent) map[string]any {
		return map[string]any{"installMode": intent.Mode, "removeOnUnassign": intent.Unassign, "removeOnUnenrol": intent.Unenrol, "automaticUpdates": intent.Updates}
	}
	eventType, group, assignment := "mdm.apps-books.assignment-withdrawn", old.Group, old.ID
	data := map[string]any{}
	if old.Group != uuid.Nil {
		data["before"] = options(old)
	}
	if next.Group != uuid.Nil {
		eventType, group, assignment = "mdm.apps-books.assignment-set", next.Group, next.ID
		after := options(next)
		if next.Refs != old.Refs && (old.Group != uuid.Nil || next.Refs != "{}") {
			after["credentialReferencesChanged"] = true
		}
		data["after"] = after
	}
	data["groupId"], data["assignmentId"] = group.String(), assignment.String()
	return recordAppsAudit(ctx, tx, eventType, who, unit, asset, now, data)
}

// recordAppsAudit writes one event about an app in a location, adding what
// every such event holds to data.
func recordAppsAudit(ctx context.Context, tx pgx.Tx, eventType string, who appsAuditActor, unit uuid.UUID, asset Asset, now time.Time, data map[string]any) error {
	data["schemaVersion"], data["unitId"] = 1, unit.String()
	data["adamId"], data["pricingParam"] = asset.AdamID, asset.PricingParam
	if who.grant == nil {
		data["sessionId"] = who.session.String()
	} else {
		data["agentCredentialId"] = who.grant.TokenID.String()
		data["agentUseId"] = who.grant.UseID.String()
	}
	body, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var event uuid.UUID
	if err := tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
 VALUES($1,$2,$3,$4,$5::jsonb) RETURNING id`, eventType, who.user, unit, now, body).Scan(&event); err != nil {
		return err
	}
	if who.grant != nil {
		if err := audit.LinkAgentEvent(audit.WithAgentUse(ctx, who.grant.UseID), tx, event); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO outbox_events(topic,payload,created_at,available_at)
 VALUES('audit.event-recorded',jsonb_build_object('auditEventId',$1::text),$2,$2)`, event.String(), now)
	return err
}
