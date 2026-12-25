package appconfig

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Assignment identifies a source of coverage, independent of device delivery.
// Replacing a revision never replaces its assignments.
type Assignment struct {
	ID       uuid.UUID `json:"id"`
	Kind     string    `json:"targetKind"`
	TargetID uuid.UUID `json:"targetId"`
	Assigned bool      `json:"assigned"`
}

// Assign changes one source of coverage. Repeating the same edit is a no-op.
func (s *Service) Assign(ctx context.Context, actor auth.Session, bundle, kind string, id uuid.UUID, assigned bool) (Assignment, error) {
	var out Assignment
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		out, err = AssignTx(ctx, tx, actor, bundle, kind, id, assigned, nil)
		return err
	})
	return out, err
}

// ExpectedAssignment binds an edit to the current Library head and coverage.
// A zero ID expects no current assignment.
type ExpectedAssignment struct {
	Revision int64
	ID       uuid.UUID
}

// AssignTx applies the same authority, scope, locking and audit as Assign inside
// a larger edit. Callers must roll the transaction back on any error.
func AssignTx(ctx context.Context, tx pgx.Tx, actor auth.Session, bundle, kind string, id uuid.UUID, assigned bool, expected *ExpectedAssignment) (Assignment, error) {
	if !validBundle(bundle) || id == uuid.Nil || kind != "group" && kind != "enrolment" {
		return Assignment{}, ErrInvalid
	}
	user, sid, err := auth.OperationIdentity(actor)
	if err != nil {
		return Assignment{}, ErrForbidden
	}
	out := Assignment{Kind: kind, TargetID: id, Assigned: assigned}
	err = applyAssignment(ctx, tx, actor, user, sid, bundle, &out, expected)
	return out, err
}

func applyAssignment(ctx context.Context, tx pgx.Tx, actor auth.Session, user, sid uuid.UUID, bundle string, out *Assignment, expected *ExpectedAssignment) error {
	kind, id, assigned := out.Kind, out.TargetID, out.Assigned
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err := requireWrite(ctx, tx, actor, now, user, sid); err != nil {
		return err
	}
	if kind == "enrolment" && assigned {
		_, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) || errors.Is(err, mdmboundary.ErrTargetMutationSetChanged) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+bundleLockKey+`)`, bundle); err != nil {
		return err
	}
	now, err = store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err := requireWrite(ctx, tx, actor, now, user, sid); err != nil {
		return err
	}
	resolvedActor, err := auth.ResolveActorForSession(ctx, tx, actor, now, authz.OperationsCreate, auth.LockNone)
	if err != nil {
		return authorityError(err)
	}
	target := devicescope.Target{Kind: devicescope.TargetEnrolment, ID: id}
	if kind == "group" {
		target = devicescope.Target{Kind: devicescope.TargetGroup, ID: id}
	}
	decision, err := auth.Decide(ctx, tx, resolvedActor, auth.CapabilityOperation("mdm.appconfig.assign", authz.OperationsCreate), target)
	if err != nil {
		return err
	}
	if decision.Result != auth.Permit {
		// Preserve conflict when the group/enrolment itself does not exist for a fleet-wide caller.
		restricted, rerr := auth.AccessRestricted(ctx, tx, resolvedActor, decision.Qualified)
		if rerr != nil {
			return rerr
		}
		if restricted {
			return ErrForbidden
		}
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_app_config_revisions WHERE bundle_identifier=$1)
 AND CASE $2::text WHEN 'group' THEN EXISTS(SELECT 1 FROM device_groups WHERE id=$3)
 ELSE EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$3) END`, bundle, kind, id).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrConflict
	}
	err = tx.QueryRow(ctx, `SELECT id FROM mdm_app_config_assignments WHERE bundle_identifier=$1 AND removed_at IS NULL
 AND CASE $2::text WHEN 'group' THEN group_id=$3 ELSE enrolment_id=$3 END`, bundle, kind, id).Scan(&out.ID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if expected != nil {
		var head int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(revision),0) FROM mdm_app_config_revisions WHERE bundle_identifier=$1`, bundle).Scan(&head); err != nil {
			return err
		}
		if expected.Revision != head || expected.ID != out.ID {
			return ErrConflict
		}
	}
	if assigned == (out.ID != uuid.Nil) {
		return nil
	}
	if assigned {
		var install ManagedInstall
		if kind == "enrolment" {
			conflict, err := declarativeConflict(ctx, tx, id, bundle)
			if err != nil {
				return err
			}
			if conflict {
				install, err = managedInstall(ctx, tx, id, bundle)
				if err != nil {
					return err
				}
				if install.Install == uuid.Nil {
					return ErrDeclarativeConflict
				}
			} else if _, eligible, err := eligibleTarget(ctx, tx, id); err != nil {
				return err
			} else if !eligible {
				return ErrTargetIneligible
			}
		}
		out.ID = uuid.New()
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_app_config_assignments(id,bundle_identifier,group_id,enrolment_id,assigned_by_user_id,assigned_at)
 VALUES($1,$2,CASE $3::text WHEN 'group' THEN $4::uuid END, CASE $3::text WHEN 'enrolment' THEN $4::uuid END,$5,$6)`, out.ID, bundle, kind, id, user, now); err != nil {
			return err
		}
		if install.Install != uuid.Nil {
			// Check the same authority as the publisher after the new coverage
			// is visible within this transaction. Never open the dictionary here.
			if err := reconcileBundle(ctx, tx, id, pgtype.UUID{Bytes: install.Generation, Valid: true}, bundle, false, time.Time{}); err != nil {
				return err
			}
			var selected bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_app_config_targets t CROSS JOIN LATERAL mdm_app_config_ddm_material(t.intent_id,t.enrolment_id,t.authentication_generation,t.bundle_identifier,t.desired_revision,$4,$5)
 WHERE t.enrolment_id=$1 AND t.authentication_generation=$2 AND t.bundle_identifier=$3 AND t.ddm_conflict)`, id, install.Generation, bundle, install.Install, install.Revision).Scan(&selected); err != nil {
				return err
			}
			if !selected {
				return ErrDeclarativeConflict
			}
		}
	} else if _, err = tx.Exec(ctx, `UPDATE mdm_app_config_assignments SET removed_at=$2,removed_by_user_id=$3 WHERE id=$1 AND removed_at IS NULL`, out.ID, now, user); err != nil {
		return err
	}
	return recordAssignment(ctx, tx, user, sid, actor.AgentGrant, now, bundle, *out)
}

func requireWrite(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time, user, sid uuid.UUID) error {
	if actor.AgentGrant != nil {
		return authorityError(auth.RequireAgentGrant(ctx, tx, actor, authz.OperationsCreate, true))
	}
	return authorityError(auth.RequireRoutineSessionCapability(ctx, tx, user, sid, now, authz.OperationsCreate))
}

func recordAssignment(ctx context.Context, tx pgx.Tx, user, sid uuid.UUID, grant *auth.AgentGrant, now time.Time, bundle string, a Assignment) error {
	data := map[string]any{"schemaVersion": 1, "bundleIdentifier": bundle, "targetKind": a.Kind, "targetId": a.TargetID}
	eventType := "mdm.app-configuration.withdrawn"
	if a.Assigned {
		eventType = "mdm.app-configuration.assigned"
	}
	if grant == nil {
		data["sessionId"] = sid.String()
	} else {
		data["agentCredentialId"] = grant.TokenID.String()
		data["agentUseId"] = grant.UseID.String()
	}
	body, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var event uuid.UUID
	if err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,$4,$5::jsonb) RETURNING id`, eventType, user, a.TargetID, now, body).Scan(&event); err != nil {
		return err
	}
	if grant != nil {
		if err = audit.LinkAgentEvent(audit.WithAgentUse(ctx, grant.UseID), tx, event); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO outbox_events(topic,payload,created_at,available_at) VALUES('audit.event-recorded',jsonb_build_object('auditEventId',$1::text),$2,$2)`, event.String(), now)
	return err
}
