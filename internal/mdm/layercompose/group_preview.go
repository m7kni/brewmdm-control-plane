package layercompose

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// GroupProfilePreview counts eligible device enrolments once even when the
// same device is in both rosters. Precedence and delivery are evaluated later.
type GroupProfilePreview struct {
	MacOS      int `json:"macos"`
	IPhone     int `json:"iphone"`
	IPad       int `json:"ipad"`
	Ineligible int `json:"ineligible"`
	Unlinked   int `json:"unlinked"`
}

// PreviewGroupProfile reads one numbered revision and one current static
// group in the same snapshot. It never creates or reserves an assignment.
func (a *Authoring) PreviewGroupProfile(ctx context.Context, session auth.Session, profile, group uuid.UUID) (GroupProfilePreview, error) {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil || a == nil || a.pool == nil || profile == uuid.Nil || group == uuid.Nil {
		return GroupProfilePreview{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(limits.OperationTimeoutSeconds)*time.Second) // #nosec G115 -- the limits reader bounds the duration.
	defer cancel()
	var result GroupProfilePreview
	err = store.WithTx(ctx, a.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.OperationsCreate); err != nil {
			return standingReadFailure(err)
		}
		if err := auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.OperationsCreate, authz.FleetRead, false); err != nil {
			return standingReadFailure(err)
		}
		if err := requireLayerScopeTx(ctx, tx, session, "group", uuid.Nil, group, nil, authz.FleetRead, authz.DeviceGroupsRead); err != nil {
			return err
		}
		if err := checkStandingExclusionGroups(ctx, tx, session, []uuid.UUID{group}, false); err != nil {
			return err
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsCreate, auth.LockNone)
		if err != nil {
			return standingReadFailure(err)
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("mdm.layer.group-preview", authz.OperationsCreate, authz.FleetRead, authz.DeviceGroupsRead))
		if err != nil {
			return standingReadFailure(err)
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
		if err != nil {
			return err
		}
		if restricted {
			visible, err := profiles.ProfileVisibleTx(ctx, tx, actor.Principal.UserID, qualified, profile)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
		}
		var dynamic bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_group_rules WHERE group_id=$1)`, group).Scan(&dynamic); err != nil {
			return err
		}
		if dynamic {
			return ErrInvalid
		}
		raw, err := a.readLayerLibraryProfile(ctx, tx, profile, group)
		if err != nil {
			return err
		}
		// Keep unlinked endpoints so an agent-only group has an explanation
		// for its zero eligible devices. Only verified links carry membership.
		rows, err := tx.Query(ctx, `WITH roster AS (
    SELECT m.enrolment_id,NULL::uuid AS unlinked
    FROM device_groups g JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
    WHERE g.id=$1
    UNION
    SELECT e.id,CASE WHEN e.id IS NULL THEN m.endpoint_id END
    FROM device_groups g JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
    LEFT JOIN mdm_agent_device_correlations c ON c.agent_device_id=m.endpoint_id AND c.status='verified'
    LEFT JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id AND e.enrolment_type='device'
    WHERE g.id=$1
  ) SELECT enrolment_id FROM roster LIMIT $2`, group, limits.Targets+1)
		if err != nil {
			return err
		}
		members, err := pgx.CollectRows(rows, pgx.RowTo[*uuid.UUID])
		if err != nil {
			return err
		}
		if uint64(len(members)) > limits.Targets {
			return ErrConflict
		}
		valid := make(map[schema.Target]bool)
		for _, id := range members {
			if id == nil {
				result.Unlinked++
				continue
			}
			input, found, err := profiles.ReadLayerRouteInputsTx(ctx, tx, *id, a.routing)
			if err != nil {
				return err
			}
			if !found {
				result.Ineligible++
				continue
			}
			decision, err := profiles.SelectRoute(input)
			if err != nil {
				return err
			}
			platform, err := profiles.StandingProfilePlatformTx(ctx, tx, *id, input, decision)
			if err != nil {
				return err
			}
			if platform == "" || !decision.Persistable {
				result.Ineligible++
				continue
			}
			if _, ok := valid[input.Target]; !ok {
				_, err := a.validator.Validate(raw, input.Target)
				valid[input.Target] = err == nil
			}
			if !valid[input.Target] {
				result.Ineligible++
				continue
			}
			switch input.Target.ModelFamily {
			case "Mac":
				result.MacOS++
			case "iPhone":
				result.IPhone++
			case "iPad":
				result.IPad++
			default:
				result.Ineligible++
			}
		}
		return nil
	})
	return result, err
}
