package groups

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Automatic agent rollout is a device group's setting: Macs in the group get
// the BrewMDM agent installed and enrolled without a person handling a token,
// and each new agent joins the setting's target group. The setting is stored
// per group in the settings store (runtimesettings.AgentRollout), so it has a
// revision and an audited change history and needs no table of its own.

var (
	// ErrAgentRolloutChanged refuses a save built on a revision that is no
	// longer current.
	ErrAgentRolloutChanged = errors.New("agent rollout setting changed since it was read")
	// ErrAgentRolloutTarget refuses a target group new agents cannot be added
	// to automatically: a dynamic group, whose rule decides its members, or a
	// group a secret is delivered to, where a person must decide who joins.
	ErrAgentRolloutTarget = errors.New("agent rollout target group cannot take automatic members")
	// ErrGroupReceivesAgentRollout refuses deleting the group an enabled
	// rollout setting adds its new agents to.
	ErrGroupReceivesAgentRollout = fmt.Errorf("%w: an automatic agent rollout adds new agents to it", ErrGroupInUse)
	// ErrRuleTakesInAgentRollout refuses a rule that would take the agents an
	// enabled rollout adds into a group a secret is delivered to.
	ErrRuleTakesInAgentRollout = fmt.Errorf("%w: the rule takes agents an automatic rollout adds into a group a secret is delivered to", ErrConflict)
)

// AgentRolloutInstall says whether the server can install the agent on a Mac
// that does not have it. The install is the existing fresh-Mac sequence; it
// runs once an Owner has approved a Homebrew installer in Settings.
type AgentRolloutInstall struct {
	HomebrewInstallerApproved bool `json:"homebrewInstallerApproved"`
}

// AgentRolloutView is a group's rollout setting as the group page shows it.
type AgentRolloutView struct {
	GroupID         string              `json:"groupId"`
	Enabled         bool                `json:"enabled"`
	TargetGroupID   *string             `json:"targetGroupId"`
	TargetGroupName *string             `json:"targetGroupName"`
	Revision        uint64              `json:"revision"`
	UpdatedAt       *time.Time          `json:"updatedAt"`
	Install         AgentRolloutInstall `json:"install"`
}

// AgentRolloutChange is the setting after a save. Changed is false when the
// save asked for what was already stored.
type AgentRolloutChange struct {
	AgentRolloutView
	Changed bool `json:"changed"`
}

// ReadAgentRollout returns a group's rollout setting, off at revision 0 when
// none was ever saved, with what installing needs. It needs device-groups.read.
func (service *Service) ReadAgentRollout(ctx context.Context, session auth.Session, group string) (AgentRolloutView, error) {
	if !service.valid() || ctx == nil {
		return AgentRolloutView{}, ErrInvalid
	}
	groupID, err := canonicalUUID(group)
	if err != nil {
		return AgentRolloutView{}, ErrNotFound
	}
	var view AgentRolloutView
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireRead(ctx, tx, session, now); err != nil {
			return err
		}
		var found uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM device_groups WHERE id=$1`, groupID).Scan(&found); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		current, err := runtimesettings.ReadAgentRolloutTx(ctx, tx, groupID)
		if err != nil {
			return ErrUnavailable
		}
		view, err = service.agentRolloutView(ctx, tx, groupID, current)
		return err
	})
	if err != nil {
		return AgentRolloutView{}, err
	}
	return view, nil
}

// SaveAgentRollout turns a group's rollout on with a target group, changes its
// target, or turns it off. Asking for what is already stored succeeds without
// a change whatever expectedRevision says; any other save must name the
// current revision (0 for a setting never saved).
//
// A person must be an Owner or Admin who has just confirmed their sign-in: the setting
// lets devices enrol and join a group with no further approval. An agent
// credential needs its issuer's enrolment approval and group
// management authority, and skips only the confirmation.
func (service *Service) SaveAgentRollout(ctx context.Context, session auth.Session, group string, enabled bool, target *string, expectedRevision uint64) (AgentRolloutChange, error) {
	if !service.valid() || ctx == nil {
		return AgentRolloutChange{}, ErrInvalid
	}
	if _, _, err := auth.OperationIdentity(session); err != nil || session.ReadGrant != nil {
		return AgentRolloutChange{}, ErrForbidden
	}
	groupID, err := canonicalUUID(group)
	if err != nil {
		return AgentRolloutChange{}, ErrNotFound
	}
	targetID := uuid.Nil
	if target != nil {
		if targetID, err = canonicalUUID(*target); err != nil {
			return AgentRolloutChange{}, ErrInvalid
		}
	}
	if enabled != (target != nil) || expectedRevision >= math.MaxInt64 {
		return AgentRolloutChange{}, ErrInvalid
	}
	var result AgentRolloutChange
	// READ COMMITTED, with the group writer lock first: the target check and
	// group deletion then see each other's committed work.
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := lockGroupWriter(ctx, tx); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireAgentRolloutSave(ctx, tx, session, now); err != nil {
			return err
		}
		// Hold the group so it cannot be deleted under its new setting.
		var held uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM device_groups WHERE id=$1 FOR SHARE`, groupID).Scan(&held); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		current, err := runtimesettings.LockAgentRolloutTx(ctx, tx, groupID)
		if err != nil {
			return ErrUnavailable
		}
		if current.Enabled == enabled && current.TargetGroupID == targetID {
			result.AgentRolloutView, err = service.agentRolloutView(ctx, tx, groupID, current)
			return err
		}
		if uint64(current.Revision) != expectedRevision { // #nosec G115 -- the column CHECK keeps revision positive.
			return ErrAgentRolloutChanged
		}
		if enabled {
			if err := requireAgentRolloutTarget(ctx, tx, targetID); err != nil {
				return err
			}
		}
		next, err := runtimesettings.WriteAgentRolloutTx(ctx, tx, session, groupID, current, enabled, targetID, now)
		if errors.Is(err, runtimesettings.ErrForbidden) {
			return ErrForbidden
		} else if err != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, groupID.String()); err != nil {
			return ErrUnavailable
		}
		result.AgentRolloutView, err = service.agentRolloutView(ctx, tx, groupID, next)
		result.Changed = true
		return err
	})
	if err != nil {
		return AgentRolloutChange{}, err
	}
	return result, nil
}

// requireAgentRolloutSave checks the authority to change a rollout setting and
// holds it through commit.
func requireAgentRolloutSave(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) error {
	if session.AgentGrant != nil {
		// A grant rechecks its issuer's exact authority. It has no
		// browser confirmation to verify.
		if err := auth.RequireAgentGrant(ctx, tx, session, authz.ApproveDeviceEnrollment, true, authz.DeviceGroupsManage); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return ErrUnavailable
		}
		return nil
	}
	user, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return ErrForbidden
	}
	if err := auth.RequireSessionCapability(ctx, tx, user, sessionID, now, authz.DeviceGroupsManage); errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	} else if err != nil {
		return ErrUnavailable
	}
	// Group management alone is not enough. Only a confirmed Owner or Admin may
	// let devices enrol with no further approval.
	if err := auth.RequireAdministrativeSession(ctx, tx, session.UserID, session.ID); errors.Is(err, auth.ErrOwnerSessionForbidden) || errors.Is(err, auth.ErrOwnerSessionUnavailable) {
		return ErrForbidden
	} else if err != nil {
		return ErrUnavailable
	}
	if err := auth.RequireFreshGeneralSession(ctx, tx, user, sessionID, now); err != nil {
		return ErrForbidden
	}
	return nil
}

// RequireAgentRolloutAuthority is the same authority for asking the server to
// enrol an agent again on one Mac of a rollout group.
func RequireAgentRolloutAuthority(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) error {
	return requireAgentRolloutSave(ctx, tx, session, now)
}

// requireAgentRolloutTarget locks the target group through commit and checks
// that new agents may be added to it with no person deciding each one.
func requireAgentRolloutTarget(ctx context.Context, tx pgx.Tx, target uuid.UUID) error {
	var dynamic bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_group_rules WHERE group_id=target.id)
		FROM device_groups AS target WHERE target.id=$1 FOR UPDATE OF target`, target).Scan(&dynamic)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return ErrUnavailable
	}
	if dynamic {
		return ErrAgentRolloutTarget
	}
	if err := RequireUntargetedPreauthorizedPlacement(ctx, tx, target); errors.Is(err, ErrForbidden) {
		return ErrAgentRolloutTarget
	} else if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (service *Service) agentRolloutView(ctx context.Context, tx pgx.Tx, group uuid.UUID, current runtimesettings.AgentRollout) (AgentRolloutView, error) {
	view := AgentRolloutView{GroupID: group.String(), Enabled: current.Enabled, Revision: uint64(current.Revision)} // #nosec G115 -- the column CHECK keeps revision positive.
	if !current.UpdatedAt.IsZero() {
		at := current.UpdatedAt
		view.UpdatedAt = &at
	}
	if current.Enabled {
		id := current.TargetGroupID.String()
		var name string
		// An enabled setting's target cannot be deleted, so it has a name.
		if err := tx.QueryRow(ctx, `SELECT name FROM device_groups WHERE id=$1`, current.TargetGroupID).Scan(&name); err != nil {
			return AgentRolloutView{}, ErrUnavailable
		}
		view.TargetGroupID, view.TargetGroupName = &id, &name
	}
	pin, err := runtimesettings.HomebrewInstallerPin.Get(ctx, runtimesettings.NewStore(service.pool, runtimesettings.Shipped).InTx(tx))
	if err != nil {
		return AgentRolloutView{}, ErrUnavailable
	}
	_, view.Install.HomebrewInstallerApproved = runtimesettings.ParseHomebrewInstallerPin(pin)
	return view, nil
}
