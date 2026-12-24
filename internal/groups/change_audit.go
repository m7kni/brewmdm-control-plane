package groups

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// definitionChanges names what a new revision changes against revision current.
func definitionChanges(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, current int64, name string, description any, digest []byte) ([]string, error) {
	var renamed, described, members bool
	if err := tx.QueryRow(ctx, `SELECT name_snapshot IS DISTINCT FROM $3, description_snapshot IS DISTINCT FROM $4::text, membership_digest IS DISTINCT FROM $5::bytea
		FROM device_group_revisions WHERE group_id=$1 AND revision=$2`, groupID, current, name, description, digest).Scan(&renamed, &described, &members); err != nil {
		return nil, ErrUnavailable
	}
	changes := []string{}
	if renamed {
		changes = append(changes, audit.DeviceGroupName)
	}
	if described {
		changes = append(changes, audit.DeviceGroupDescription)
	}
	if members {
		changes = append(changes, audit.DeviceGroupMembers)
	}
	return changes, nil
}

// appendGroupCreated audits a new group in the transaction that stores it.
func appendGroupCreated(ctx context.Context, tx pgx.Tx, groupID, actor uuid.UUID, at time.Time) error {
	return appendGroupAudit(ctx, tx, func() (audit.Entry, error) {
		return audit.NewDeviceGroupCreated(groupChange(ctx, groupID, actor, at))
	})
}

// appendGroupUpdated audits what changed. A write that changes nothing is not
// audited.
func appendGroupUpdated(ctx context.Context, tx pgx.Tx, groupID, actor uuid.UUID, at time.Time, changes ...string) error {
	if len(changes) == 0 {
		return nil
	}
	return appendGroupAudit(ctx, tx, func() (audit.Entry, error) {
		return audit.NewDeviceGroupUpdated(groupChange(ctx, groupID, actor, at), changes...)
	})
}

// appendGroupMembersScheduled records members that the schedule moved, for no one.
func appendGroupMembersScheduled(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, at time.Time) error {
	return appendGroupAudit(ctx, tx, func() (audit.Entry, error) {
		return audit.NewDeviceGroupMembersScheduled(groupID, at.UTC())
	})
}

// groupChange names an agent's credential beside the issuing Owner.
func groupChange(ctx context.Context, groupID, actor uuid.UUID, at time.Time) audit.DeviceGroupChange {
	fact := audit.DeviceGroupChange{Actor: actor, Group: groupID, At: at.UTC()}
	if agent, delegated := auth.AdmittedAgent(ctx); delegated {
		fact.AgentCredential = agent.AgentGrant.TokenID
	}
	return fact
}

func appendGroupAudit(ctx context.Context, tx pgx.Tx, create func() (audit.Entry, error)) error {
	entry, err := create()
	if err != nil {
		return ErrUnavailable
	}
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return ErrUnavailable
	}
	return nil
}
