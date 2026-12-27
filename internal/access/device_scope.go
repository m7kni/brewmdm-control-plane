package access

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

func (scope Scope) groups() ([]uuid.UUID, error) {
	if scope.Kind == "fleet" && scope.DeviceGroupIDs == nil {
		return nil, nil
	}
	if scope.Kind != "groups" || scope.DeviceGroupIDs == nil {
		return nil, ErrInvalidInput
	}
	groups := make([]uuid.UUID, 0, len(scope.DeviceGroupIDs))
	for _, value := range scope.DeviceGroupIDs {
		id, err := canonicalUUID(value)
		if err != nil {
			return nil, ErrInvalidInput
		}
		groups = append(groups, id)
	}
	slices.SortFunc(groups, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	if len(slices.Compact(groups)) != len(groups) {
		return nil, ErrInvalidInput
	}
	return groups, nil
}

func publishAssignments(ctx context.Context, tx pgx.Tx, prior secrettarget.NameProtection, actor, subject uuid.UUID, now time.Time) error {
	if err := prior.CloseRenamesAfterScopeChange(ctx, tx, actor, subject, now); err != nil {
		return ErrUnavailable
	}
	if err := secrettarget.PublishAccessChange(ctx, tx); err != nil {
		return ErrUnavailable
	}
	return nil
}

// The caller holds the roster lease and locks the person before the assignment.
func (service *Service) writeScope(ctx context.Context, tx pgx.Tx, id string, actor, subject uuid.UUID, groups []uuid.UUID, now time.Time) error {
	if groups != nil {
		var known int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_groups g JOIN device_group_revisions r ON r.group_id=g.id AND r.revision=g.current_revision WHERE g.id=ANY($1::uuid[]) AND r.protected_target_eligible`, groups).Scan(&known); err != nil {
			return ErrUnavailable
		}
		if known != len(groups) {
			return ErrConflict
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE access_assignments SET limited=$2,set_by_user_id=$3,set_at=$4 WHERE id=$1`, id, groups != nil, actor, now); err != nil {
		return mapWriteError(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM access_assignment_groups WHERE assignment_id=$1`, id); err != nil {
		return ErrUnavailable
	}
	if len(groups) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT $1,unnest($2::uuid[])`, id, groups); err != nil {
			return mapWriteError(err)
		}
	}
	entry, err := audit.NewUserDeviceScopeChanged(actor, subject, groups, now.UTC())
	if err != nil {
		return ErrInvalidInput
	}
	if err := service.appender.Append(ctx, tx, entry); err != nil {
		return fmt.Errorf("%w: append assignment scope: %w", ErrUnavailable, err)
	}
	return nil
}
