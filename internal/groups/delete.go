package groups

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrGroupInUse refuses deletion rather than changing an assignment or
// removing another feature's history. It discloses no names or counts.
var ErrGroupInUse = errors.New("group is in use or has retained references")

// ErrGroupEnrolmentHistory means an agent enrolment record still names the
// group or one of its revisions. It does not imply a successful enrolment.
var ErrGroupEnrolmentHistory = fmt.Errorf("%w: retained agent enrolment record", ErrGroupInUse)

// Delete removes an unused browser-managed group without a revision precondition.
func (service *Service) Delete(ctx context.Context, user, session, group string) error {
	return service.DeleteAt(ctx, user, session, group, 0)
}

// DeleteAt checks the expected group revision under the same lock as deletion.
// Agent credentials must supply a revision. Both active and historical foreign
// keys can prevent deletion.
func (service *Service) DeleteAt(ctx context.Context, user, session, group string, expectedRevision uint64) error {
	if !service.valid() || ctx == nil {
		return ErrInvalid
	}
	userID, sessionID, err := mutationSession(ctx, user, session)
	if err != nil {
		return err
	}
	if _, agent := auth.AdmittedAgent(ctx); agent && expectedRevision == 0 {
		return ErrInvalid
	}
	groupID, err := canonicalUUID(group)
	if err != nil {
		return ErrNotFound
	}
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := lockGroupWriter(ctx, tx); err != nil {
			return err
		}
		checkAuthority := func() error {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			return requireMutation(ctx, tx, userID, sessionID, now, authz.DeviceGroupsManage)
		}
		if err := checkAuthority(); err != nil {
			return err
		}
		if err := requireGroupEdit(ctx, tx, groupID, userID); err != nil {
			return err
		}
		if expectedRevision != 0 {
			if err := checkAuthority(); err != nil {
				return err
			}
			// lockBrowserGroup already holds the domain row for update.
			var current int64
			if err := tx.QueryRow(ctx, `SELECT current_revision FROM device_groups WHERE id=$1`, groupID).Scan(&current); err != nil || current <= 0 {
				return ErrUnavailable
			}
			if uint64(current) != expectedRevision { // #nosec G115 -- current is checked positive above.
				return ErrStaleRevision
			}
		}
		// A rollout setting names its target by value in the settings store,
		// so no foreign key holds the target: check it here. Saving a setting
		// takes the same group writer lock, so neither can pass the other.
		if targeted, err := runtimesettings.AgentRolloutTargetsGroupTx(ctx, tx, groupID); err != nil {
			return ErrUnavailable
		} else if targeted {
			return ErrGroupReceivesAgentRollout
		}
		// Use the existing deletion boundary. It removes only the group's own
		// data; restrictive foreign keys and deletion guards catch references.
		if _, err := tx.Exec(ctx, `SELECT fleet_config_delete_resource('group',$1)`, groupID); err != nil {
			// A use can pin a revision (NO ACTION) before deletion reaches
			// the group itself (RESTRICT). Identify the actual referencing
			// table, not a possible blocker from a separate preflight read.
			var pg *pgconn.PgError
			if errors.As(err, &pg) && (pg.Code == "23503" || pg.Code == "23001") {
				switch pg.TableName {
				case "preauthorized_enrollment_authorizations", "preauthorized_enrollment_authorization_uses":
					return ErrGroupEnrolmentHistory
				}
			}
			return RuleReferenceDeleteError(err)
		}
		if err := checkAuthority(); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		entry, err := audit.NewDeviceGroupDeleted(userID, groupID, now)
		if err != nil {
			return ErrUnavailable
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return ErrUnavailable
		}
		return auth.RecordAgentResource(ctx, tx, group)
	})
	var postgres *pgconn.PgError
	if errors.As(err, &postgres) && postgres.Code == "23503" {
		return ErrGroupInUse
	}
	return err
}

// RuleReferenceDeleteError maps the RESTRICT failure of the source reference
// foreign key at the shared SQL delete boundary. Other errors pass through.
func RuleReferenceDeleteError(err error) error {
	var postgres *pgconn.PgError
	if errors.As(err, &postgres) && postgres.Code == "23001" && postgres.ConstraintName == "device_group_rule_references_source_fk" {
		return ErrGroupInUse
	}
	return err
}
