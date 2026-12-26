package access

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// SetDeviceGroupScope scopes a person's role assignment to device groups
// (#2927), or makes it fleet-wide again when groupIDs is nil. A scoped person
// sees and acts only on devices in those groups and reaches no fleet-wide
// object; an Owner is always fleet-wide and is never scoped.
//
// The authority is a role change's: access.mutate, the Owner/Admin subject
// ceiling (an Admin scopes an Operator, Auditor or custom-role person), never
// oneself, and in-place step-up. A new or changed scope revokes the person's
// API tokens, as a role change does, so no token minted under a wider scope
// outlives it. An unchanged scope writes nothing.
func (service *Service) SetDeviceGroupScope(ctx context.Context, session auth.Session, subjectUserID string, groupIDs []string) error {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return ErrInvalidInput
	}
	actorID, sessionID, agent, ok := validateSessionActor(session)
	subjectID, subjectErr := canonicalUUID(subjectUserID)
	groups, groupsErr := deviceScopeGroups(groupIDs)
	if !ok || subjectErr != nil || groupsErr != nil {
		return ErrInvalidInput
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// Take the roster lease before the authority and subject locks so
		// scope admission and a competing roster publication cannot cross.
		if groups != nil {
			if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
				return ErrUnavailable
			}
		}
		// The same lock order as Mutate: the credential lock, then the
		// subject's minted tokens, then authority and user rows.
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return ErrUnavailable
		}
		if err := apitoken.LockMintedTokensInTx(ctx, tx, subjectID); err != nil {
			return ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		principal, err := resolveAccessPrincipal(ctx, tx, session, actorID, sessionID, now)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return ErrUnavailable
		}
		actorRole, _, err := requireGlobalAccessMutate(ctx, tx, session, principal)
		if err != nil {
			return err
		}
		var subjectRole authz.Role
		var subjectState string
		if err := tx.QueryRow(ctx, `SELECT COALESCE(role,''),state FROM users WHERE id=$1 AND removed_at IS NULL FOR UPDATE`, subjectID).Scan(&subjectRole, &subjectState); errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidInput
		} else if err != nil {
			return ErrUnavailable
		}
		if !authorized(actorRole, subjectRole, actorID == subjectID, changeDeviceScope, "") {
			return ErrForbidden
		}
		if !agent {
			if err := auth.RequireFreshGeneralSession(ctx, tx, actorID, sessionID, now); err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return ErrUnavailable
			}
		}
		if subjectRole == authz.Owner || subjectState != "active" {
			return ErrConflict
		}
		current, err := readDeviceScope(ctx, tx, subjectID)
		if err != nil {
			return err
		}
		if sameDeviceScope(current, groups) {
			return nil
		}
		if groups == nil {
			if _, err := tx.Exec(ctx, `DELETE FROM user_device_group_scopes WHERE user_id=$1`, subjectID); err != nil {
				return ErrUnavailable
			}
			if err := clearStaleUpgradePlanIfNoLimitedPeople(ctx, tx); err != nil {
				return ErrUnavailable
			}
		} else {
			prior, err := secrettarget.ReadNameProtection(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			var known int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_groups g
				JOIN device_group_revisions r ON r.group_id=g.id AND r.revision=g.current_revision
				WHERE g.id=ANY($1::uuid[]) AND r.protected_target_eligible`, groups).Scan(&known); err != nil {
				return ErrUnavailable
			}
			if known != len(groups) {
				return ErrConflict
			}
			if _, err := tx.Exec(ctx, `INSERT INTO user_device_group_scopes (user_id,set_by_user_id,set_at) VALUES ($1,$2,$3)
				ON CONFLICT (user_id) DO UPDATE SET set_by_user_id=EXCLUDED.set_by_user_id, set_at=EXCLUDED.set_at`, subjectID, actorID, now); err != nil {
				return mapWriteError(err)
			}
			if _, err := tx.Exec(ctx, `DELETE FROM user_device_group_scope_groups WHERE user_id=$1`, subjectID); err != nil {
				return ErrUnavailable
			}
			if _, err := tx.Exec(ctx, `INSERT INTO user_device_group_scope_groups (user_id,group_id) SELECT $1, group_id FROM unnest($2::uuid[]) AS requested(group_id)`, subjectID, groups); err != nil {
				return mapWriteError(err)
			}
			if err := prior.CloseRenamesAfterScopeChange(ctx, tx, actorID, subjectID, now); err != nil {
				return ErrUnavailable
			}
			if err := secrettarget.PublishAccessChange(ctx, tx); err != nil {
				return ErrUnavailable
			}
			if err := apitoken.RevokeDisallowedMintedTokensInTx(ctx, tx, actorID, subjectID, now); err != nil {
				return ErrUnavailable
			}
		}
		entry, err := audit.NewUserDeviceScopeChanged(actorID, subjectID, groups, now.UTC())
		if err != nil {
			return ErrInvalidInput
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return fmt.Errorf("%w: append device scope audit: %w", ErrUnavailable, err)
		}
		if agent {
			if err := auth.RecordAgentResource(ctx, tx, subjectID.String()); err != nil {
				return fmt.Errorf("%w: link device scope to the credential use: %w", ErrUnavailable, err)
			}
		}
		return nil
	})
	if err == nil || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) {
		return err
	}
	return fmt.Errorf("%w: device scope transaction: %w", ErrUnavailable, err)
}

// changeDeviceScope is not a lifecycle action a request can name; it selects
// the lifecycle subject ceiling in authorized: an Owner may scope anyone but
// themselves, an Admin a person who is neither Owner nor Admin.
const changeDeviceScope Action = "change-device-scope"

// deviceScopeGroups parses a requested scope: nil is fleet-wide; otherwise one
// or more distinct canonical group ids, returned sorted.
func deviceScopeGroups(groupIDs []string) ([]uuid.UUID, error) {
	if groupIDs == nil {
		return nil, nil
	}
	if len(groupIDs) == 0 {
		return nil, ErrInvalidInput
	}
	groups := make([]uuid.UUID, 0, len(groupIDs))
	for _, value := range groupIDs {
		id, err := canonicalUUID(value)
		if err != nil {
			return nil, ErrInvalidInput
		}
		groups = append(groups, id)
	}
	slices.SortFunc(groups, compareUUID)
	if len(slices.Compact(slices.Clone(groups))) != len(groups) {
		return nil, ErrInvalidInput
	}
	return groups, nil
}

// queryDormantDeviceScopes lists stored limits that access_before deliberately
// omits. These rows are for upgrade review, never for granting access.
func queryDormantDeviceScopes(ctx context.Context, tx pgx.Tx) (pgx.Rows, error) {
	return tx.Query(ctx, `SELECT u.id, u.display_name,
			(SELECT si.user_name FROM public.scim_identities si WHERE si.user_id = u.id ORDER BY si.active DESC, si.id LIMIT 1),
			u.state, u.role IS NOT NULL,
			ARRAY(SELECT g.group_id FROM public.user_device_group_scope_groups g WHERE g.user_id = u.id ORDER BY g.group_id)
		FROM public.user_device_group_scopes sc
		JOIN public.users u ON u.id = sc.user_id
		WHERE u.role IS NULL OR u.role = $1
		ORDER BY u.id`, authz.Owner)
}

// readDeviceScope returns the stored scope: nil when fleet-wide, otherwise the
// sorted groups (empty once every scope group has been deleted).
func readDeviceScope(ctx context.Context, tx pgx.Tx, subjectID uuid.UUID) ([]uuid.UUID, error) {
	var scoped bool
	var groups []uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_device_group_scopes WHERE user_id=$1),
		ARRAY(SELECT group_id FROM user_device_group_scope_groups WHERE user_id=$1 ORDER BY group_id)`, subjectID).Scan(&scoped, &groups); err != nil {
		return nil, ErrUnavailable
	}
	if !scoped {
		return nil, nil
	}
	if groups == nil {
		groups = []uuid.UUID{}
	}
	slices.SortFunc(groups, compareUUID)
	return groups, nil
}

func sameDeviceScope(current, requested []uuid.UUID) bool {
	if (current == nil) != (requested == nil) {
		return false
	}
	return slices.Equal(current, requested)
}

func compareUUID(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) }
