package access

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const changeToCustomRoleAction Action = "change-custom-role"

// ChangeToCustomRole lets an elevated Owner or Admin (or an Owner's or Admin's
// agent credential) give an existing, locally managed person a live custom role
// within the actor's own grants, as preassignment does for a new one. Admins
// keep their subject ceiling (never Owner, Admin, or self). The directory keeps
// managing the people it provisions, so a directory-managed person is refused.
func (service *Service) ChangeToCustomRole(ctx context.Context, session auth.Session, subjectUserID, customRoleID string) error {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return ErrInvalidInput
	}
	actorID, sessionID, _, ok := validateSessionActor(session)
	subjectID, subjectErr := canonicalUUID(subjectUserID)
	_, roleErr := canonicalUUID(customRoleID)
	if !ok || subjectErr != nil || roleErr != nil {
		return ErrInvalidInput
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		return service.changeToCustomRole(ctx, tx, session, actorID, sessionID, subjectID, customRoleID)
	})
	if err == nil || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) {
		return err
	}
	return fmt.Errorf("%w: custom role change transaction: %w", ErrUnavailable, err)
}

func (service *Service) changeToCustomRole(ctx context.Context, tx pgx.Tx, session auth.Session, actorID, sessionID, subjectID uuid.UUID, customRoleID string) error {
	// Take the shared authority lock, the subject's minted tokens, the actor,
	// the subject, then the requested role.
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
	agent := session.AgentGrant != nil
	principal, err := resolveAccessPrincipal(ctx, tx, session, actorID, sessionID, now)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	} else if err != nil {
		return ErrUnavailable
	}
	actorRole, actorCaps, err := requireGlobalAccessMutate(ctx, tx, session, principal)
	if err != nil {
		return err
	}
	if !authorized(actorRole, "", actorID == subjectID, changeToCustomRoleAction, "") {
		return ErrForbidden
	}
	var currentRole authz.Role
	var currentCustomRole uuid.NullUUID
	var state string
	var removed bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE(role,''),custom_role_id,state,removed_at IS NOT NULL FROM users WHERE id=$1 FOR UPDATE`, subjectID).Scan(&currentRole, &currentCustomRole, &state, &removed); errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidInput
	} else if err != nil {
		return ErrUnavailable
	}
	if !authorized(actorRole, currentRole, actorID == subjectID, changeToCustomRoleAction, "") {
		return ErrForbidden
	}
	// Do not ask for a fresh proof for a role the caller cannot assign.
	roleID, err := lockAssignableCustomRole(ctx, tx, actorCaps, customRoleID)
	if err != nil {
		return err
	}
	if !agent {
		if err := auth.RequireFreshGeneralSession(ctx, tx, actorID, sessionID, now); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
	}
	if state != "active" || removed || currentCustomRole.Valid && currentCustomRole.UUID == roleID {
		return ErrConflict
	}
	// Read the directory link after the user row wait, as SCIM provisioning
	// locks the user before linking its identity.
	var managed bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scim_identities WHERE user_id=$1)`, subjectID).Scan(&managed); err != nil {
		return ErrUnavailable
	}
	if managed {
		return ErrConflict
	}
	if currentRole == authz.Owner {
		owners, err := auth.CountActiveOwners(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if owners <= 1 {
			return ErrConflict
		}
	}
	return service.applyLocalCustomRoleTx(ctx, tx, actorID, subjectID, currentRole, roleID, agent, now)
}

func (service *Service) applyLocalCustomRoleTx(ctx context.Context, tx pgx.Tx, actorID, subjectID uuid.UUID, currentRole authz.Role, roleID uuid.UUID, agent bool, now time.Time) error {
	event, _, err := service.roleEditEvidence(ctx, tx, actorID, subjectID, authz.Custom, roleID, false)
	if err != nil {
		return err
	}
	result, err := tx.Exec(ctx, `UPDATE users SET role='custom',custom_role_id=$2,role_source='local',current_role_event_id=$4 WHERE id=$1 AND state='active' AND role IS NOT DISTINCT FROM NULLIF($3::text,'')`, subjectID, roleID, currentRole, event)
	if err != nil {
		return mapWriteError(err)
	}
	if result.RowsAffected() != 1 {
		return ErrConflict
	}
	// Re-evaluate minted tokens under the issuer lock against the remaining
	// custom-role assignment and device-group scope: retain read tokens whose
	// capability and fleet-wide coverage remain complete, and revoke the rest.
	if err := apitoken.RevokeDisallowedMintedTokensInTx(ctx, tx, actorID, subjectID, now); err != nil {
		return ErrUnavailable
	}
	entry, err := audit.NewUserRoleChanged(actorID.String(), subjectID.String())
	if err != nil {
		return ErrInvalidInput
	}
	if err := service.appender.Append(ctx, tx, entry); err != nil {
		return fmt.Errorf("%w: append custom role change audit: %w", ErrUnavailable, err)
	}
	if agent {
		if err := auth.RecordAgentResource(ctx, tx, subjectID.String()); err != nil {
			return fmt.Errorf("%w: link custom role change to the credential use: %w", ErrUnavailable, err)
		}
	}
	return nil
}
