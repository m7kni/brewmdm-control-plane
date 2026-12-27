// Package access owns administrator-visible user lifecycle mutations.
package access

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/actorname"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalidInput = errors.New("access lifecycle input is invalid")
	ErrForbidden    = errors.New("access lifecycle action is forbidden")
	ErrConflict     = errors.New("access lifecycle state conflicts with the request")
	ErrUnavailable  = errors.New("access lifecycle service is unavailable")
)

const (
	replaceAssignments = "replace-assignments"
	Disable            = "disable"
	Reinstate          = "reinstate"
	Remove             = "remove"
)

type Service struct {
	pool             *pgxpool.Pool
	appender         audit.Appender
	emailAssignments *brewcrypto.TxCipherFactory
}

// This service is the human-account lifecycle boundary. A future MDM
// principal attaches to the server capability evaluator as a distinct
// principal kind; it does not become a synthetic user or widen these actions.

func NewService(pool *pgxpool.Pool, appender audit.Appender) *Service {
	return &Service{pool: pool, appender: appender}
}

// SetNativeDisplayName applies the lifecycle ceiling to person-only native name edits.
func (service *Service) SetNativeDisplayName(ctx context.Context, session auth.Session, subjectUserID string, name *string) error {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil || session.Scope != authz.GeneralSession ||
		!actorname.Valid(name) {
		return ErrInvalidInput
	}
	actorID, actorErr := canonicalUUID(session.UserID)
	subjectID, subjectErr := canonicalUUID(subjectUserID)
	sessionID, sessionErr := canonicalUUID(session.ID)
	if actorErr != nil || subjectErr != nil || sessionErr != nil {
		return ErrInvalidInput
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// SCIM mapping can lock the subject before the actor. Share its lock
		// before either row and read authority in a fresh post-wait snapshot.
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return ErrUnavailable
		}
		principal, err := auth.ResolveSessionPrincipal(ctx, tx, actorID, sessionID, time.Now().UTC(), auth.LockUpdate)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		if _, delegated := auth.AdmittedAgent(ctx); delegated || session.AgentGrant != nil || session.ReadGrant != nil {
			return ErrForbidden
		}
		actorRole, _, err := requireGlobalAccessMutate(ctx, tx, session, principal)
		if err != nil {
			return err
		}
		var lockedSubjectID uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT subject.id FROM users AS subject WHERE subject.id=$1 FOR UPDATE`, subjectID).Scan(&lockedSubjectID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrInvalidInput
			}
			return ErrUnavailable
		}
		// SCIM provisioning locks the user before linking its identity. Read
		// the link after that row wait as well, not in the locking statement.
		var managed bool
		var roles []authz.Role
		if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT role FROM access_assignments WHERE user_id=$1),
 EXISTS(SELECT 1 FROM scim_identities WHERE user_id=$1)
 OR EXISTS(SELECT 1 FROM oidc_emergency_selectors WHERE protected_user_id=$1)
 OR EXISTS(SELECT 1 FROM access_assignments WHERE user_id=$1 AND role_source IN ('emergency','scim'))`, lockedSubjectID).Scan(&roles, &managed); err != nil {
			return ErrUnavailable
		}
		if !authorized(actorRole, administrativePreset(roles), actorID == subjectID, "set-display-name", "") {
			return ErrForbidden
		}
		if managed {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET display_name=$2,display_name_source=CASE WHEN $2::text IS NULL THEN NULL ELSE 'owner-maintained' END,display_name_updated_at=CASE WHEN $2::text IS NULL THEN NULL ELSE clock_timestamp() END,display_name_updated_by_user_id=CASE WHEN $2::text IS NULL THEN NULL ELSE $3::uuid END WHERE id=$1`, subjectID, name, actorID); err != nil {
			return ErrUnavailable
		}
		mutation := audit.UserDisplayNameSet
		if name == nil {
			mutation = audit.UserDisplayNameCleared
		}
		entry, err := audit.NewUserDisplayNameChanged(actorID.String(), subjectID.String(), mutation)
		if err != nil {
			return ErrInvalidInput
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return fmt.Errorf("%w: append native name audit: %w", ErrUnavailable, err)
		}
		return nil
	})
	if err == nil || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) {
		return err
	}
	return fmt.Errorf("%w: native name transaction: %w", ErrUnavailable, err)
}

// ChangeLifecycle disables, reinstates or permanently removes a local person.
func (service *Service) ChangeLifecycle(ctx context.Context, session auth.Session, subjectUserID string, action string) error {
	if action != Disable && action != Reinstate && action != Remove {
		return ErrInvalidInput
	}
	_, err := service.change(ctx, session, subjectUserID, action, AssignmentSet{})
	return err
}

func (service *Service) change(ctx context.Context, session auth.Session, subjectUserID string, action string, request AssignmentSet) (AssignmentProjection, error) {
	var result AssignmentProjection
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return result, ErrInvalidInput
	}
	actorID, sessionID, agent, ok := validateSessionActor(session)
	subjectID, subjectErr := canonicalUUID(subjectUserID)
	if !ok || subjectErr != nil {
		return result, ErrInvalidInput
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if action == replaceAssignments || action == Remove {
			if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
				return ErrUnavailable
			}
		}
		// Share the credential lock before authority rows; post-wait reads must
		// observe the committed predecessor rather than a pre-lock snapshot.
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return ErrUnavailable
		}
		// Removal, disablement and a role change may revoke the subject's API
		// tokens. Lock them before any user row, in the token-then-user order
		// token use and apply revalidation take, so neither side can deadlock
		// the other.
		if action == Remove || action == Disable || action == replaceAssignments {
			if err := apitoken.LockMintedTokensInTx(ctx, tx, subjectID); err != nil {
				return ErrUnavailable
			}
		}
		authorityNow, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		principal, err := resolveAccessPrincipal(ctx, tx, session, actorID, sessionID, authorityNow)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return ErrUnavailable
		}
		var subjectState string
		var subjectRemoved bool
		if err := tx.QueryRow(ctx, `SELECT state,removed_at IS NOT NULL FROM users WHERE id=$1 FOR UPDATE`, subjectID).Scan(&subjectState, &subjectRemoved); errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidInput
		} else if err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM access_assignments WHERE user_id=$1 ORDER BY id FOR UPDATE`, subjectID); err != nil {
			return ErrUnavailable
		}
		current, err := ReadAssignments(ctx, tx, subjectUserID)
		if err != nil {
			return err
		}
		actorRole, caps, err := requireGlobalAccessMutate(ctx, tx, session, principal)
		if err != nil {
			return err
		}
		var subjectRoles []authz.Role
		for _, a := range current.Assignments {
			subjectRoles = append(subjectRoles, a.storedRole())
		}
		protectedRole := administrativePreset(subjectRoles)
		if action != replaceAssignments && !authorized(actorRole, protectedRole, actorID == subjectID, action, "") {
			return ErrForbidden
		}
		var grantsOwner bool
		for _, choice := range request.Assignments {
			if !authorized(actorRole, protectedRole, actorID == subjectID, action, choice.storedRole()) {
				return ErrForbidden
			}
			grantsOwner = grantsOwner || authz.IsStructuralOwner(choice.Role)
			if choice.CustomRoleID != "" {
				if _, err := lockAssignableCustomRole(ctx, tx, caps, choice.CustomRoleID); err != nil {
					return err
				}
			}
		}
		now, err := confirmAccess(ctx, tx, session, actorID, sessionID)
		if err != nil {
			return err
		}
		var protected bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM oidc_emergency_selectors WHERE protected_user_id=$1)
 OR EXISTS(SELECT 1 FROM scim_identities s JOIN oidc_connections c ON c.id=s.connection_id AND c.state='active' WHERE s.user_id=$1)
 OR EXISTS(SELECT 1 FROM access_assignments WHERE user_id=$1 AND role_source='emergency')
 OR (EXISTS(SELECT 1 FROM access_assignments WHERE user_id=$1 AND role_source='scim') AND NOT EXISTS(SELECT 1 FROM scim_identities WHERE user_id=$1))`, subjectID).Scan(&protected); err != nil {
			return ErrUnavailable
		}
		if protected || subjectRemoved {
			return ErrConflict
		}
		if action == replaceAssignments && (subjectState != "active" || request.ExpectedVersion != current.Version) {
			return ErrConflict
		}
		if grantsOwner {
			pending, err := hasPendingEmail(ctx, tx, subjectID)
			if err != nil {
				return ErrUnavailable
			}
			if pending {
				return ErrConflict
			}
		}
		if subjectState == "active" && authz.IsStructuralOwner(protectedRole) && (action == Disable || action == Remove || action == replaceAssignments && !grantsOwner) {
			// Hold surviving people and their assignments through commit. Recount in a
			// fresh snapshot after any row wait under the global Owner invariant lock.
			if _, err := tx.Exec(ctx, `SELECT u.id FROM users u JOIN access_assignments a ON a.user_id=u.id
 WHERE u.state='active' AND a.role=ANY($1::text[]) ORDER BY u.id,a.id FOR SHARE OF u,a`, authz.StructuralOwnerPresets()); err != nil {
				return ErrUnavailable
			}
			owners, err := auth.CountActiveOwners(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			if owners <= 1 {
				return ErrConflict
			}
		}
		if action == replaceAssignments {
			prior, err := secrettarget.ReadNameProtection(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			if err := service.reconcileAssignments(ctx, tx, actorID, subjectID, current.Assignments, request.Assignments, now); err != nil {
				return err
			}
			result, err = ReadAssignments(ctx, tx, subjectUserID)
			if err != nil {
				return err
			}
			if current.Version == result.Version {
				return nil
			}
			// Recheck once against the complete set, never an intermediate edit.
			if err := publishAssignments(ctx, tx, prior, actorID, subjectID, now); err != nil {
				return err
			}
			if err := apitoken.RevokeDisallowedMintedTokensInTx(ctx, tx, actorID, subjectID, now); err != nil {
				return ErrUnavailable
			}
		} else {
			entry, err := service.apply(ctx, tx, actorID, subjectID, subjectState, action, now)
			if err != nil {
				return err
			}
			if err := service.appender.Append(ctx, tx, entry); err != nil {
				return fmt.Errorf("%w: append lifecycle audit: %w", ErrUnavailable, err)
			}
		}
		if agent {
			if err := auth.RecordAgentResource(ctx, tx, subjectID.String()); err != nil {
				return fmt.Errorf("%w: link lifecycle mutation to the credential use: %w", ErrUnavailable, err)
			}
		}
		return nil
	})
	if err == nil || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) {
		if err != nil {
			return AssignmentProjection{}, err
		}
		return result, nil
	}
	return AssignmentProjection{}, fmt.Errorf("%w: lifecycle transaction: %w", ErrUnavailable, err)
}

// Recheck freshness and credential expiry after waiting for authority and subject locks.
func confirmAccess(ctx context.Context, tx pgx.Tx, session auth.Session, actorID, sessionID uuid.UUID) (time.Time, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	if session.AgentGrant != nil {
		err = auth.RequireAgentGrant(ctx, tx, session, authz.AccessMutate, true)
	} else {
		err = auth.RequireFreshGeneralSession(ctx, tx, actorID, sessionID, now)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return time.Time{}, ErrForbidden
	}
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	return now, nil
}

func (service *Service) apply(ctx context.Context, tx pgx.Tx, actorID, subjectID uuid.UUID, state string, action string, now time.Time) (audit.Entry, error) {
	switch action {
	case Disable:
		if state != "active" {
			return nil, ErrConflict
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET state='disabled',disabled_at=$2 WHERE id=$1`, subjectID, now); err != nil {
			return nil, mapWriteError(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=$2 WHERE user_id=$1 AND revoked_at IS NULL`, subjectID, now); err != nil {
			return nil, ErrUnavailable
		}
		// Disable is containment: like the sessions, the user's API tokens end
		// here and Reinstate does not restore them.
		if err := apitoken.RevokeMintedTokensInTx(ctx, tx, actorID, subjectID, "", now); err != nil {
			return nil, ErrUnavailable
		}
		return audit.NewUserDisabled(actorID.String(), subjectID.String())
	case Reinstate:
		if state != "disabled" {
			return nil, ErrConflict
		}
		var retainedAuthority bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_email_identities WHERE user_id=$1 AND state='active') OR EXISTS(SELECT 1 FROM oidc_identities WHERE user_id=$1 AND state='active')`, subjectID).Scan(&retainedAuthority); err != nil {
			return nil, ErrUnavailable
		}
		if !retainedAuthority {
			pending, err := hasPendingEmail(ctx, tx, subjectID)
			if err != nil {
				return nil, ErrUnavailable
			}
			if !pending {
				return nil, ErrConflict
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET state='active',disabled_at=NULL WHERE id=$1 AND removed_at IS NULL`, subjectID); err != nil {
			return nil, mapWriteError(err)
		}
		return audit.NewUserReinstated(actorID.String(), subjectID.String())
	case Remove:
		if state != "active" {
			return nil, ErrConflict
		}
		// The tombstone (removed_at) is terminal: Reinstate, SCIM, just-in-time
		// admission and manual assignment all refuse it.
		if _, err := tx.Exec(ctx, `DELETE FROM access_assignments WHERE user_id=$1`, subjectID); err != nil {
			return nil, mapWriteError(err)
		}
		if err := secrettarget.PublishAccessChange(ctx, tx); err != nil {
			return nil, ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET state='disabled',disabled_at=$2,removed_at=$2 WHERE id=$1`, subjectID, now); err != nil {
			return nil, mapWriteError(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oidc_email_preassignments WHERE user_id=$1`, subjectID); err != nil {
			return nil, ErrUnavailable
		}
		for _, statement := range []string{
			`UPDATE sessions SET revoked_at=$2 WHERE user_id=$1 AND revoked_at IS NULL`,
			`UPDATE user_email_identities SET state='disabled',disabled_at=$2 WHERE user_id=$1 AND state='active'`,
		} {
			if _, err := tx.Exec(ctx, statement, subjectID, now); err != nil {
				return nil, ErrUnavailable
			}
		}
		if err := apitoken.RevokeMintedTokensInTx(ctx, tx, actorID, subjectID, "", now); err != nil {
			return nil, ErrUnavailable
		}
		return audit.NewUserRemoved(actorID.String(), subjectID.String())
	default:
		return nil, ErrInvalidInput
	}
}

// authorized is the structural Owner/Admin subject ceiling, also used by
// read-only presentation metadata. The writer separately requires the live actor
// Principal's access.mutate capability before consulting this role policy.
func authorized(actorRole, subjectRole authz.Role, self bool, action string, requestedRole authz.Role) bool {
	if self {
		return false
	}
	if actorRole == authz.Owner {
		return action != replaceAssignments || authz.ValidRole(requestedRole) || requestedRole == authz.Custom
	}
	if actorRole != authz.Admin || subjectRole == authz.Owner {
		return false
	}
	return action != replaceAssignments || requestedRole == authz.Admin || requestedRole == authz.Operator || requestedRole == authz.Auditor || requestedRole == authz.Custom
}

func canonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, ErrInvalidInput)
}
