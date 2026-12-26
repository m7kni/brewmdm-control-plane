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
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalidInput = errors.New("access lifecycle input is invalid")
	ErrForbidden    = errors.New("access lifecycle action is forbidden")
	ErrConflict     = errors.New("access lifecycle state conflicts with the request")
	ErrUnavailable  = errors.New("access lifecycle service is unavailable")
)

type Action string

const (
	ChangeRole Action = "change-role"
	Disable    Action = "disable"
	Reinstate  Action = "reinstate"
	Remove     Action = "remove"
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

// SetNativeDisplayName permits an Owner to maintain a native account name, never a SCIM name.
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
		decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.Operation{
			Key:   "access.users.set-display-name",
			AnyOf: []auth.Requirement{{Presets: []authz.Role{authz.Owner}, PersonOnly: true}},
		})
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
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
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scim_identities WHERE user_id=$1)`, lockedSubjectID).Scan(&managed); err != nil {
			return ErrUnavailable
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

func (service *Service) Mutate(ctx context.Context, session auth.Session, subjectUserID string, action Action, requestedRole authz.Role) error {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil || !validAction(action, requestedRole) {
		return ErrInvalidInput
	}
	actorID, sessionID, agent, ok := validateSessionActor(session)
	subjectID, subjectErr := canonicalUUID(subjectUserID)
	if !ok || subjectErr != nil {
		return ErrInvalidInput
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// Share the credential lock before authority rows; post-wait reads must
		// observe the committed predecessor rather than a pre-lock snapshot.
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return ErrUnavailable
		}
		// Removal, disablement and a role change may revoke the subject's API
		// tokens. Lock them before any user row, in the token-then-user order
		// token use and apply revalidation take, so neither side can deadlock
		// the other.
		if action == Remove || action == Disable || action == ChangeRole {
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
		var subjectRole authz.Role
		var subjectState string
		var subjectRemoved bool
		if err := tx.QueryRow(ctx, `SELECT COALESCE(role,''),state,removed_at IS NOT NULL FROM users WHERE id=$1 FOR UPDATE`, subjectID).Scan(&subjectRole, &subjectState, &subjectRemoved); errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidInput
		} else if err != nil {
			return ErrUnavailable
		}
		actorRole, _, err := requireGlobalAccessMutate(ctx, tx, session, principal)
		if err != nil {
			return err
		}
		if !authorized(actorRole, subjectRole, actorID == subjectID, action, requestedRole) {
			return ErrForbidden
		}
		// Role changes, disable, reinstate and removal are role and credential
		// changes, so browser calls require step-up (#1550). An Owner's agent
		// credential skips browser step-up under the owner ruling.
		if !agent {
			if err := auth.RequireFreshGeneralSession(ctx, tx, actorID, sessionID, authorityNow); err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return ErrUnavailable
			}
		}
		// A removed user is a terminal tombstone: no reinstatement.
		if action == Reinstate && subjectRemoved {
			return ErrConflict
		}
		if (action == Disable || action == Remove || (action == ChangeRole && subjectRole == authz.Owner && requestedRole != authz.Owner)) && subjectRole == authz.Owner && subjectState == "active" {
			owners, err := auth.CountActiveOwners(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			if owners <= 1 {
				return ErrConflict
			}
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		entry, err := service.apply(ctx, tx, actorID, subjectID, subjectRole, subjectState, action, requestedRole, now)
		if err != nil {
			return err
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return fmt.Errorf("%w: append lifecycle audit: %w", ErrUnavailable, err)
		}
		if agent {
			if err := auth.RecordAgentResource(ctx, tx, subjectID.String()); err != nil {
				return fmt.Errorf("%w: link lifecycle mutation to the credential use: %w", ErrUnavailable, err)
			}
		}
		return nil
	})
	if err == nil || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) {
		return err
	}
	return fmt.Errorf("%w: lifecycle transaction: %w", ErrUnavailable, err)
}

// apply performs one lifecycle step. currentRole is empty for a user with no
// console role (a SCIM user with no mapped group), which a role change may fill.
func (service *Service) apply(ctx context.Context, tx pgx.Tx, actorID, subjectID uuid.UUID, currentRole authz.Role, state string, action Action, requestedRole authz.Role, now time.Time) (audit.Entry, error) {
	switch action {
	case ChangeRole:
		if state != "active" || currentRole == requestedRole {
			return nil, ErrConflict
		}
		if !canChangeRoleWhileEmailPending(requestedRole) {
			pending, err := hasPendingEmail(ctx, tx, subjectID)
			if err != nil {
				return nil, ErrUnavailable
			}
			if pending {
				return nil, ErrConflict
			}
		}
		// A preset replaces any custom role, so custom_role_id is cleared with
		// the role. The directory still manages the role of a user it provisions
		// in the active namespace (the next recompute replaces this one), except
		// an Owner's, which it can never change.
		event, source, err := service.roleEditEvidence(ctx, tx, actorID, subjectID, requestedRole, uuid.Nil, requestedRole != authz.Owner)
		if err != nil {
			return nil, err
		}
		result, err := tx.Exec(ctx, `UPDATE users SET role=$2,custom_role_id=NULL,role_source=$4,current_role_event_id=$5 WHERE id=$1 AND state='active' AND role IS NOT DISTINCT FROM NULLIF($3::text,'')`, subjectID, requestedRole, currentRole, source, event)
		if err != nil {
			return nil, mapWriteError(err)
		}
		if result.RowsAffected() != 1 {
			return nil, ErrConflict
		}
		if err := clearStaleUpgradePlanIfNoLimitedPeople(ctx, tx); err != nil {
			return nil, ErrUnavailable
		}
		if err := apitoken.RevokeDisallowedMintedTokensInTx(ctx, tx, actorID, subjectID, now); err != nil {
			return nil, ErrUnavailable
		}
		return audit.NewUserRoleChanged(actorID.String(), subjectID.String())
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
		if _, err := tx.Exec(ctx, `UPDATE users SET state='disabled',disabled_at=$2,removed_at=$2,current_role_event_id=NULL WHERE id=$1`, subjectID, now); err != nil {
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
// read-only presentation metadata. Mutate separately requires the live actor
// Principal's access.mutate capability before consulting this role policy.
func authorized(actorRole, subjectRole authz.Role, self bool, action Action, requestedRole authz.Role) bool {
	if self {
		return false
	}
	if actorRole == authz.Owner {
		return action != ChangeRole || authz.ValidRole(requestedRole)
	}
	if actorRole != authz.Admin || subjectRole == authz.Owner || subjectRole == authz.Admin {
		return false
	}
	return action != ChangeRole || requestedRole == authz.Operator || requestedRole == authz.Auditor
}

func validAction(action Action, role authz.Role) bool {
	if action == ChangeRole {
		return authz.ValidRole(role)
	}
	return (action == Disable || action == Reinstate || action == Remove) && role == ""
}

func canonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, ErrInvalidInput)
}
