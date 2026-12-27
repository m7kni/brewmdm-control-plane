// Package customrole manages custom role definitions for Owners and Admins.
// It does not assign roles or change how their authority is resolved.
package customrole

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

var (
	ErrForbidden   = errors.New("custom role definition is forbidden")
	ErrNotFound    = errors.New("custom role not found")
	ErrInvalidName = errors.New("custom role name is invalid")
	ErrInvalidSet  = errors.New("custom role capability set is invalid")
	ErrNameInUse   = errors.New("custom role name is in use")
	ErrRevision    = errors.New("custom role revision is not current")
	ErrRetired     = errors.New("custom role is retired")
	ErrInUse       = errors.New("custom role has an authority-bearing reference")
	ErrLimit       = errors.New("custom role limit is reached")
	ErrUnavailable = errors.New("custom role definition is unavailable")
)

// Definition is the requested name and complete capability set.
type Definition struct {
	Name         string
	Capabilities []string
}

// Version identifies the role and its committed revision. A no-op returns
// the existing version without writing a row or audit event.
type Version struct {
	ID       uuid.UUID `json:"id"`
	Revision int64     `json:"revision"`
}

// Service writes custom role definitions over the application pool.
type Service struct {
	pool     *pgxpool.Pool
	appender audit.Appender
}

// NewService constructs the role-definition service.
func NewService(pool *pgxpool.Pool, appender audit.Appender) *Service {
	return &Service{pool: pool, appender: appender}
}

// EnsureResult describes the outcome of ensuring an exact named custom role
// inside an existing transaction.
type EnsureResult struct {
	Version Version
	Created bool
}

// EnsureInTx finds a live custom role with the exact normalised name and
// capability set, or creates it at revision 1 inside tx. A live role sharing
// the case-folded name with a different name or capability set returns
// ErrNameInUse; a full catalogue returns ErrLimit. The caller holds
// auth.AcquireOwnerInvariantLock and has already authorised the actor.
func EnsureInTx(ctx context.Context, tx pgx.Tx, appender audit.Appender, session auth.Session, actor uuid.UUID, now time.Time, definition Definition) (EnsureResult, error) {
	if tx == nil || appender == nil || actor == uuid.Nil || now.IsZero() {
		return EnsureResult{}, ErrUnavailable
	}
	name, set, err := parseDefinition(definition)
	if err != nil {
		return EnsureResult{}, err
	}
	var existingID uuid.UUID
	var existingName string
	var existingRevision int64
	var existingCaps []string
	lookupErr := tx.QueryRow(ctx, `SELECT id, name, revision, ARRAY(SELECT capability FROM custom_role_capabilities WHERE role_id = custom_roles.id ORDER BY capability)
FROM custom_roles
WHERE retired_at IS NULL AND name_fold = pg_catalog.casefold($1 COLLATE pg_catalog.pg_c_utf8)
FOR SHARE`, name).Scan(&existingID, &existingName, &existingRevision, &existingCaps)
	switch {
	case lookupErr == nil:
		if existingName == name && slices.Equal(existingCaps, capabilityNames(set)) {
			return EnsureResult{Version: Version{ID: existingID, Revision: existingRevision}, Created: false}, nil
		}
		return EnsureResult{}, ErrNameInUse
	case !errors.Is(lookupErr, pgx.ErrNoRows):
		return EnsureResult{}, closed(lookupErr)
	}
	var live int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM custom_roles WHERE retired_at IS NULL`).Scan(&live); err != nil {
		return EnsureResult{}, closed(err)
	}
	if accesscontrol.ValidateBoundV1("liveCustomRolesMaximum", live+1) != nil {
		return EnsureResult{}, ErrLimit
	}
	id := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
VALUES ($1,$2,1,$3,$4,$3,$4)`, id, name, actor, now); err != nil {
		return EnsureResult{}, closed(err)
	}
	if err := insertCapabilities(ctx, tx, id, set); err != nil {
		return EnsureResult{}, closed(err)
	}
	revision, err := currentRevision(ctx, tx, id)
	if err != nil {
		return EnsureResult{}, closed(err)
	}
	if revision != 1 {
		return EnsureResult{}, ErrUnavailable
	}
	entry, err := audit.NewCustomRoleCreated(actor, id, set)
	if err != nil {
		return EnsureResult{}, closed(err)
	}
	if err := appender.Append(ctx, tx, entry); err != nil {
		return EnsureResult{}, fmt.Errorf("%w: append role audit: %w", ErrUnavailable, err)
	}
	if session.AgentGrant != nil {
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return EnsureResult{}, fmt.Errorf("%w: link role to credential use: %w", ErrUnavailable, err)
		}
	}
	return EnsureResult{Version: Version{ID: id, Revision: revision}, Created: true}, nil
}

// Create defines an unassigned role at revision one.
func (s *Service) Create(ctx context.Context, session auth.Session, definition Definition) (Version, error) {
	name, set, err := parseDefinition(definition)
	if err != nil {
		return Version{}, err
	}
	id := uuid.New()
	return s.write(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, authorize authorizer) (Version, error) {
		var live int64
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM custom_roles WHERE retired_at IS NULL`).Scan(&live); err != nil {
			return Version{}, err
		}
		if accesscontrol.ValidateBoundV1("liveCustomRolesMaximum", live+1) != nil {
			return Version{}, ErrLimit
		}
		now, err := authorize()
		if err != nil {
			return Version{}, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
VALUES ($1,$2,1,$3,$4,$3,$4)`, id, name, actor, now); err != nil {
			return Version{}, err
		}
		if err := insertCapabilities(ctx, tx, id, set); err != nil {
			return Version{}, err
		}
		revision, err := currentRevision(ctx, tx, id)
		if err != nil {
			return Version{}, err
		}
		if revision != 1 {
			return Version{}, ErrUnavailable
		}
		entry, err := audit.NewCustomRoleCreated(actor, id, set)
		return s.record(ctx, tx, session, Version{id, revision}, entry, err)
	})
}

// Revise replaces a live role at the expected revision. A role that can still
// confer authority can be renamed, but its capability rows cannot change.
func (s *Service) Revise(ctx context.Context, session auth.Session, id uuid.UUID, expected int64, definition Definition) (Version, error) {
	name, set, err := parseDefinition(definition)
	if err != nil {
		return Version{}, err
	}
	return s.write(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, authorize authorizer) (Version, error) {
		storedName, now, err := lockLiveRole(ctx, tx, id, expected, authorize)
		if err != nil {
			return Version{}, err
		}
		var stored []string
		if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT capability FROM custom_role_capabilities WHERE role_id=$1)`, id).Scan(&stored); err != nil {
			return Version{}, err
		}
		held := authz.CustomRoleSet(stored).Values()
		added, removed := difference(set, held), difference(held, set)
		if len(added) == 0 && len(removed) == 0 {
			if name == storedName {
				return Version{id, expected}, nil
			}
		} else if err := requireUnreferenced(ctx, tx, id); err != nil {
			return Version{}, err
		}
		// Advance the parent before changing capability rows. The existing
		// derivation trigger recognises a version already written by this tx.
		if _, err := tx.Exec(ctx, `UPDATE custom_roles SET name=$2, revision=revision+1, updated_by_user_id=$3, updated_at=$4 WHERE id=$1`, id, name, actor, now); err != nil {
			return Version{}, err
		}
		if len(removed) != 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM custom_role_capabilities WHERE role_id=$1 AND capability=ANY($2::text[])`, id, capabilityNames(removed)); err != nil {
				return Version{}, err
			}
		}
		if err := insertCapabilities(ctx, tx, id, added); err != nil {
			return Version{}, err
		}
		revision, err := currentRevision(ctx, tx, id)
		if err != nil {
			return Version{}, err
		}
		entry, err := audit.NewCustomRoleUpdated(actor, id, revision, added, removed)
		return s.record(ctx, tx, session, Version{id, revision}, entry, err)
	})
}

// Retire ends an unreferenced live role at the expected revision, without
// changing its stored capabilities or disturbing historical references.
func (s *Service) Retire(ctx context.Context, session auth.Session, id uuid.UUID, expected int64) (Version, error) {
	return s.write(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, authorize authorizer) (Version, error) {
		_, now, err := lockLiveRole(ctx, tx, id, expected, authorize)
		if err != nil {
			return Version{}, err
		}
		if err := requireUnreferenced(ctx, tx, id); err != nil {
			return Version{}, err
		}
		var revision int64
		if err := tx.QueryRow(ctx, `UPDATE custom_roles SET retired_at=$2, retired_by_user_id=$3, revision=revision+1, updated_by_user_id=$3, updated_at=$2 WHERE id=$1 RETURNING revision`, id, now, actor).Scan(&revision); err != nil {
			return Version{}, err
		}
		entry, err := audit.NewCustomRoleRetired(actor, id, revision)
		return s.record(ctx, tx, session, Version{id, revision}, entry, err)
	})
}

type authorizer func() (time.Time, error)

func (s *Service) write(ctx context.Context, session auth.Session, operation func(context.Context, pgx.Tx, uuid.UUID, authorizer) (Version, error)) (Version, error) {
	if s == nil || s.pool == nil || s.appender == nil || ctx == nil {
		return Version{}, ErrUnavailable
	}
	actor, sessionID, agent, ok := actorIDs(ctx, session)
	if !ok {
		return Version{}, ErrForbidden
	}
	var version Version
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// Preassignment, reinstatement and SCIM reactivation use the same lock.
		// Take it before actor and session, then let the write lock the role.
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return err
		}
		authorize := func() (time.Time, error) {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return time.Time{}, err
			}
			if agent {
				if err := auth.RequireAgentGrant(ctx, tx, session, "", true); err != nil {
					return time.Time{}, ErrForbidden
				}
				return now, nil
			}
			if err := auth.RequireFleetAdministrativeCapability(ctx, tx, actor, sessionID, now, true, authz.AccessMutate); err != nil {
				return time.Time{}, ErrForbidden
			}
			return now, nil
		}
		// Decide before disclosing anything about the target. The operations
		// check again after any role lock wait, using the database clock.
		if _, err := authorize(); err != nil {
			return err
		}
		var err error
		version, err = operation(ctx, tx, actor, authorize)
		return err
	})
	if err != nil {
		return Version{}, closed(err)
	}
	return version, nil
}

func (s *Service) record(ctx context.Context, tx pgx.Tx, session auth.Session, version Version, entry audit.Entry, err error) (Version, error) {
	if err != nil {
		return Version{}, err
	}
	if err := s.appender.Append(ctx, tx, entry); err != nil {
		return Version{}, fmt.Errorf("%w: append role audit: %w", ErrUnavailable, err)
	}
	if session.AgentGrant != nil {
		if err := auth.RecordAgentResource(ctx, tx, version.ID.String()); err != nil {
			return Version{}, fmt.Errorf("%w: link role to credential use: %w", ErrUnavailable, err)
		}
	}
	return version, nil
}

func lockLiveRole(ctx context.Context, tx pgx.Tx, id uuid.UUID, expected int64, authorize authorizer) (string, time.Time, error) {
	var name string
	var revision int64
	var retired bool
	lookupErr := tx.QueryRow(ctx, `SELECT name, revision, retired_at IS NOT NULL FROM custom_roles WHERE id=$1 FOR NO KEY UPDATE`, id).Scan(&name, &revision, &retired)
	if lookupErr != nil && !errors.Is(lookupErr, pgx.ErrNoRows) {
		return "", time.Time{}, lookupErr
	}
	// A role-row wait can outlast this session's proof. Check database time
	// again before using or reporting anything about the role.
	now, err := authorize()
	if err != nil {
		return "", time.Time{}, err
	}
	switch {
	case errors.Is(lookupErr, pgx.ErrNoRows):
		return "", time.Time{}, ErrNotFound
	case retired:
		return "", time.Time{}, ErrRetired
	case revision != expected:
		return "", time.Time{}, ErrRevision
	default:
		return name, now, nil
	}
}

// Read references in a later statement than the role lock, not from the
// snapshot that may have preceded its wait. Do not take holder locks here:
// the shared advisory lock serialises authority-bearing reference producers.
func requireUnreferenced(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	var blocked bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM access_assignments WHERE custom_role_id=$1)
 OR EXISTS (SELECT FROM scim_group_role_mappings WHERE custom_role_id=$1)`, id).Scan(&blocked); err != nil {
		return err
	}
	if blocked {
		return ErrInUse
	}
	return nil
}

func currentRevision(ctx context.Context, tx pgx.Tx, id uuid.UUID) (int64, error) {
	var revision int64
	err := tx.QueryRow(ctx, `SELECT revision FROM custom_roles WHERE id=$1`, id).Scan(&revision)
	return revision, err
}

func capabilityNames(set []authz.Capability) []string {
	names := make([]string, 0, len(set))
	for _, capability := range set {
		names = append(names, string(capability))
	}
	return names
}

func insertCapabilities(ctx context.Context, tx pgx.Tx, id uuid.UUID, added []authz.Capability) error {
	if len(added) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) SELECT $1::uuid, unnest($2::text[])`, id, capabilityNames(added))
	return err
}

func parseDefinition(definition Definition) (string, []authz.Capability, error) {
	name, ok := NormaliseName(definition.Name)
	if !ok {
		return "", nil, ErrInvalidName
	}
	if len(definition.Capabilities) == 0 {
		return "", nil, ErrInvalidSet
	}
	set := authz.CustomRoleSet(definition.Capabilities).Values()
	// Each requested capability must be grantable and appear exactly once.
	if len(set) != len(definition.Capabilities) || authz.CheckImplications(set) != nil {
		return "", nil, ErrInvalidSet
	}
	return name, set, nil
}

func difference(set, other []authz.Capability) []authz.Capability {
	var result []authz.Capability
	for _, capability := range set {
		if !slices.Contains(other, capability) {
			result = append(result, capability)
		}
	}
	return result
}

func closed(err error) error {
	for _, refusal := range []error{ErrForbidden, ErrNotFound, ErrRevision, ErrRetired, ErrInUse, ErrLimit, ErrUnavailable} {
		if errors.Is(err, refusal) {
			return err
		}
	}
	var refusal *pgconn.PgError
	if errors.As(err, &refusal) {
		switch refusal.ConstraintName {
		case "custom_roles_live_name_idx":
			return ErrNameInUse
		case "custom_roles_reserved_name_check", "custom_roles_name_check":
			return ErrInvalidName
		}
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

func actorIDs(ctx context.Context, session auth.Session) (uuid.UUID, uuid.UUID, bool, bool) {
	if session.ReadGrant != nil {
		return uuid.Nil, uuid.Nil, false, false
	}
	actor, actorOK := canonicalUUID(session.UserID)
	if session.AgentGrant != nil {
		if session.ID != "" || session.Scope != "" {
			return uuid.Nil, uuid.Nil, false, false
		}
		return actor, uuid.Nil, true, actorOK
	}
	if session.Scope != authz.GeneralSession {
		return uuid.Nil, uuid.Nil, false, false
	}
	if _, delegated := auth.AdmittedAgent(ctx); delegated {
		return uuid.Nil, uuid.Nil, false, false
	}
	sessionID, sessionOK := canonicalUUID(session.ID)
	return actor, sessionID, false, actorOK && sessionOK
}

func canonicalUUID(value string) (uuid.UUID, bool) { return canonicalid.Parse(value) }
