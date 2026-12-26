package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/emailaddress"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// maxPreassignSubjectBytes bounds the provider subject an Owner may name. It
// is the OpenID Connect Core limit on a subject identifier.
const maxPreassignSubjectBytes = 255

// RoleSourceLocal marks a role an Owner set explicitly through Access.
const RoleSourceLocal = "local"

// PreassignRequest names a person by exact provider subject or email and
// gives them exactly one of a preset role or an existing custom role.
type PreassignRequest struct {
	Subject      string
	Email        string
	Scope        Scope
	Role         authz.Role
	CustomRoleID string
}

// PreassignResult identifies the local user bound to the subject. Created is
// false when an identical live local assignment already existed.
type PreassignResult struct {
	UserID       string
	Role         authz.Role
	CustomRoleID string
	Created      bool
}

// ValidPreassignRequest requires one selector and one non-Owner role.
func ValidPreassignRequest(request PreassignRequest) bool {
	if (request.Subject == "") == (request.Email == "") {
		return false
	}
	if request.Email != "" {
		if _, err := emailaddress.Canonical(request.Email); err != nil {
			return false
		}
	} else {
		subject := request.Subject
		if len(subject) > maxPreassignSubjectBytes || !utf8.ValidString(subject) {
			return false
		}
		for _, r := range subject {
			if r < 0x20 || r == 0x7f {
				return false
			}
		}
	}
	choice := RoleChoice{Role: request.Role, CustomRoleID: request.CustomRoleID, Scope: request.Scope}
	return request.Role != authz.Owner && choice.validate() == nil
}

// SetEmailAssignmentCustody attaches the instance cipher at composition time.
func (service *Service) SetEmailAssignmentCustody(cipher *brewcrypto.TxCipherFactory) {
	service.emailAssignments = cipher
}

// Preassign lets an elevated structural Owner assign an ordinary user Admin,
// Operator, Auditor or a custom role within their grants, and an elevated Admin
// assign Operator, Auditor or a custom role within their own grants, in the
// active identity-provider namespace. A subject binds immediately; an email
// remains pending until verified sign-in. Neither mints a session or sends mail.
// An agent credential an Owner issued carries that Owner's authority here
// (owner ruling 2026-12-10, #3336): the grant is rechecked in the transaction,
// there is no browser step-up, and the new user and its audit fact are linked
// to the credential use.
func (service *Service) Preassign(ctx context.Context, session auth.Session, request PreassignRequest) (PreassignResult, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil || !ValidPreassignRequest(request) {
		return PreassignResult{}, ErrInvalidInput
	}
	actorID, sessionID, _, ok := validateSessionActor(session)
	if !ok {
		return PreassignResult{}, ErrInvalidInput
	}
	var result PreassignResult
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var err error
		result, err = service.preassign(ctx, tx, session, actorID, sessionID, request)
		return err
	})
	if err == nil || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) {
		return result, err
	}
	return PreassignResult{}, fmt.Errorf("%w: preassignment transaction: %w", ErrUnavailable, err)
}

func (service *Service) preassign(ctx context.Context, tx pgx.Tx, session auth.Session, actorID, sessionID uuid.UUID, request PreassignRequest) (PreassignResult, error) {
	groups, err := request.Scope.groups()
	if err != nil {
		return PreassignResult{}, err
	}
	if groups != nil {
		if request.CustomRoleID == "" && !allowsGroupScope(request.Role) {
			return PreassignResult{}, ErrConflict
		}
		if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
			return PreassignResult{}, ErrUnavailable
		}
	}
	// The outer authority lock, then the active connection, as sign-in
	// takes the connection before any identity or user row.
	if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
		return PreassignResult{}, ErrUnavailable
	}
	var connectionID uuid.UUID
	var issuer string
	if err := tx.QueryRow(ctx, `SELECT id, issuer FROM oidc_connections WHERE state='active' FOR SHARE`).Scan(&connectionID, &issuer); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PreassignResult{}, ErrConflict
		}
		return PreassignResult{}, ErrUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return PreassignResult{}, ErrUnavailable
	}
	agent := session.AgentGrant != nil
	principal, err := resolveAccessPrincipal(ctx, tx, session, actorID, sessionID, now)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return PreassignResult{}, ErrForbidden
	} else if err != nil {
		return PreassignResult{}, ErrUnavailable
	}
	// Owner assigns Admin, Operator, Auditor or a custom role within their
	// grants; Admin assigns Operator, Auditor or a custom role within their grants.
	actorRole, actorCaps, err := requireGlobalAccessMutate(ctx, tx, session, principal)
	if err != nil {
		return PreassignResult{}, err
	}
	if request.CustomRoleID == "" {
		if !authorized(actorRole, "", false, replaceAssignments, request.Role) {
			return PreassignResult{}, ErrForbidden
		}
	} else if !authorized(actorRole, "", false, replaceAssignments, authz.Custom) {
		return PreassignResult{}, ErrForbidden
	}
	// Do not ask for a fresh proof for a role the caller cannot assign.
	var customRoleID uuid.UUID
	if request.CustomRoleID != "" {
		customRoleID, err = lockAssignableCustomRole(ctx, tx, actorCaps, request.CustomRoleID)
		if err != nil {
			return PreassignResult{}, err
		}
	}
	now, err = confirmAccess(ctx, tx, session, actorID, sessionID)
	if err != nil {
		return PreassignResult{}, err
	}
	if request.Subject != "" {
		var reserved bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM oidc_emergency_selectors WHERE connection_id=$1 AND subject=$2)`, connectionID, request.Subject).Scan(&reserved); err != nil {
			return PreassignResult{}, ErrUnavailable
		}
		if reserved {
			return PreassignResult{}, ErrConflict
		}
	}
	var existing uuid.UUID
	var found bool
	var emailIndex [32]byte
	var address []byte
	if request.Email != "" {
		canonical, err := emailaddress.Canonical(request.Email)
		if err != nil {
			return PreassignResult{}, ErrInvalidInput
		}
		address = []byte(canonical)
		defer clear(address)
		emailIndex, err = service.emailAssignments.EmailAssignmentIndexInTx(ctx, tx, address)
		if err != nil {
			return PreassignResult{}, ErrUnavailable
		}
		existing, found, err = lockPendingEmail(ctx, tx, connectionID, issuer, emailIndex[:])
		if err != nil {
			return PreassignResult{}, err
		}
	} else {
		existing, found, err = lockExistingBinding(ctx, tx, connectionID, issuer, request.Subject)
		if err != nil {
			return PreassignResult{}, err
		}
	}
	if found {
		projection, err := ReadAssignments(ctx, tx, existing.String())
		if err != nil {
			return PreassignResult{}, err
		}
		if len(projection.Assignments) != 1 {
			return PreassignResult{}, ErrConflict
		}
		a := projection.Assignments[0]
		previous, err := a.Scope.groups()
		if err != nil {
			return PreassignResult{}, ErrUnavailable
		}
		if a.Source != nil && *a.Source == RoleSourceLocal && a.Role == request.Role && a.CustomRoleID == request.CustomRoleID && (groups == nil) == (previous == nil) && slices.Equal(previous, groups) {
			return PreassignResult{UserID: existing.String(), Role: request.Role, CustomRoleID: request.CustomRoleID}, nil
		}
		return PreassignResult{}, ErrConflict
	}
	storedRole, roleArg := request.Role, any(nil)
	if customRoleID != uuid.Nil {
		storedRole, roleArg = authz.Custom, customRoleID
	}
	userID := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO users (id) VALUES ($1)`, userID); err != nil {
		return PreassignResult{}, mapWriteError(err)
	}
	var identityID uuid.UUID
	if request.Email != "" {
		sealed, err := service.emailAssignments.SealAssignmentEmailInTx(ctx, tx, userID.String(), address)
		if err != nil {
			return PreassignResult{}, ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO oidc_email_preassignments (user_id,connection_id,issuer,email_blind_index,nonce,ciphertext,tag) VALUES ($1,$2,$3,$4,$5,$6,$7)`, userID, connectionID, issuer, emailIndex[:], sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
			return PreassignResult{}, mapWriteError(err)
		}
	} else if err := tx.QueryRow(ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id) VALUES ($1,$2,$3,$4) RETURNING id`, connectionID, issuer, request.Subject, userID).Scan(&identityID); err != nil {
		return PreassignResult{}, mapWriteError(err)
	}
	event, err := audit.AppendRoleAssignment(ctx, tx, service.appender, audit.RoleAssignment{Actor: actorID, User: userID, Connection: connectionID, Identity: identityID, Source: "explicit", Role: storedRole, CustomRole: customRoleID})
	if err != nil {
		return PreassignResult{}, fmt.Errorf("%w: append role assignment: %w", ErrUnavailable, err)
	}
	var assignmentID string
	if err := tx.QueryRow(ctx, `INSERT INTO access_assignments(user_id,role,custom_role_id,role_source,current_role_event_id,limited) VALUES($1,$2,$3,'local',$4,false) RETURNING id::text`, userID, storedRole, roleArg, event).Scan(&assignmentID); err != nil {
		return PreassignResult{}, mapWriteError(err)
	}
	if groups != nil {
		prior, err := secrettarget.ReadNameProtection(ctx, tx)
		if err != nil {
			return PreassignResult{}, ErrUnavailable
		}
		if err := service.writeScope(ctx, tx, assignmentID, actorID, userID, groups, now); err != nil {
			return PreassignResult{}, err
		}
		if err := publishAssignments(ctx, tx, prior, actorID, userID, now); err != nil {
			return PreassignResult{}, err
		}
	}
	entry, err := audit.NewUserPreassigned(actorID.String(), userID.String(), string(request.Role), request.CustomRoleID)
	if err != nil {
		return PreassignResult{}, ErrInvalidInput
	}
	if err := service.appender.Append(ctx, tx, entry); err != nil {
		return PreassignResult{}, fmt.Errorf("%w: append preassignment audit: %w", ErrUnavailable, err)
	}
	if agent {
		if err := auth.RecordAgentResource(ctx, tx, userID.String()); err != nil {
			return PreassignResult{}, fmt.Errorf("%w: link preassignment to the credential use: %w", ErrUnavailable, err)
		}
	}
	return PreassignResult{UserID: userID.String(), Role: request.Role, CustomRoleID: request.CustomRoleID, Created: true}, nil
}

func validateSessionActor(session auth.Session) (uuid.UUID, uuid.UUID, bool, bool) {
	if session.ReadGrant != nil {
		return uuid.Nil, uuid.Nil, false, false
	}
	actorID, actorErr := canonicalUUID(session.UserID)
	if actorErr != nil {
		return uuid.Nil, uuid.Nil, false, false
	}
	if session.AgentGrant != nil {
		if session.ID != "" || session.Scope != "" {
			return uuid.Nil, uuid.Nil, false, false
		}
		return actorID, uuid.Nil, true, true
	}
	sessionID, sessionErr := canonicalUUID(session.ID)
	if session.Scope != authz.GeneralSession || sessionErr != nil {
		return uuid.Nil, uuid.Nil, false, false
	}
	return actorID, sessionID, false, true
}

// resolveAccessPrincipal resolves the acting principal. A browser session locks
// its user and session. An agent credential use rechecks the live, Owner-issued
// grant for access.mutate and holds the credential and its issuer through
// commit, then resolves the issuer's current authority under the same share
// lock; it has no browser session to make fresh.
func resolveAccessPrincipal(ctx context.Context, tx pgx.Tx, session auth.Session, actorID, sessionID uuid.UUID, now time.Time) (auth.Principal, error) {
	if session.AgentGrant == nil {
		return auth.ResolveSessionPrincipal(ctx, tx, actorID, sessionID, now, auth.LockUpdate)
	}
	if err := auth.RequireAgentGrant(ctx, tx, session, authz.AccessMutate, true); err != nil {
		return auth.Principal{}, err
	}
	return auth.ResolveActiveUserPrincipal(ctx, tx, actorID, auth.LockShare)
}

// requireGlobalAccessMutate checks access.mutate globally via Decide and
// returns the qualifying assignment's role and capabilities.
func requireGlobalAccessMutate(ctx context.Context, tx pgx.Tx, session auth.Session, principal auth.Principal) (authz.Role, authz.CapabilitySet, error) {
	decision, err := auth.Decide(ctx, tx, auth.Actor{
		Principal: principal,
		TokenUse:  session.AgentUseID(),
	}, auth.OperationFor("access.mutate", authz.AccessMutate))
	if err != nil {
		return "", authz.CapabilitySet{}, ErrUnavailable
	}
	if decision.Result != auth.Permit {
		return "", authz.CapabilitySet{}, ErrForbidden
	}
	for _, preset := range authz.AdministrativePresets() {
		for _, assignment := range principal.Assignments {
			if assignment.Role == preset && assignment.Capabilities.Has(authz.AccessMutate) && slices.Contains(decision.Qualified, assignment.ID) {
				return assignment.Role, assignment.Capabilities, nil
			}
		}
	}
	return "", authz.CapabilitySet{}, ErrForbidden
}

// RecheckCustomPreassignment checks a still-pending custom assignment against
// the active assigner's delegation ceiling, without requiring a new session.
func RecheckCustomPreassignment(ctx context.Context, tx pgx.Tx, actor, role uuid.UUID) error {
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, actor, auth.LockShare)
	if err != nil {
		return ErrForbidden
	}
	actorRole, actorCaps, err := requireGlobalAccessMutate(ctx, tx, auth.Session{}, principal)
	if err != nil || !authorized(actorRole, "", false, replaceAssignments, authz.Custom) {
		return ErrForbidden
	}
	_, err = lockAssignableCustomRole(ctx, tx, actorCaps, role.String())
	return err
}

// lockAssignableCustomRole share-locks a live custom role and applies the
// ceiling: every capability the role grants must be one the acting Owner or
// Admin itself holds.
// A missing or retired role is refused as invalid input.
func lockAssignableCustomRole(ctx context.Context, tx pgx.Tx, actorCaps authz.CapabilitySet, value string) (uuid.UUID, error) {
	roleID, err := canonicalUUID(value)
	if err != nil {
		return uuid.Nil, ErrInvalidInput
	}
	var live uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM custom_roles WHERE id=$1 AND retired_at IS NULL FOR SHARE`, roleID).Scan(&live); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, ErrInvalidInput
		}
		return uuid.Nil, ErrUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT capability FROM custom_role_capabilities WHERE role_id=$1`, roleID)
	if err != nil {
		return uuid.Nil, ErrUnavailable
	}
	stored, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return uuid.Nil, ErrUnavailable
	}
	if !WithinCeiling(actorCaps, stored) {
		return uuid.Nil, ErrForbidden
	}
	return roleID, nil
}

// WithinCeiling reports whether stored is non-empty, every stored capability
// is grantable and already held by the assigner, and every read prerequisite in
// authz.CheckImplications is satisfied. An existing principal drops unsupported
// or incomplete rows when resolving authority, but a new assignment must not
// accept a definition it cannot verify in full. The role picker applies the
// same rule.
func WithinCeiling(held authz.CapabilitySet, stored []string) bool {
	if len(stored) == 0 {
		return false
	}
	grantable := authz.Grantable().Values()
	assignable := make(map[string]authz.Capability, len(grantable))
	for _, capability := range grantable {
		if held.Has(capability) {
			assignable[string(capability)] = capability
		}
	}
	resolved := make([]authz.Capability, 0, len(stored))
	for _, value := range stored {
		capability, ok := assignable[value]
		if !ok {
			return false
		}
		resolved = append(resolved, capability)
	}
	return authz.CheckImplications(resolved) == nil
}

// lockExistingBinding locks any identity ever bound to the subject, in any
// state, and its user. A live, locally managed binding is returned for the
// caller to compare; a disabled, removed or SCIM-managed one is a conflict.
func lockExistingBinding(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, issuer, subject string) (uuid.UUID, bool, error) {
	var id uuid.UUID
	var active bool
	err := tx.QueryRow(ctx, `SELECT i.user_id,i.state='active' AND u.state='active' AND u.removed_at IS NULL FROM oidc_identities i JOIN users u ON u.id=i.user_id WHERE i.connection_id=$1 AND i.issuer=$2 AND i.subject=$3 FOR UPDATE OF i,u`, connectionID, issuer, subject).Scan(&id, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, ErrUnavailable
	}
	return checkLocalBinding(ctx, tx, id, active)
}

func checkLocalBinding(ctx context.Context, tx pgx.Tx, id uuid.UUID, active bool) (uuid.UUID, bool, error) {
	var managed bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scim_identities WHERE user_id=$1)`, id).Scan(&managed); err != nil {
		return uuid.Nil, false, ErrUnavailable
	}
	if !active || managed {
		return uuid.Nil, true, ErrConflict
	}
	return id, true, nil
}

// ProtectedEmergencyConstraint is the database refusal for any ordinary write
// to the reserved emergency Owner or its identity.
const protectedEmergencyConstraint = "oidc_emergency_identity_protected"

// mapWriteError turns the database's protected-emergency refusal and a
// duplicate binding into a conflict. Any other failure is unavailable.
func mapWriteError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.ConstraintName == protectedEmergencyConstraint || pgErr.Code == "23505") {
		return ErrConflict
	}
	return ErrUnavailable
}
