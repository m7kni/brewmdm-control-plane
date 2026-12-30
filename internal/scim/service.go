// Package scim implements SCIM 2.0 provisioning of OIDC identities.
package scim

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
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
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type ProvisionedRole string

const (
	RoleAdmin    ProvisionedRole = "admin"
	RoleOperator ProvisionedRole = "operator"
	RoleAuditor  ProvisionedRole = "auditor"
)

type Actor struct {
	CredentialID string
	// Used only to attribute recent HTTP outcomes; writes still recheck CredentialID.
	ConnectionID uuid.UUID `json:"-"`
}

type User struct {
	ID          string  `json:"id"`
	ExternalID  string  `json:"externalId"`
	UserName    string  `json:"userName"`
	DisplayName *string `json:"displayName"`
	Active      bool    `json:"active"`
	Title       *string `json:"title"`
	Department  *string `json:"department"`
}

// UserAttributeChanges identifies which directory facts a partial update names.
// A named nil value clears the fact; an unmentioned fact keeps its locked value.
type UserAttributeChanges struct {
	Title      bool
	Department bool
}

type Group struct {
	ID          string   `json:"id"`
	DisplayName string   `json:"displayName"`
	Members     []string `json:"members"`
}

var (
	ErrInvalidRequest = errors.New("invalid SCIM request")
	ErrInvalidRole    = errors.New("SCIM role is not provisionable")
	ErrNotFound       = errors.New("SCIM resource is not found")
	ErrLastOwner      = errors.New("SCIM cannot manage an owner")
	ErrConflict       = errors.New("SCIM identity is reserved, removed or locally disabled")
	ErrForbidden      = errors.New("SCIM authority is unavailable")
	ErrUnavailable    = errors.New("SCIM service unavailable")
)

type Service struct {
	pool    *pgxpool.Pool
	random  io.Reader
	auditor audit.Appender
}

// NewService takes an optional audit appender for tests; the default writes
// the primary audit trail in the caller's transaction.
func NewService(pool *pgxpool.Pool, appenders ...audit.Appender) (*Service, error) {
	if pool == nil {
		return nil, ErrUnavailable
	}
	appender := audit.Appender(audit.NewPostgresAppender())
	if len(appenders) == 1 && appenders[0] != nil {
		appender = appenders[0]
	}
	return &Service{pool: pool, random: rand.Reader, auditor: appender}, nil
}

// appendPrimaryAudit writes one typed row to audit_events inside tx. A failed
// append fails the surrounding transaction.
func (service *Service) appendPrimaryAudit(ctx context.Context, tx pgx.Tx, entry audit.Entry, err error) error {
	if err != nil || service == nil || service.auditor == nil {
		return ErrUnavailable
	}
	if err := service.auditor.Append(ctx, tx, entry); err != nil {
		return ErrUnavailable
	}
	return nil
}

// activeConnection reads the one active issuer/client namespace. Every SCIM
// read and write is scoped to it; ErrNotFound means there is none. It is held
// FOR SHARE, so call it before locking any user.
func activeConnection(ctx context.Context, tx pgx.Tx) (uuid.UUID, string, error) {
	var id uuid.UUID
	var issuer string
	if err := tx.QueryRow(ctx, `SELECT id,issuer FROM oidc_connections WHERE state = 'active' FOR SHARE`).Scan(&id, &issuer); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, "", ErrNotFound
		}
		return uuid.Nil, "", ErrUnavailable
	}
	return id, issuer, nil
}

// requireActiveCredential re-reads the presented SCIM credential after the
// caller's Owner lock wait and returns the namespace it may write. A write can
// be verified, queue behind that lock, and resume after its credential was
// rotated or its namespace replaced; it is then refused with ErrForbidden. The
// lock serialises both against the caller's transaction.
func requireActiveCredential(ctx context.Context, tx pgx.Tx, actor Actor) (uuid.UUID, string, error) {
	var connectionID uuid.UUID
	var issuer string
	err := tx.QueryRow(ctx, `SELECT o.id,o.issuer FROM scim_bearer_credentials c JOIN oidc_connections o ON o.id=c.connection_id AND o.state='active' WHERE c.id=$1 AND c.state='active'`, actor.CredentialID).Scan(&connectionID, &issuer)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "", ErrForbidden
	}
	if err != nil {
		return uuid.Nil, "", ErrUnavailable
	}
	return connectionID, issuer, nil
}

// RotateBearer issues a replacement credential only for a freshly confirmed Owner or Admin.
func (service *Service) RotateBearer(ctx context.Context, session auth.Session) (string, error) {
	if service == nil || service.pool == nil || !validMutationSession(session) || session.AgentGrant != nil || session.ReadGrant != nil {
		return "", ErrInvalidRequest
	}
	tx, err := service.pool.Begin(ctx)
	if err != nil {
		return "", ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// The Owner invariant lock is the one outer lock for authority changes, so
	// a rotation cannot interleave with a namespace replacement.
	if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
		return "", ErrUnavailable
	}
	// The connection before the actor's user, as sign-in takes them (#1669).
	// Its absence is reported only to an actor who may rotate.
	connectionID, _, connectionErr := activeConnection(ctx, tx)
	if connectionErr != nil && !errors.Is(connectionErr, ErrNotFound) {
		return "", ErrUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return "", ErrUnavailable
	}
	if err := authorizeIdentityManage(ctx, tx, session, now); err != nil {
		return "", err
	}
	if connectionErr != nil {
		return "", ErrUnavailable
	}
	raw := make([]byte, 32)
	if _, err := io.ReadFull(service.random, raw); err != nil {
		return "", ErrUnavailable
	}
	digest := tokenDigest(raw)
	id := uuid.NewString()
	if _, err := tx.Exec(ctx, `UPDATE scim_bearer_credentials SET state='retired',retired_at=$1 WHERE state='active'`, now); err != nil {
		return "", ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at,connection_id) VALUES ($1,$2,'active',$3,$4)`, id, digest[:], now, connectionID); err != nil {
		return "", ErrUnavailable
	}
	if err := appendAudit(ctx, tx, "browser-user", session.UserID, "credential.rotate", id, "changed", map[string]any{"credentialId": id}, now); err != nil {
		return "", ErrUnavailable
	}
	entry, entryErr := audit.NewSCIMCredentialRotated(uuid.MustParse(session.UserID), uuid.MustParse(id))
	if err := service.appendPrimaryAudit(ctx, tx, entry, entryErr); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", ErrUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (service *Service) VerifyBearer(ctx context.Context, presentation string) (Actor, bool) {
	if service == nil || service.pool == nil {
		return Actor{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(presentation)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != presentation {
		return Actor{}, false
	}
	digest := tokenDigest(raw)
	var actor Actor
	if err := service.pool.QueryRow(ctx, `SELECT c.id::text,o.id FROM scim_bearer_credentials c JOIN oidc_connections o ON o.id=c.connection_id AND o.state='active' WHERE c.token_digest=$1 AND c.state='active'`, digest[:]).Scan(&actor.CredentialID, &actor.ConnectionID); err != nil {
		return Actor{}, false
	}
	return actor, true
}

// SetGroupMapping changes the mapping and adopts affected users under the actor's live authority.
func (service *Service) SetGroupMapping(ctx context.Context, session auth.Session, externalGroupID string, choice GroupMappingChoice, expectedVersion string) error {
	actorID, _, identityErr := auth.OperationIdentity(session)
	if service == nil || service.pool == nil || identityErr != nil || session.ReadGrant != nil || strings.TrimSpace(externalGroupID) == "" {
		return ErrInvalidRequest
	}
	if err := choice.validate(); err != nil {
		return err
	}
	if expectedVersion == "" {
		return ErrInvalidRequest
	}
	role := choice.storedRole()
	choice.Scope = choice.Scope.Normalise()
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	actorUserID := session.UserID
	if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
		return ErrUnavailable
	}
	// After the roster lease, the authority lock then the namespace: a namespace
	// replacement holds the same lock, so the mapping lands in the namespace
	// that is still active when it commits. The connection is locked here
	// too: a new mapping's foreign key needs it, and
	// sign-in takes it before the users locked below (#1669).
	if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
		return ErrUnavailable
	}
	connectionID, _, err := activeConnection(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if err := lockGroupMappingTargets(ctx, tx, connectionID, externalGroupID, actorID, session.AgentGrant); err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if err := authorizeIdentityManage(ctx, tx, session, now); err != nil {
		return err
	}
	preview, current, err := mappingPreview(ctx, tx, connectionID, externalGroupID, choice, true)
	if err != nil {
		return err
	}
	if preview.Version != expectedVersion {
		return ErrConflict
	}
	for _, change := range preview.Changes {
		if change.UserID == actorID {
			return ErrForbidden
		}
	}
	outcome := "no-op"
	if current.Role != choice.Role || current.CustomRoleID != choice.CustomRoleID || !current.Scope.Equal(choice.Scope) {
		prior, err := secrettarget.ReadNameProtection(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO scim_group_role_mappings (connection_id,external_group_id,role,limited,configured_by_user_id,created_at,updated_at,custom_role_id)
 VALUES ($1,$2,$3,$4,$5,$6,$6,$7) ON CONFLICT (connection_id,external_group_id) DO UPDATE SET role=EXCLUDED.role,limited=EXCLUDED.limited,
 custom_role_id=EXCLUDED.custom_role_id,configured_by_user_id=EXCLUDED.configured_by_user_id,updated_at=EXCLUDED.updated_at`, connectionID, externalGroupID, role, choice.Scope.Limited, actorID, now, uuid.NullUUID{UUID: choice.CustomRoleID, Valid: choice.CustomRoleID != uuid.Nil}); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `DELETE FROM access_mapping_groups WHERE connection_id=$1 AND external_group_id=$2`, connectionID, externalGroupID); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO access_mapping_groups (connection_id,external_group_id,group_id) SELECT $1,$2,unnest($3::uuid[])`, connectionID, externalGroupID, choice.Scope.GroupIDs); err != nil {
			return ErrUnavailable
		}
		if err := prior.CloseNewlyProtectedRenames(ctx, tx, actorID, now); err != nil {
			return ErrUnavailable
		}
		if err := secrettarget.PublishAccessChange(ctx, tx); err != nil {
			return ErrUnavailable
		}
		outcome = "changed"
	}
	// Reapplying an existing mapping can adopt newly linked manual users.
	if len(preview.Changes) > 0 {
		outcome = "changed"
	}
	kind, id := "browser-user", actorUserID
	if grant := session.AgentGrant; grant != nil {
		kind, id = "api-token", grant.TokenID.String()
	}
	if err := appendAudit(ctx, tx, kind, id, "mapping.set", externalGroupID, outcome, map[string]any{"externalGroupId": externalGroupID, "choice": choice}, now); err != nil {
		return ErrUnavailable
	}
	if outcome == "changed" {
		entry, entryErr := audit.NewSCIMGroupMappingSet(actorID, string(role))
		if err := service.appendPrimaryAudit(ctx, tx, entry, entryErr); err != nil {
			return err
		}
	}
	rows, err := tx.Query(ctx, `SELECT scim_identity_id::text FROM scim_group_memberships WHERE connection_id=$1 AND external_group_id=$2`, connectionID, externalGroupID)
	if err != nil {
		return ErrUnavailable
	}
	affected, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return ErrUnavailable
	}
	// A concurrent delete can remove members, but replacement cannot add to
	// the set locked above. Do not scan for new token locks after user locks.
	targets, err := roleTargets(ctx, tx, affected)
	if err != nil {
		return err
	}
	if err := service.recomputeRoles(ctx, tx, targets, "browser-user", actorUserID, now); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func validMutationSession(session auth.Session) bool {
	return session.Scope == auth.GeneralSession && canonicalid.Valid(session.UserID) && canonicalid.Valid(session.ID)
}

func authorizeIdentityManage(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) error {
	userID, sessionID, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil {
		return ErrForbidden
	}
	if session.AgentGrant != nil {
		// Only mappings admit automation. The grant rechecks the administrative issuer.
		err = auth.RequireActorCapability(ctx, tx, session, now, authz.IdentityManage, auth.StepUp)
	} else {
		err = auth.RequireFleetAdministrativeCapability(ctx, tx, userID, sessionID, now, true, authz.IdentityManage)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	} else if err != nil {
		return ErrUnavailable
	}
	return nil
}

func lockGroupMappingTargets(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, groupID string, actorID uuid.UUID, grant *auth.AgentGrant) error {
	// Access lifecycle writes and other mapping changes may touch the same
	// actors and subjects. Take their shared lock before any row locks; this
	// also serialises creation when there is no mapping row to lock yet.
	if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
		return ErrUnavailable
	}
	// ReplaceGroup takes the mapping before member tokens. Keep that order
	// and prevent new members arriving between this read and role recompute.
	if _, err := tx.Exec(ctx, `SELECT external_group_id FROM scim_group_role_mappings WHERE connection_id=$1 AND external_group_id=$2 FOR UPDATE`, connectionID, groupID); err != nil {
		return ErrUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT s.user_id FROM scim_group_memberships gm JOIN scim_identities s ON s.id=gm.scim_identity_id WHERE gm.connection_id=$1 AND gm.external_group_id=$2 ORDER BY s.user_id`, connectionID, groupID)
	if err != nil {
		return ErrUnavailable
	}
	members, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return ErrUnavailable
	}
	for _, member := range members {
		if err := apitoken.LockMintedTokensInTx(ctx, tx, member); err != nil {
			return ErrUnavailable
		}
	}
	// Lock the agent token before users, as revocation does. The authority
	// check after the user locks rechecks the admitted use and its issuer.
	if grant != nil {
		if _, err := tx.Exec(ctx, `SELECT id FROM api_tokens WHERE id=$1 FOR SHARE`, grant.TokenID); err != nil {
			return ErrUnavailable
		}
	}
	// Match recomputeRoles' user order, including the actor in that order so
	// a concurrent replacement in an overlapping group cannot invert it.
	if _, err := tx.Exec(ctx, `SELECT id FROM users WHERE id=$1 OR id=ANY($2::uuid[]) ORDER BY id FOR UPDATE`, actorID, members); err != nil {
		return ErrUnavailable
	}
	return nil
}

// errProvisionRace reports that a concurrent provisioning transaction created
// the SCIM identity after this one looked for it. The attempt rolls back and
// retries once, when the row exists and is locked first.
var errProvisionRace = errors.New("SCIM identity was created concurrently")

// UpsertUser provisions or updates a user. input.Active is the explicit
// active:true of the request: only it reinstates a disabled user. Without it an
// existing user keeps its state, and a new one is created active.
func (service *Service) UpsertUser(ctx context.Context, actor Actor, input User) (User, error) {
	return service.writeUser(ctx, actor, input, UserAttributeChanges{Title: true, Department: true})
}

// PatchUser updates a user without replacing unmentioned directory facts.
func (service *Service) PatchUser(ctx context.Context, actor Actor, input User, changes UserAttributeChanges) (User, error) {
	return service.writeUser(ctx, actor, input, changes)
}

func (service *Service) writeUser(ctx context.Context, actor Actor, input User, changes UserAttributeChanges) (User, error) {
	input.DisplayName = actorname.FromIdentityProvider(input.DisplayName)
	input.Title = actorname.FromIdentityProvider(input.Title)
	input.Department = actorname.FromIdentityProvider(input.Department)
	if service == nil || service.pool == nil || !actor.valid() || strings.TrimSpace(input.ExternalID) == "" || !validUserName(input.UserName) || input.ID != "" ||
		!actorname.Valid(input.DisplayName) || !validDirectoryAttribute(input.Title) || !validDirectoryAttribute(input.Department) {
		return User{}, ErrInvalidRequest
	}
	user, err := service.upsertUser(ctx, actor, input, changes)
	if errors.Is(err, errProvisionRace) {
		user, err = service.upsertUser(ctx, actor, input, changes)
	}
	if errors.Is(err, errProvisionRace) {
		return User{}, ErrUnavailable
	}
	return user, err
}

// A userName is also a lookup key, so validate it without rewriting it.
func validUserName(name string) bool {
	return strings.TrimSpace(name) != "" && !strings.ContainsRune(name, 0) && !strings.ContainsFunc(name, actorname.Invisible)
}

func validDirectoryAttribute(value *string) bool {
	return value == nil || !strings.ContainsRune(*value, 0)
}

func (service *Service) upsertUser(ctx context.Context, actor Actor, input User, changes UserAttributeChanges) (User, error) {
	tx, err := service.pool.Begin(ctx)
	if err != nil {
		return User{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now := time.Now().UTC()
	// The roster lease precedes the Owner invariant lock for scope changes.
	if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
		return User{}, ErrUnavailable
	}
	// Then the lifecycle order: SCIM identity, configured connection, minted
	// tokens, OIDC identity, user. Only unlocked locators precede the token
	// locks.
	if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
		return User{}, ErrUnavailable
	}
	connectionID, configuredIssuer, err := requireActiveCredential(ctx, tx, actor)
	if err != nil {
		return User{}, err
	}
	var saved User
	var linkedUserID, linkedOIDCID string
	var linkedOIDCIssuer, linkedOIDCSubject string
	scimErr := tx.QueryRow(ctx, `SELECT id::text,external_id,user_name,active,user_id::text,oidc_identity_id::text,oidc_issuer,oidc_subject,title,department
		FROM scim_identities WHERE connection_id=$1 AND external_id=$2 FOR UPDATE`, connectionID, input.ExternalID).
		Scan(&saved.ID, &saved.ExternalID, &saved.UserName, &saved.Active, &linkedUserID, &linkedOIDCID, &linkedOIDCIssuer, &linkedOIDCSubject, &saved.Title, &saved.Department)
	if scimErr != nil && !errors.Is(scimErr, pgx.ErrNoRows) {
		return User{}, ErrUnavailable
	}
	if _, _, err := activeConnection(ctx, tx); err != nil {
		return User{}, err
	}
	// Correlation is by the exact active connection, issuer and subject
	// (externalId). Never by userName or any address.
	var locator uuid.UUID
	existingIdentity := true
	if err := tx.QueryRow(ctx, "SELECT user_id FROM oidc_identities WHERE connection_id=$1 AND issuer=$2 AND subject=$3", connectionID, configuredIssuer, input.ExternalID).Scan(&locator); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrUnavailable
		}
		existingIdentity = false
	}
	refuse := func(reason string, result error) (User, error) {
		_ = appendAudit(ctx, tx, "scim-credential", actor.CredentialID, "user.upsert", input.ExternalID, "refused", map[string]any{"reason": reason}, now)
		if err := tx.Commit(ctx); err != nil {
			return User{}, ErrUnavailable
		}
		return User{}, result
	}
	var userID, oidcID, oidcIssuer, oidcSubject string
	origin := ""
	if !existingIdentity {
		if !errors.Is(scimErr, pgx.ErrNoRows) {
			// The SCIM identity records another issuer's subject than the
			// configured one: it never correlates, and never rebinds.
			return User{}, ErrNotFound
		}
		var reserved bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM oidc_emergency_selectors WHERE connection_id=$1 AND subject=$2)", connectionID, input.ExternalID).Scan(&reserved); err != nil {
			return User{}, ErrUnavailable
		}
		// The database refuses the same subject. A selector changes only under
		// the Owner lock held here, so this read decides and is audited.
		if reserved {
			return refuse("reserved-subject", ErrConflict)
		}
		// SCIM-first: one transaction creates the local actor, its identity in
		// the active namespace and the SCIM identity. A concurrent sign-in or
		// provisioning of the same subject wins the identity's unique key and
		// this attempt retries against the row that now exists.
		userID, oidcID, oidcIssuer, oidcSubject = uuid.NewString(), uuid.NewString(), configuredIssuer, input.ExternalID
		if _, err := tx.Exec(ctx, "INSERT INTO users (id,state) VALUES ($1,'active')", userID); err != nil {
			return User{}, ErrUnavailable
		}
		command, err := tx.Exec(ctx, "INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id,state,created_at) VALUES ($1,$2,$3,$4,$5,'active',$6) ON CONFLICT DO NOTHING", oidcID, connectionID, configuredIssuer, input.ExternalID, userID, now)
		if err != nil {
			return User{}, ErrUnavailable
		}
		if command.RowsAffected() != 1 {
			return User{}, errProvisionRace
		}
		origin = "created"
	} else {
		if err := apitoken.LockMintedTokensInTx(ctx, tx, locator); err != nil {
			return User{}, ErrUnavailable
		}
		var identityState string
		if err := tx.QueryRow(ctx, "SELECT user_id::text,id::text,issuer,subject,state FROM oidc_identities WHERE connection_id=$1 AND issuer=$2 AND subject=$3 AND user_id=$4 FOR UPDATE", connectionID, configuredIssuer, input.ExternalID, locator).Scan(&userID, &oidcID, &oidcIssuer, &oidcSubject, &identityState); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return User{}, ErrNotFound
			}
			return User{}, ErrUnavailable
		}
		var userState string
		var owner, removed, local bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM access_assignments WHERE user_id=$1 AND role='owner'),state,removed_at IS NOT NULL,
 EXISTS(SELECT FROM access_assignments WHERE user_id=$1 AND role_source='local') FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&owner, &userState, &removed, &local); err != nil {
			return User{}, ErrUnavailable
		}
		if owner {
			return refuse("owner-protected", ErrLastOwner)
		}
		if removed {
			return refuse("tombstone", ErrConflict)
		}
		// A linked person whose manual grants await adoption is still under
		// local authority. A directory push cannot bypass a local disable.
		if (local || errors.Is(scimErr, pgx.ErrNoRows)) && (userState != "active" || identityState != "active") {
			return refuse("locally-disabled", ErrConflict)
		}
		if errors.Is(scimErr, pgx.ErrNoRows) {
			origin = "adopted"
		}
	}
	changed := false
	identityRestored := false
	switch {
	case errors.Is(scimErr, pgx.ErrNoRows):
		saved.ID, saved.ExternalID, saved.UserName, saved.Active = uuid.NewString(), input.ExternalID, input.UserName, true
		applyDirectoryAttributes(&saved, input, changes)
		command, err := tx.Exec(ctx, `INSERT INTO scim_identities (id,connection_id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at,deactivated_at,title,department,last_pushed_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,true,$9,$9,NULL,$10,$11,clock_timestamp()) ON CONFLICT DO NOTHING`,
			saved.ID, connectionID, saved.ExternalID, saved.UserName, userID, oidcID, oidcIssuer, oidcSubject, now, saved.Title, saved.Department)
		if err != nil {
			return User{}, ErrUnavailable
		}
		if command.RowsAffected() != 1 {
			// Locking the existing row now would invert the order; start again.
			return User{}, errProvisionRace
		}
		changed = true
		entry, entryErr := audit.NewSCIMUserProvisioned(uuid.MustParse(userID), uuid.MustParse(actor.CredentialID), origin)
		if err := service.appendPrimaryAudit(ctx, tx, entry, entryErr); err != nil {
			return User{}, err
		}
	case linkedUserID != userID || linkedOIDCID != oidcID || linkedOIDCIssuer != oidcIssuer || linkedOIDCSubject != oidcSubject:
		// An external identifier may never be rebound to another OIDC identity.
		return User{}, ErrInvalidRequest
	default:
		// Only an explicit active update reinstates a directory identity. Any
		// other update keeps whatever state it has.
		identityRestored = input.Active && !saved.Active
		factsChanged := applyDirectoryAttributes(&saved, input, changes)
		changed = saved.UserName != input.UserName || identityRestored || factsChanged
		saved.UserName, saved.Active = input.UserName, saved.Active || input.Active
		// An accepted retry refreshes the observation, not the change time.
		if _, err := tx.Exec(ctx, `UPDATE scim_identities
			SET user_name=$2,active=$4,updated_at=CASE WHEN $7 THEN $3 ELSE updated_at END,
			    deactivated_at=CASE WHEN $4 THEN NULL ELSE deactivated_at END,
			    title=$5,department=$6,last_pushed_at=clock_timestamp() WHERE id=$1`,
			saved.ID, saved.UserName, now, saved.Active, saved.Title, saved.Department, changed); err != nil {
			return User{}, ErrUnavailable
		}
	}
	var oldName, oldSource *string
	if err := tx.QueryRow(ctx, "SELECT display_name,display_name_source FROM users WHERE id=$1", userID).Scan(&oldName, &oldSource); err != nil {
		return User{}, fmt.Errorf("%w: read name: %w", ErrUnavailable, err)
	}
	if !sameText(oldName, input.DisplayName) || input.DisplayName != nil && (oldSource == nil || *oldSource != "scim") {
		if _, err := tx.Exec(ctx, "UPDATE users SET display_name=$2,display_name_source=CASE WHEN $2::text IS NULL THEN NULL ELSE 'scim' END,display_name_updated_at=CASE WHEN $2::text IS NULL THEN NULL ELSE $3::timestamptz END,display_name_updated_by_user_id=NULL WHERE id=$1", userID, input.DisplayName, now); err != nil {
			return User{}, fmt.Errorf("%w: update name: %w", ErrUnavailable, err)
		}
		changed = true
	}
	saved.DisplayName = input.DisplayName
	if input.Active {
		// The explicit active update also reinstates a user disabled through
		// provisioning or, for a directory-managed user, through Access.
		// An Owner's reinstatement restores only users.state, so the SCIM or OIDC
		// identity coming back is also a reactivation. One event covers all three.
		command, err := tx.Exec(ctx, "UPDATE users SET state='active',disabled_at=NULL WHERE id=$1 AND state<>'active'", userID)
		if err != nil {
			return User{}, ErrUnavailable
		}
		identityRestored = identityRestored || command.RowsAffected() > 0
		command, err = tx.Exec(ctx, "UPDATE oidc_identities SET state='active',disabled_at=NULL WHERE id=$1 AND state<>'active'", oidcID)
		if err != nil {
			return User{}, ErrUnavailable
		}
		identityRestored = identityRestored || command.RowsAffected() > 0
		changed = changed || identityRestored
	}
	if identityRestored {
		entry, entryErr := audit.NewSCIMUserReactivated(uuid.MustParse(userID), uuid.MustParse(actor.CredentialID))
		if err := service.appendPrimaryAudit(ctx, tx, entry, entryErr); err != nil {
			return User{}, err
		}
	}
	// Correlation alone never authorises replacement of explicit manual grants.
	targets := []roleTarget{{id: saved.ID, user: uuid.MustParse(userID)}}
	if err := service.recomputeRoles(ctx, tx, targets, "scim-credential", actor.CredentialID, now); err != nil {
		return User{}, err
	}
	changed = changed || targets[0].changed
	outcome := "no-op"
	if changed {
		outcome = "changed"
	}
	if err := appendAudit(ctx, tx, "scim-credential", actor.CredentialID, "user.upsert", saved.ID, outcome, map[string]any{"externalId": saved.ExternalID, "active": saved.Active}, now); err != nil {
		return User{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, ErrUnavailable
	}
	return saved, nil
}

func applyDirectoryAttributes(saved *User, input User, changes UserAttributeChanges) bool {
	changed := changes.Title && !sameText(saved.Title, input.Title) || changes.Department && !sameText(saved.Department, input.Department)
	if changes.Title {
		saved.Title = input.Title
	}
	if changes.Department {
		saved.Department = input.Department
	}
	return changed
}

func sameText(a, b *string) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func (service *Service) DeactivateUser(ctx context.Context, actor Actor, scimID string) error {
	if service == nil || service.pool == nil || !actor.valid() || !canonicalid.Valid(scimID) {
		return ErrInvalidRequest
	}
	tx, err := service.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now := time.Now().UTC()
	if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
		return ErrUnavailable
	}
	connectionID, _, err := requireActiveCredential(ctx, tx, actor)
	if err != nil {
		return err
	}
	var userID, oidcID, userState string
	var owner, active bool
	if err := tx.QueryRow(ctx, `SELECT user_id::text,oidc_identity_id::text,active FROM scim_identities WHERE id=$1 AND connection_id=$2 FOR UPDATE`, scimID, connectionID).Scan(&userID, &oidcID, &active); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return ErrUnavailable
	}
	// Deprovisioning revokes the user's API tokens, so lock them straight after
	// the SCIM identity and before any OIDC identity or user row: token use and
	// the access lifecycle both take tokens before the user. The SCIM row's
	// user link is protected by that FOR UPDATE lock until this transaction ends.
	minterID, minterErr := canonicalid.Read(userID)
	credentialID, credentialErr := canonicalid.Read(actor.CredentialID)
	if minterErr != nil || credentialErr != nil {
		return ErrUnavailable
	}
	if err := apitoken.LockMintedTokensInTx(ctx, tx, minterID); err != nil {
		return ErrUnavailable
	}
	// Match fresh OIDC authorization's identity-before-user order so
	// deprovisioning cannot deadlock a concurrent fail-closed authority check.
	var lockedOIDCID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM oidc_identities WHERE id=$1 AND user_id=$2 FOR UPDATE`, oidcID, userID).Scan(&lockedOIDCID); err != nil || lockedOIDCID != oidcID {
		return ErrUnavailable
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM access_assignments WHERE user_id=$1 AND role='owner'),state FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&owner, &userState); err != nil {
		return ErrUnavailable
	}
	if owner {
		_ = appendAudit(ctx, tx, "scim-credential", actor.CredentialID, "user.deactivate", scimID, "refused", map[string]any{"reason": "owner-protected"}, now)
		if err := tx.Commit(ctx); err != nil {
			return ErrUnavailable
		}
		return ErrLastOwner
	}
	outcome := "no-op"
	if active {
		outcome = "changed"
	}
	if _, err := tx.Exec(ctx, `UPDATE scim_identities SET active=false,deactivated_at=COALESCE(deactivated_at,$2),updated_at=CASE WHEN active THEN $2 ELSE updated_at END,last_pushed_at=clock_timestamp() WHERE id=$1`, scimID, now); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET state='disabled',disabled_at=COALESCE(disabled_at,$2) WHERE id=$1`, userID, now); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE oidc_identities SET state='disabled',disabled_at=COALESCE(disabled_at,$2) WHERE id=$1`, oidcID, now); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=$2 WHERE user_id=$1 AND revoked_at IS NULL`, userID, now); err != nil {
		return ErrUnavailable
	}
	// Deprovisioning is containment, like an access Disable: the user's API
	// tokens end here, attributed to this SCIM credential, and a later SCIM
	// reactivation does not restore them.
	if err := apitoken.RevokeMintedTokensForSCIMInTx(ctx, tx, credentialID, minterID, now); err != nil {
		return ErrUnavailable
	}
	if err := appendAudit(ctx, tx, "scim-credential", actor.CredentialID, "user.deactivate", scimID, outcome, map[string]any{"active": false}, now); err != nil {
		return ErrUnavailable
	}
	// An Owner can reinstate the local account while the SCIM identity stays
	// inactive, so also audit a deactivation that disables an active account;
	// only an unchanged retry is silent.
	if active || userState != "disabled" {
		entry, entryErr := audit.NewSCIMUserDeactivated(minterID, credentialID)
		if err := service.appendPrimaryAudit(ctx, tx, entry, entryErr); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (service *Service) ListUsers(ctx context.Context, filter string, externalID bool) ([]User, error) {
	column := "user_name"
	if externalID {
		column = "external_id"
	}
	rows, err := service.pool.Query(ctx, `SELECT s.id::text,s.external_id,s.user_name,s.active,u.display_name,s.title,s.department FROM scim_identities s JOIN oidc_connections c ON c.id=s.connection_id AND c.state='active' JOIN users u ON u.id=s.user_id WHERE ($1='' OR s.`+column+`=$1) ORDER BY s.id`, filter)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	users := []User{}
	for rows.Next() {
		var user User
		if err := rows.Scan(&user.ID, &user.ExternalID, &user.UserName, &user.Active, &user.DisplayName, &user.Title, &user.Department); err != nil {
			return nil, ErrUnavailable
		}
		users = append(users, user)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return users, nil
}

func (service *Service) GetUser(ctx context.Context, id string) (User, error) {
	if service == nil || service.pool == nil || !canonicalid.Valid(id) {
		return User{}, ErrInvalidRequest
	}
	var user User
	if err := service.pool.QueryRow(ctx, `SELECT s.id::text,s.external_id,s.user_name,s.active,u.display_name,s.title,s.department FROM scim_identities s JOIN oidc_connections c ON c.id=s.connection_id AND c.state='active' JOIN users u ON u.id=s.user_id WHERE s.id=$1`, id).Scan(&user.ID, &user.ExternalID, &user.UserName, &user.Active, &user.DisplayName, &user.Title, &user.Department); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, ErrUnavailable
	}
	return user, nil
}

func (service *Service) ListGroups(ctx context.Context, filter string, externalID bool) ([]Group, error) {
	column := "g.display_name"
	if externalID {
		column = "g.external_group_id"
	}
	rows, err := service.pool.Query(ctx, `SELECT g.external_group_id,g.display_name,COALESCE(array_agg(m.scim_identity_id::text ORDER BY m.scim_identity_id) FILTER (WHERE m.scim_identity_id IS NOT NULL),ARRAY[]::text[]) FROM scim_groups g JOIN oidc_connections c ON c.id=g.connection_id AND c.state='active' LEFT JOIN scim_group_memberships m ON m.connection_id=g.connection_id AND m.external_group_id=g.external_group_id WHERE ($1='' OR `+column+`=$1) GROUP BY g.external_group_id,g.display_name ORDER BY g.external_group_id`, filter)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	groups := []Group{}
	for rows.Next() {
		var group Group
		if rows.Scan(&group.ID, &group.DisplayName, &group.Members) != nil {
			return nil, ErrUnavailable
		}
		groups = append(groups, group)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return groups, nil
}

func (service *Service) GetGroup(ctx context.Context, id string) (Group, error) {
	if service == nil || service.pool == nil || strings.TrimSpace(id) == "" {
		return Group{}, ErrInvalidRequest
	}
	var group Group
	if err := service.pool.QueryRow(ctx, `SELECT g.external_group_id,g.display_name,COALESCE(array_agg(m.scim_identity_id::text ORDER BY m.scim_identity_id) FILTER (WHERE m.scim_identity_id IS NOT NULL),ARRAY[]::text[]) FROM scim_groups g JOIN oidc_connections c ON c.id=g.connection_id AND c.state='active' LEFT JOIN scim_group_memberships m ON m.connection_id=g.connection_id AND m.external_group_id=g.external_group_id WHERE g.external_group_id=$1 GROUP BY g.external_group_id,g.display_name`, id).Scan(&group.ID, &group.DisplayName, &group.Members); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Group{}, ErrNotFound
		}
		return Group{}, ErrUnavailable
	}
	return group, nil
}

func (service *Service) ReplaceGroup(ctx context.Context, actor Actor, group Group) (Group, error) {
	if !actor.valid() || strings.TrimSpace(group.ID) == "" || strings.TrimSpace(group.DisplayName) == "" {
		return Group{}, ErrInvalidRequest
	}
	members := canonical(group.Members)
	if len(members) != len(group.Members) {
		return Group{}, ErrInvalidRequest
	}
	group.Members = members
	return service.writeGroup(ctx, actor, group, nil)
}

// PatchGroup applies a membership edit to an existing group. The edit runs
// under the group writer lock and must not perform I/O.
func (service *Service) PatchGroup(ctx context.Context, actor Actor, id string, edit func([]string) ([]string, error)) (Group, error) {
	if service == nil || service.pool == nil || !actor.valid() || strings.TrimSpace(id) == "" || edit == nil {
		return Group{}, ErrInvalidRequest
	}
	return service.writeGroup(ctx, actor, Group{ID: id}, edit)
}

func (service *Service) writeGroup(ctx context.Context, actor Actor, group Group, edit func([]string) ([]string, error)) (Group, error) {
	tx, err := service.pool.Begin(ctx)
	if err != nil {
		return Group{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
		return Group{}, ErrUnavailable
	}
	if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
		return Group{}, ErrUnavailable
	}
	connectionID, _, err := requireActiveCredential(ctx, tx, actor)
	if err != nil {
		return Group{}, err
	}
	mapped, err := groupHasRoleMapping(ctx, tx, connectionID, group.ID)
	if err != nil {
		return Group{}, err
	}
	if edit != nil {
		err := tx.QueryRow(ctx, `SELECT display_name FROM scim_groups WHERE connection_id=$1 AND external_group_id=$2`, connectionID, group.ID).Scan(&group.DisplayName)
		if errors.Is(err, pgx.ErrNoRows) {
			return Group{}, ErrNotFound
		}
		if err != nil {
			return Group{}, ErrUnavailable
		}
	}
	oldRows, err := tx.Query(ctx, `SELECT scim_identity_id::text FROM scim_group_memberships WHERE connection_id=$1 AND external_group_id=$2`, connectionID, group.ID)
	if err != nil {
		return Group{}, ErrUnavailable
	}
	previous, err := pgx.CollectRows(oldRows, pgx.RowTo[string])
	if err != nil {
		return Group{}, ErrUnavailable
	}
	members := group.Members
	if edit != nil {
		values, err := edit(slices.Clone(previous))
		if err != nil {
			return Group{}, err
		}
		members = canonical(values)
		if len(members) != len(values) || strings.TrimSpace(group.DisplayName) == "" {
			return Group{}, ErrInvalidRequest
		}
	}
	now := time.Now().UTC()
	affected := append([]string(nil), members...)
	affected = append(affected, previous...)
	if _, err := tx.Exec(ctx, `INSERT INTO scim_groups (connection_id,external_group_id,display_name,created_at,updated_at) VALUES ($4,$1,$2,$3,$3) ON CONFLICT (connection_id,external_group_id) DO UPDATE SET display_name=EXCLUDED.display_name,updated_at=EXCLUDED.updated_at`, group.ID, group.DisplayName, now, connectionID); err != nil {
		return Group{}, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `DELETE FROM scim_group_memberships WHERE connection_id=$1 AND external_group_id=$2`, connectionID, group.ID); err != nil {
		return Group{}, ErrUnavailable
	}
	for _, member := range members {
		tag, err := tx.Exec(ctx, `INSERT INTO scim_group_memberships (connection_id,external_group_id,scim_identity_id,created_at) SELECT $4,$1,id,$3 FROM scim_identities WHERE id=$2 AND active AND connection_id=$4`, group.ID, member, now, connectionID)
		if err != nil {
			return Group{}, ErrUnavailable
		}
		if tag.RowsAffected() != 1 {
			return Group{}, ErrInvalidRequest
		}
	}
	if mapped {
		if err := service.lockAndRecomputeRoles(ctx, tx, affected, "scim-credential", actor.CredentialID, now); err != nil {
			return Group{}, err
		}
	}
	if err := appendAudit(ctx, tx, "scim-credential", actor.CredentialID, "group.replace", group.ID, "changed", map[string]any{"memberIds": members}, now); err != nil {
		return Group{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return Group{}, ErrUnavailable
	}
	group.Members = members
	return group, nil
}

func (service *Service) DeleteGroup(ctx context.Context, actor Actor, groupID string) error {
	if !actor.valid() || strings.TrimSpace(groupID) == "" {
		return ErrInvalidRequest
	}
	tx, err := service.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
		return ErrUnavailable
	}
	connectionID, _, err := requireActiveCredential(ctx, tx, actor)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT scim_identity_id::text FROM scim_group_memberships WHERE connection_id=$1 AND external_group_id=$2`, connectionID, groupID)
	if err != nil {
		return ErrUnavailable
	}
	affected, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return ErrUnavailable
	}
	// Keep the existing audit digest for an empty group: null, not [].
	if len(affected) == 0 {
		affected = nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM scim_group_memberships WHERE connection_id=$1 AND external_group_id=$2`, connectionID, groupID); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `DELETE FROM scim_groups WHERE connection_id=$1 AND external_group_id=$2`, connectionID, groupID); err != nil {
		return ErrUnavailable
	}
	now := time.Now().UTC()
	mapped, err := groupHasRoleMapping(ctx, tx, connectionID, groupID)
	if err != nil {
		return err
	}
	if mapped {
		if err := service.lockAndRecomputeRoles(ctx, tx, affected, "scim-credential", actor.CredentialID, now); err != nil {
			return err
		}
	}
	if err := appendAudit(ctx, tx, "scim-credential", actor.CredentialID, "group.delete", groupID, "changed", map[string]any{"affectedMemberIds": affected}, now); err != nil {
		return ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

// The Owner invariant lock serialises mapping creation. For an existing
// mapping keep its row lock before the member token and user locks.
func groupHasRoleMapping(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, groupID string) (bool, error) {
	var role ProvisionedRole
	err := tx.QueryRow(ctx, `SELECT role FROM scim_group_role_mappings WHERE connection_id=$1 AND external_group_id=$2 FOR UPDATE`, connectionID, groupID).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	return true, nil
}

type roleTarget struct {
	id      string
	user    uuid.UUID
	changed bool
}

func roleTargets(ctx context.Context, tx pgx.Tx, scimIDs []string) ([]roleTarget, error) {
	// Only identities of the active namespace are ever recomputed.
	rows, err := tx.Query(ctx, `SELECT s.id::text,s.user_id FROM scim_identities s JOIN oidc_connections c ON c.id=s.connection_id AND c.state='active' WHERE s.id=ANY($1::uuid[]) ORDER BY s.user_id`, canonical(scimIDs))
	if err != nil {
		return nil, ErrUnavailable
	}
	targets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (roleTarget, error) {
		var item roleTarget
		err := row.Scan(&item.id, &item.user)
		return item, err
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	return targets, nil
}

func (service *Service) lockAndRecomputeRoles(ctx context.Context, tx pgx.Tx, scimIDs []string, actorKind, actorID string, now time.Time) error {
	// Lock every affected minter's tokens before any users, in user-id order
	// across groups as well as within a group.
	targets, err := roleTargets(ctx, tx, scimIDs)
	if err != nil {
		return err
	}
	for _, item := range targets {
		if err := apitoken.LockMintedTokensInTx(ctx, tx, item.user); err != nil {
			return ErrUnavailable
		}
	}
	return service.recomputeRoles(ctx, tx, targets, actorKind, actorID, now)
}

func protectedSCIMRole(role *string) bool { return role != nil && *role == string(authz.Owner) }

// recomputeRoles is the role-policy boundary. The caller must have locked the
// target minters' tokens in user order before any affected user rows.
func (service *Service) recomputeRoles(ctx context.Context, tx pgx.Tx, targets []roleTarget, actorKind, actorID string, now time.Time) error {
	if len(targets) == 0 {
		return nil
	}
	ids := make([]string, len(targets))
	users := make([]uuid.UUID, len(targets))
	for i, item := range targets {
		ids[i], users[i] = item.id, item.user
	}
	if _, err := tx.Exec(ctx, `SELECT id FROM users WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, users); err != nil {
		return ErrUnavailable
	}
	var connection uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM oidc_connections WHERE state='active'`).Scan(&connection); err != nil {
		return ErrUnavailable
	}
	members, err := directoryMembers(ctx, tx, connection, "", ids)
	if err != nil || len(members) != len(targets) {
		return ErrUnavailable
	}
	for i := 0; i < len(members) && i < len(targets); i++ {
		m := members[i]
		item := &targets[i]
		if item.user != m.User {
			return ErrConflict
		}
		if m.Removed {
			continue
		}
		next, err := m.projected("", GroupMappingChoice{})
		if err != nil {
			return err
		}
		// Linking a manually assigned person and pushing their memberships
		// makes them visible to preview. Only the versioned mapping write
		// may adopt them. A JIT grant is not an explicit assignment.
		if actorKind != "browser-user" && slices.ContainsFunc(m.Current, func(a directoryAssignment) bool { return a.Source == "local" }) {
			continue
		}
		if !m.changed(next) {
			continue
		}
		userID := m.User.String()
		item.changed = true
		changed := !slices.EqualFunc(m.Current, next, directoryAssignment.sameRole)
		if err := service.applyAssignments(ctx, tx, m, connection, next, actorKind, actorID, now); err != nil {
			return err
		}
		switch actorKind {
		case "scim-credential":
			err = apitoken.RevokeDisallowedMintedTokensForSCIMInTx(ctx, tx, uuid.MustParse(actorID), item.user, now)
		case "startup":
			err = apitoken.RevokeDisallowedMintedTokensInTx(ctx, tx, item.user, item.user, now)
		default:
			err = apitoken.RevokeDisallowedMintedTokensInTx(ctx, tx, uuid.MustParse(actorID), item.user, now)
		}
		if err != nil {
			return ErrUnavailable
		}
		if len(next) == 0 {
			// A user with no role holds no session: end every live one with
			// the role, as deprovisioning does.
			if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=$2 WHERE user_id=$1 AND revoked_at IS NULL`, userID, now); err != nil {
				return ErrUnavailable
			}
		}
		if changed && actorKind != "startup" {
			// After the update: the database admits a role-change event only
			// for the role the subject now holds (none, when it was removed).
			var entry audit.Entry
			var entryErr error
			if actorKind == "scim-credential" {
				// The event records a resulting role, not a claim that all
				// permissions come from it. Each new grant has its own evidence.
				var role ProvisionedRole
				for _, a := range next {
					role = a.Role
					if !slices.ContainsFunc(m.Current, a.sameRole) {
						break
					}
				}
				entry, entryErr = audit.NewSCIMUserRoleChanged(item.user, uuid.MustParse(actorID), string(role))
			} else {
				entry, entryErr = audit.NewUserRoleChanged(actorID, userID)
			}
			if err := service.appendPrimaryAudit(ctx, tx, entry, entryErr); err != nil {
				return err
			}
		}
	}
	return nil
}

func appendAudit(ctx context.Context, tx pgx.Tx, actorKind, actorID, operation, subjectID, outcome string, details any, now time.Time) error {
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(encoded)
	_, err = tx.Exec(ctx, `INSERT INTO scim_provisioning_audit_events (id,actor_kind,actor_id,operation,subject_id,outcome,details_digest,occurred_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, uuid.NewString(), actorKind, actorID, operation, subjectID, outcome, digest[:], now)
	return err
}

func tokenDigest(raw []byte) [32]byte {
	return sha256.Sum256(append(append([]byte("brewmdm.scim-bearer/v1"), 0), raw...))
}
func (role ProvisionedRole) valid() bool {
	return role == RoleAdmin || role == RoleOperator || role == RoleAuditor
}
func (actor Actor) valid() bool { return canonicalid.Valid(actor.CredentialID) }
func canonical(values []string) []string {
	seen := map[string]struct{}{}
	result := []string{}
	for _, value := range values {
		if !canonicalid.Valid(value) {
			continue
		}
		if _, ok := seen[value]; !ok {
			seen[value] = struct{}{}
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}
