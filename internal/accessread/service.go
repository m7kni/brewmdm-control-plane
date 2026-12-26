// Package accessread provides the bounded Access console projections.
package accessread

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/emailaddress"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/authdb"
)

var (
	ErrForbidden    = errors.New("access read authority is unavailable")
	ErrInvalidInput = errors.New("access read input is invalid")
	ErrUnavailable  = errors.New("access read service is unavailable")
)

// Service accepts pageItems from the integration-owned limits source. It has
// no fallback because a numeric bound belongs only to that source.
type Service struct {
	pool        *pgxpool.Pool
	pageItems   uint64
	identities  EmailIdentityCustody
	ssoProfiles *brewcrypto.TxCipherFactory
}

func NewService(pool *pgxpool.Pool, pageItems uint64) *Service {
	return &Service{pool: pool, pageItems: pageItems}
}

type EmailIdentityCustody interface {
	OpenEmailIdentity(context.Context, string, brewcrypto.SealedEmailIdentity) ([]byte, error)
}

// SetEmailIdentityCustody attaches the process-owned envelope manager without
// making plaintext identity material part of accessread's persistence layer.
func (service *Service) SetEmailIdentityCustody(custody EmailIdentityCustody) error {
	if service == nil || custody == nil || service.identities != nil {
		return ErrUnavailable
	}
	service.identities = custody
	return nil
}

// DeviceGroupScopeGroup identifies one device group assigned to a person's
// device-group scope (#2927).
type DeviceGroupScopeGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type User struct {
	access.LifecyclePolicy
	access.AssignmentProjection
	LastSignInMethod *string `json:"lastSignInMethod"`
	ID               string  `json:"id"`
	DisplayName      *string `json:"displayName"`
	Email            *string `json:"email"`
	// PendingEmail is an Owner-entered selector, not a sign-in method or contact.
	PendingEmail      *string     `json:"pendingEmail,omitempty"`
	DirectoryUsername *string     `json:"directoryUsername,omitempty"`
	SSOProfile        *SSOProfile `json:"ssoProfile"`
	SignInMethods     []string    `json:"signInMethods"`
	LastSignInAt      *time.Time  `json:"lastSignInAt"`
	// Role is nil for a user with no console role (a directory user whose
	// groups map to none).
	Role *authz.Role `json:"role"`
	// RoleSource is how the current role was set: local, scim, jit or
	// emergency. It is nil for a role that predates provenance (never inferred).
	RoleSource *string `json:"roleSource"`
	// DirectoryManaged is true for a user the directory provisions in the active
	// namespace. Local lifecycle and assignment edits are unavailable.
	DirectoryManaged bool `json:"directoryManaged"`
	// CustomRoleID and CustomRoleName identify the custom role of a user whose
	// Role is "custom".
	CustomRoleID   *string `json:"customRoleId"`
	CustomRoleName *string `json:"customRoleName"`
	// DeviceGroupScope is nil when the person is fleet-wide, or points to the
	// assigned scope groups (empty once every scope group has been deleted)
	// when a device-group scope restricts them (#2927).
	DeviceGroupScope *[]DeviceGroupScopeGroup `json:"deviceGroupScope,omitempty"`
	// RemovedAt is the terminal tombstone an Access Remove leaves.
	RemovedAt  *time.Time `json:"removedAt"`
	State      string     `json:"state"`
	CreatedAt  time.Time  `json:"createdAt"`
	DisabledAt *time.Time `json:"disabledAt"`
}

type UserPage struct {
	Items            []User              `json:"items"`
	NextCursor       *string             `json:"nextCursor"`
	RoleCapabilities []RoleCapabilitySet `json:"roleCapabilities"`
}

type RoleCapabilitySet struct {
	Role         authz.Role         `json:"role"`
	Capabilities []authz.Capability `json:"capabilities"`
}

// ListUsers returns only the Access user lifecycle projection. Authorization
// is resolved from the current database role in the same transaction as the
// collection query.
func (service *Service) ListUsers(ctx context.Context, session auth.Session, cursor string) (UserPage, error) {
	decoded, err := parseUserCursor(cursor)
	if err != nil {
		return UserPage{}, ErrInvalidInput
	}
	var result UserPage
	err = service.withAuthorized(ctx, session, func(tx pgx.Tx, _ uuid.UUID) error {
		queries := authdb.New(tx)
		var rows []accessUserLifecycleRow
		if decoded.createdAt == nil {
			queryRows, queryErr := queries.ListAccessUsers(ctx, service.queryLimit())
			if queryErr != nil {
				return queryErr
			}
			for _, row := range queryRows {
				rows = append(rows, accessUserLifecycleRow{ID: row.ID, Role: row.Role, State: row.State, CreatedAt: row.CreatedAt, DisabledAt: row.DisabledAt})
			}
		} else {
			queryRows, queryErr := queries.ListAccessUsersBefore(ctx, authdb.ListAccessUsersBeforeParams{
				BeforeCreatedAt: pgTime(*decoded.createdAt), BeforeUserID: pgUUID(*decoded.id), PageSize: service.queryLimit(),
			})
			if queryErr != nil {
				return queryErr
			}
			for _, row := range queryRows {
				rows = append(rows, accessUserLifecycleRow{ID: row.ID, Role: row.Role, State: row.State, CreatedAt: row.CreatedAt, DisabledAt: row.DisabledAt})
			}
		}
		for _, row := range rows {
			item, scanErr := userProjection(row)
			if scanErr != nil {
				return scanErr
			}
			if scanErr := service.enrichUser(ctx, tx, session, &item); scanErr != nil {
				return scanErr
			}
			result.Items = append(result.Items, item)
		}
		result.Items, result.NextCursor = pageUsers(result.Items, service.pageItems)
		return nil
	})
	if err != nil {
		return UserPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []User{}
	}
	result.RoleCapabilities = roleCapabilitySets()
	return result, nil
}

func roleCapabilitySets() []RoleCapabilitySet {
	result := make([]RoleCapabilitySet, 0, 4)
	for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
		result = append(result, RoleCapabilitySet{Role: role, Capabilities: authz.Capabilities(role)})
	}
	return result
}

func (service *Service) withAuthorized(ctx context.Context, session auth.Session, operation func(pgx.Tx, uuid.UUID) error) error {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil || operation == nil {
		return ErrForbidden
	}
	userID, err := canonicalUUID(session.UserID)
	if err != nil {
		return ErrForbidden
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, queryErr := store.DatabaseNow(ctx, tx)
		if queryErr != nil {
			return ErrForbidden
		}
		actor, queryErr := auth.ResolveActorForSession(ctx, tx, session, now, authz.AccessRead, auth.LockNone)
		if queryErr != nil {
			return ErrForbidden
		}
		// People and roles is global even when the service is called without route metadata.
		decision, queryErr := auth.Decide(ctx, tx, actor, auth.OperationFor("access.users.read", authz.AccessRead))
		if queryErr != nil {
			return ErrUnavailable
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
		return operation(tx, userID)
	})
}

func (service *Service) queryLimit() int64 {
	return int64(service.pageItems + 1) // #nosec G115 -- withAuthorized rejects pageItems at or above MaxInt64.
}

// accessUserLifecycleRow closes the lifecycle projection independently of generated table models.
type accessUserLifecycleRow struct {
	ID                pgtype.UUID
	Role              pgtype.Text
	State             string
	CreatedAt         pgtype.Timestamptz
	DisabledAt        pgtype.Timestamptz
	DirectoryUsername *string
}

func userProjection(row accessUserLifecycleRow) (User, error) {
	id, err := canonicalPGUUID(row.ID)
	if err != nil || (row.Role.Valid && !authz.ValidRole(authz.Role(row.Role.String)) && authz.Role(row.Role.String) != authz.Custom) || (row.State != "active" && row.State != "disabled") || !row.CreatedAt.Valid || row.CreatedAt.Time.IsZero() {
		return User{}, ErrUnavailable
	}
	item := User{ID: id.String(), SignInMethods: []string{}, State: row.State, CreatedAt: row.CreatedAt.Time.UTC(), DirectoryUsername: row.DirectoryUsername}
	if row.Role.Valid {
		role := authz.Role(row.Role.String)
		item.Role = &role
	}
	if row.DisabledAt.Valid {
		value := row.DisabledAt.Time.UTC()
		item.DisabledAt = &value
	}
	return item, nil
}

func (service *Service) enrichUser(ctx context.Context, tx pgx.Tx, session auth.Session, user *User) error {
	if user == nil {
		return ErrUnavailable
	}
	policy, err := access.ReadLifecyclePolicy(ctx, tx, session, user.ID)
	if err != nil {
		return ErrUnavailable
	}
	user.LifecyclePolicy = policy
	user.AssignmentProjection, err = access.ReadAssignments(ctx, tx, user.ID)
	if err != nil {
		return ErrUnavailable
	}
	var removedAt pgtype.Timestamptz
	var scopeGroupsJSON []byte
	if err := tx.QueryRow(ctx, `SELECT c.name,u.removed_at,
 EXISTS(SELECT 1 FROM scim_identities s JOIN oidc_connections o ON o.id=s.connection_id AND o.state='active' WHERE s.user_id=u.id)
 OR (a.role_source IS NOT DISTINCT FROM 'scim' AND NOT EXISTS(SELECT 1 FROM scim_identities WHERE user_id=u.id)),
 COALESCE((SELECT jsonb_agg(jsonb_build_object('id',g.id::text,'name',g.name) ORDER BY g.name,g.id)
 FROM access_assignment_groups s JOIN device_groups g ON g.id=s.group_id WHERE s.assignment_id=a.id),'[]'::jsonb)
 FROM users u LEFT JOIN access_assignments a ON a.user_id=u.id LEFT JOIN custom_roles c ON c.id=a.custom_role_id WHERE u.id=$1`, user.ID).Scan(&user.CustomRoleName, &removedAt, &user.DirectoryManaged, &scopeGroupsJSON); err != nil {
		return ErrUnavailable
	}
	if removedAt.Valid {
		value := removedAt.Time.UTC()
		user.RemovedAt = &value
	}
	if len(user.Assignments) == 1 {
		a := user.Assignments[0]
		user.RoleSource = a.Source
		if a.CustomRoleID != "" {
			user.CustomRoleID = &a.CustomRoleID
		}
	}
	if len(user.Assignments) == 1 && user.Assignments[0].Scope.Kind == "groups" {
		groups := []DeviceGroupScopeGroup{}
		if err := json.Unmarshal(scopeGroupsJSON, &groups); err != nil {
			return ErrUnavailable
		}
		user.DeviceGroupScope = &groups
	}
	var identityID pgtype.UUID
	var nonce, ciphertext, tag []byte
	var identityState pgtype.Text
	var lastSignIn pgtype.Timestamptz
	var lastMethod pgtype.Text
	var availableSSO bool
	err = tx.QueryRow(ctx, `
		SELECT identity.id, identity.nonce, identity.ciphertext, identity.tag, identity.state,
		       (SELECT signed_in_at FROM auth_user_sign_in_summaries WHERE user_id=$1),
		       (SELECT method FROM auth_user_sign_in_summaries WHERE user_id=$1),
		       EXISTS(SELECT 1 FROM oidc_identities i JOIN oidc_connections c ON c.id=i.connection_id AND c.issuer=i.issuer WHERE i.user_id=$1 AND i.state='active' AND c.state='active')
		FROM (SELECT $1::uuid AS user_id) selected
		LEFT JOIN LATERAL (
			SELECT id,nonce,ciphertext,tag,state FROM user_email_identities
			WHERE user_id=selected.user_id AND source='local' AND state IN ('active','disabled')
			ORDER BY created_at DESC,id DESC LIMIT 1
		) identity ON true`, user.ID).Scan(&identityID, &nonce, &ciphertext, &tag, &identityState, &lastSignIn, &lastMethod, &availableSSO)
	if err != nil {
		return ErrUnavailable
	}
	if availableSSO {
		user.SignInMethods = append(user.SignInMethods, "sso")
		// Provider values are for browser sessions, not delegated readbacks.
		if service.ssoProfiles != nil && session.AgentGrant == nil && session.ReadGrant == nil {
			user.SSOProfile = service.ssoProfile(ctx, tx, user.ID)
		}
	}
	if !availableSSO && service.ssoProfiles != nil && session.AgentGrant == nil && session.ReadGrant == nil {
		user.PendingEmail = service.pendingEmail(ctx, tx, user.ID)
	}
	if lastMethod.Valid {
		value := lastMethod.String
		user.LastSignInMethod = &value
	}
	if identityID.Valid {
		if !identityState.Valid || (identityState.String != "active" && identityState.String != "disabled") {
			return ErrUnavailable
		}
		if identityState.String == "active" {
			user.SignInMethods = append(user.SignInMethods, "email")
		}
		if service.identities != nil {
			plaintext, err := service.identities.OpenEmailIdentity(ctx, uuid.UUID(identityID.Bytes).String(), brewcrypto.SealedEmailIdentity{Nonce: nonce, Ciphertext: ciphertext, Tag: tag})
			if err != nil {
				return ErrUnavailable
			}
			defer clear(plaintext)
			email, err := emailaddress.Canonical(string(plaintext))
			if err != nil {
				return ErrUnavailable
			}
			user.Email = &email
		}
	}
	if lastSignIn.Valid && !lastSignIn.Time.IsZero() {
		value := lastSignIn.Time.UTC()
		user.LastSignInAt = &value
	}
	return nil
}

type userCursor struct {
	CreatedAt string `json:"createdAt"`
	ID        string `json:"id"`
	createdAt *time.Time
	id        *uuid.UUID
}

func parseUserCursor(value string) (userCursor, error) {
	if value == "" {
		return userCursor{}, nil
	}
	var cursor userCursor
	if err := parseCursor(value, &cursor.CreatedAt, &cursor.ID); err != nil {
		return userCursor{}, err
	}
	parsedTime, parsedID, err := cursorParts(cursor.CreatedAt, cursor.ID)
	if err != nil || encodeUserCursor(userCursor{CreatedAt: cursor.CreatedAt, ID: cursor.ID}) != value {
		return userCursor{}, ErrInvalidInput
	}
	cursor.createdAt, cursor.id = &parsedTime, &parsedID
	return cursor, nil
}

func parseCursor(value string, createdAt, id *string) error {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value || json.Unmarshal(raw, &struct {
		CreatedAt *string `json:"createdAt"`
		ID        *string `json:"id"`
	}{createdAt, id}) != nil || *createdAt == "" || *id == "" {
		return ErrInvalidInput
	}
	return nil
}

func cursorParts(createdAt, id string) (time.Time, uuid.UUID, error) {
	parsedID, idErr := canonicalUUID(id)
	parsedTime, timeErr := time.Parse(time.RFC3339Nano, createdAt)
	if idErr != nil || timeErr != nil || parsedTime.Location() != time.UTC || parsedTime.Format(time.RFC3339Nano) != createdAt {
		return time.Time{}, uuid.Nil, ErrInvalidInput
	}
	return parsedTime, parsedID, nil
}

func encodeUserCursor(cursor userCursor) string {
	return encodeCursor(cursor.CreatedAt, cursor.ID)
}

func encodeCursor(createdAt, id string) string {
	raw, _ := json.Marshal(struct {
		CreatedAt string `json:"createdAt"`
		ID        string `json:"id"`
	}{createdAt, id})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func pageUsers(items []User, pageItems uint64) ([]User, *string) {
	if uint64(len(items)) <= pageItems {
		return items, nil
	}
	page := items[:pageItems]
	last := page[len(page)-1]
	cursor := encodeUserCursor(userCursor{CreatedAt: last.CreatedAt.UTC().Format(time.RFC3339Nano), ID: last.ID})
	return page, &cursor
}

func canonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, ErrInvalidInput)
}

func canonicalPGUUID(value pgtype.UUID) (uuid.UUID, error) {
	if !value.Valid {
		return uuid.Nil, ErrUnavailable
	}
	parsed := uuid.UUID(value.Bytes)
	if parsed == uuid.Nil {
		return uuid.Nil, ErrUnavailable
	}
	return parsed, nil
}

func pgUUID(value uuid.UUID) pgtype.UUID { return pgtype.UUID{Bytes: value, Valid: true} }

func pgTime(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}

func classify(err error) error {
	switch {
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrInvalidInput), errors.Is(err, ErrUnavailable):
		return err
	default:
		return ErrUnavailable
	}
}
