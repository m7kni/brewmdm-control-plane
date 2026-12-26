package scim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// GroupMappingChoice applies one preset or live custom role and its own scope.
type GroupMappingChoice struct {
	Role         ProvisionedRole `json:"role,omitempty"`
	CustomRoleID uuid.UUID       `json:"customRoleId,omitzero"`
	Scope        MappingScope    `json:"scope"`
}

// MarshalJSON keeps a limited scope with no devices distinct from fleet access.
func (scope MappingScope) MarshalJSON() ([]byte, error) {
	if !scope.Limited {
		return []byte(`{"kind":"fleet"}`), nil
	}
	return json.Marshal(struct {
		Kind string      `json:"kind"`
		IDs  []uuid.UUID `json:"deviceGroupIds"`
	}{"groups", scope.Normalise().GroupIDs})
}

func (choice GroupMappingChoice) validate() error {
	if choice.CustomRoleID != uuid.Nil {
		if choice.Role != "" {
			return ErrInvalidRole
		}
	} else if !choice.Role.valid() || choice.Role == RoleAdmin && choice.Scope.Limited {
		return ErrInvalidRole
	}
	ids := choice.Scope.GroupIDs
	if !choice.Scope.Limited && ids != nil || len(ids) != len(choice.Scope.Normalise().GroupIDs) {
		return ErrInvalidRequest
	}
	for _, id := range ids {
		if id == uuid.Nil {
			return ErrInvalidRequest
		}
	}
	return nil
}

func (choice GroupMappingChoice) storedRole() ProvisionedRole {
	if choice.CustomRoleID != uuid.Nil {
		return ProvisionedRole(authz.Custom)
	}
	return choice.Role
}

// GroupMappingPreview binds a proposed change to the current directory projection.
type GroupMappingPreview struct {
	Version string          `json:"version"`
	Changes []MappingChange `json:"changes"`
}

type directoryAssignment struct {
	ID           uuid.UUID
	Role         ProvisionedRole
	CustomRoleID uuid.UUID
	Source       string
	Limited      bool
	Groups       []uuid.UUID
}

func (a directoryAssignment) choice() GroupMappingChoice {
	choice := GroupMappingChoice{Role: a.Role, CustomRoleID: a.CustomRoleID, Scope: MappingScope{Limited: a.Limited, GroupIDs: a.Groups}.Normalise()}
	if choice.CustomRoleID != uuid.Nil {
		choice.Role = ""
	}
	return choice
}

func (a directoryAssignment) sameRole(b directoryAssignment) bool {
	return a.Role == b.Role && a.CustomRoleID == b.CustomRoleID
}
func (a directoryAssignment) equal(b directoryAssignment) bool {
	return a.sameRole(b) && a.Source == b.Source && a.Limited == b.Limited && slices.Equal(a.Groups, b.Groups)
}

type directoryMapping struct {
	Group string
	directoryAssignment
}

type directoryMember struct {
	User, Identity, SCIM               uuid.UUID
	Active, Enabled, Removed, Reserved bool
	Current                            []directoryAssignment
	Matches                            []directoryMapping
	// Neither display text nor audit retention is part of the authority version.
	UserName    string  `json:"-"`
	DisplayName *string `json:"-"`
}

// Collect assignments and matches separately: a person with two assignments
// and three memberships must appear once, not as six independent changes.
func directoryMembers(ctx context.Context, tx pgx.Tx, connection uuid.UUID, group string, identities []string) ([]directoryMember, error) {
	rows, err := tx.Query(ctx, `SELECT s.user_id,s.oidc_identity_id,s.id,s.active,u.state='active',u.removed_at IS NOT NULL,
 EXISTS(SELECT FROM oidc_emergency_selectors e WHERE e.connection_id=s.connection_id AND (e.subject=s.oidc_subject OR e.protected_user_id=u.id)),
 (SELECT jsonb_agg(jsonb_build_object('ID',a.id,'Role',a.role,'CustomRoleID',a.custom_role_id,'Source',a.role_source,'Limited',a.limited,
 'Groups',ARRAY(SELECT group_id FROM access_assignment_groups WHERE assignment_id=a.id ORDER BY group_id)) ORDER BY a.role COLLATE "C",a.custom_role_id,a.id)
 FROM access_assignments a WHERE a.user_id=u.id),
 (SELECT jsonb_agg(jsonb_build_object('Group',gm.external_group_id,'Role',m.role,'CustomRoleID',m.custom_role_id,'Limited',m.limited,
 'Groups',ARRAY(SELECT g.group_id FROM access_mapping_groups g WHERE g.connection_id=gm.connection_id AND g.external_group_id=gm.external_group_id ORDER BY g.group_id)) ORDER BY gm.external_group_id COLLATE "C")
 FROM scim_group_memberships gm LEFT JOIN scim_group_role_mappings m USING(connection_id,external_group_id)
 WHERE gm.connection_id=s.connection_id AND gm.scim_identity_id=s.id),s.user_name,u.display_name
 FROM scim_identities s JOIN users u ON u.id=s.user_id
 WHERE s.connection_id=$1 AND (s.id=ANY($3::uuid[]) OR ($2<>'' AND EXISTS(SELECT FROM scim_group_memberships target
 WHERE target.connection_id=s.connection_id AND target.external_group_id=$2 AND target.scim_identity_id=s.id)))
 ORDER BY s.user_id,s.id`, connection, group, identities)
	if err != nil {
		return nil, ErrUnavailable
	}
	members, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (directoryMember, error) {
		var m directoryMember
		err := r.Scan(&m.User, &m.Identity, &m.SCIM, &m.Active, &m.Enabled, &m.Removed, &m.Reserved, &m.Current, &m.Matches, &m.UserName, &m.DisplayName)
		return m, err
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	for i, m := range members {
		if i > 0 && members[i-1].User == m.User {
			return nil, ErrConflict
		}
	}
	return members, nil
}

// projected replaces local authority, never adds to it. Fleet wins only
// within a single role. Keep an empty limited union distinct from fleet.
func (member directoryMember) projected(group string, choice GroupMappingChoice) ([]directoryAssignment, error) {
	if member.Reserved {
		return nil, ErrConflict
	}
	for _, a := range member.Current {
		role := string(a.Role)
		if protectedSCIMRole(&role) || a.Source == "emergency" {
			return nil, ErrLastOwner
		}
	}
	type key struct {
		role   ProvisionedRole
		custom uuid.UUID
	}
	byRole := make(map[key]directoryAssignment)
	for _, match := range member.Matches {
		a := match.directoryAssignment
		if group != "" && group == match.Group {
			a = directoryAssignment{Role: choice.storedRole(), CustomRoleID: choice.CustomRoleID, Limited: choice.Scope.Limited, Groups: choice.Scope.GroupIDs}
		}
		if a.Role == "" {
			continue
		}
		if err := a.choice().validate(); err != nil {
			return nil, err
		}
		k := key{a.Role, a.CustomRoleID}
		prior, exists := byRole[k]
		if exists && !prior.Limited {
			continue
		}
		a.Source = "scim"
		if a.Limited {
			a.Groups = append(prior.Groups, a.Groups...)
		} else {
			a.Groups = nil
		}
		byRole[k] = a
	}
	next := make([]directoryAssignment, 0, len(byRole))
	for _, a := range byRole {
		a.Groups = a.choice().Scope.GroupIDs
		next = append(next, a)
	}
	slices.SortFunc(next, func(a, b directoryAssignment) int {
		if a.Role != b.Role {
			return strings.Compare(string(a.Role), string(b.Role))
		}
		return compareUUID(a.CustomRoleID, b.CustomRoleID)
	})
	return next, nil
}

func (member directoryMember) changed(next []directoryAssignment) bool {
	return !slices.EqualFunc(member.Current, next, directoryAssignment.equal)
}

func readMapping(ctx context.Context, tx pgx.Tx, connection uuid.UUID, group string) (GroupMappingChoice, error) {
	var a directoryAssignment
	var custom uuid.NullUUID
	err := tx.QueryRow(ctx, `SELECT role,custom_role_id,limited,ARRAY(SELECT group_id FROM access_mapping_groups WHERE connection_id=$1 AND external_group_id=$2 ORDER BY group_id)
 FROM scim_group_role_mappings WHERE connection_id=$1 AND external_group_id=$2`, connection, group).Scan(&a.Role, &custom, &a.Limited, &a.Groups)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return GroupMappingChoice{}, ErrUnavailable
	}
	a.CustomRoleID = custom.UUID
	return a.choice(), nil
}

// Admission and later reconciliation both check published revisions. Writers
// hold the roster lease until the mapping and every affected assignment commit.
func checkScopeGroups(ctx context.Context, tx pgx.Tx, scope MappingScope) error {
	if len(scope.GroupIDs) == 0 {
		return nil
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_groups g JOIN device_group_revisions r ON r.group_id=g.id AND r.revision=g.current_revision
 WHERE g.id=ANY($1::uuid[]) AND r.protected_target_eligible`, scope.GroupIDs).Scan(&count); err != nil {
		return ErrUnavailable
	}
	if count != len(scope.GroupIDs) {
		return ErrConflict
	}
	return nil
}

func mappingPreview(ctx context.Context, tx pgx.Tx, connection uuid.UUID, group string, choice GroupMappingChoice, lock bool) (GroupMappingPreview, GroupMappingChoice, error) {
	var preview GroupMappingPreview
	current, err := readMapping(ctx, tx, connection, group)
	if err != nil {
		return preview, current, err
	}
	if err := checkScopeGroups(ctx, tx, choice.Scope); err != nil {
		return preview, current, err
	}
	var revision int64
	if choice.CustomRoleID != uuid.Nil {
		// Even an empty mapping is a reference. Serialise its creation against
		// retirement and reject a role edited since preview.
		query := `SELECT revision FROM custom_roles WHERE id=$1 AND retired_at IS NULL`
		if lock {
			query += ` FOR SHARE`
		}
		if err := tx.QueryRow(ctx, query, choice.CustomRoleID).Scan(&revision); errors.Is(err, pgx.ErrNoRows) {
			return preview, current, ErrConflict
		} else if err != nil {
			return preview, current, ErrUnavailable
		}
	}
	members, err := directoryMembers(ctx, tx, connection, group, nil)
	if err != nil {
		return preview, current, err
	}
	encoded, err := json.Marshal([]any{connection, group, current, members, choice, revision})
	if err != nil {
		return preview, current, ErrUnavailable
	}
	digest := sha256.Sum256(encoded)
	preview.Version = hex.EncodeToString(digest[:])
	preview.Changes, err = projectMappingChanges(members, group, choice)
	return preview, current, err
}

// PreviewGroupMapping reads the active connection, mappings and members in one snapshot.
func (service *Service) PreviewGroupMapping(ctx context.Context, group string, choice GroupMappingChoice) (GroupMappingPreview, error) {
	var preview GroupMappingPreview
	if service == nil || service.pool == nil || strings.TrimSpace(group) == "" {
		return preview, ErrInvalidRequest
	}
	if err := choice.validate(); err != nil {
		return preview, err
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return preview, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var connection uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM oidc_connections WHERE state='active'`).Scan(&connection)
	if errors.Is(err, pgx.ErrNoRows) {
		return preview, ErrNotFound
	}
	if err != nil {
		return preview, ErrUnavailable
	}
	preview, _, err = mappingPreview(ctx, tx, connection, group, choice, false)
	return preview, err
}

// MatchesCurrentMapping checks the complete assignment set under the sign-in
// transaction's user lock. It never repairs a missing role during sign-in.
func MatchesCurrentMapping(ctx context.Context, tx pgx.Tx, connection, identity, user uuid.UUID) (bool, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM scim_identities WHERE connection_id=$1 AND oidc_identity_id=$2 AND user_id=$3 AND active`, connection, identity, user).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	members, err := directoryMembers(ctx, tx, connection, "", []string{id})
	if err != nil || len(members) != 1 {
		return false, err
	}
	m := members[0]
	next, err := m.projected("", GroupMappingChoice{})
	return err == nil && len(next) > 0 && !m.changed(next), err
}
