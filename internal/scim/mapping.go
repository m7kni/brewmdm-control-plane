package scim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// GroupMappingChoice applies one preset and its own scope to a directory group.
type GroupMappingChoice struct {
	Role  ProvisionedRole `json:"role"`
	Scope MappingScope    `json:"scope"`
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
	if !choice.Role.valid() || choice.Role == RoleAdmin && choice.Scope.Limited {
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

// GroupMappingPreview binds a proposed change to the current directory projection.
type GroupMappingPreview struct {
	Version string          `json:"version"`
	Changes []MappingChange `json:"changes"`
}

type directoryMapping struct {
	Group   string
	Role    ProvisionedRole
	Limited bool
	Groups  []uuid.UUID
}

type directoryMember struct {
	User, Identity, SCIM     uuid.UUID
	Active, Enabled, Removed bool
	Assignment, Custom       uuid.NullUUID
	Role                     *string
	Source                   *string
	Scope                    MappingScope
	Matches                  []directoryMapping
	// Neither display text nor audit retention is part of the authority version.
	UserName    string  `json:"-"`
	DisplayName *string `json:"-"`
}

// Read the same inputs for preview, reconciliation and first use. Include even
// unmapped memberships: a new mapping can be configured before its first push.
func directoryMembers(ctx context.Context, tx pgx.Tx, connection uuid.UUID, group string, identities []string) ([]directoryMember, error) {
	rows, err := tx.Query(ctx, `SELECT s.user_id,s.oidc_identity_id,s.id,s.active,u.state='active',u.removed_at IS NOT NULL,
 a.id,a.custom_role_id,a.role,a.role_source,coalesce(a.limited,false),
 ARRAY(SELECT group_id FROM access_assignment_groups WHERE assignment_id=a.id ORDER BY group_id),
 (SELECT jsonb_agg(jsonb_build_object('Group',gm.external_group_id,'Role',coalesce(m.role,''),'Limited',coalesce(m.limited,false),
 'Groups',ARRAY(SELECT g.group_id FROM access_mapping_groups g WHERE g.connection_id=gm.connection_id AND g.external_group_id=gm.external_group_id ORDER BY g.group_id)) ORDER BY gm.external_group_id COLLATE "C")
 FROM scim_group_memberships gm LEFT JOIN scim_group_role_mappings m USING(connection_id,external_group_id)
 WHERE gm.connection_id=s.connection_id AND gm.scim_identity_id=s.id),s.user_name,u.display_name
 FROM scim_identities s JOIN users u ON u.id=s.user_id LEFT JOIN access_assignments a ON a.user_id=u.id
 WHERE s.connection_id=$1 AND (s.id=ANY($3::uuid[]) OR ($2<>'' AND EXISTS(SELECT FROM scim_group_memberships target
 WHERE target.connection_id=s.connection_id AND target.external_group_id=$2 AND target.scim_identity_id=s.id)))
 ORDER BY s.user_id,s.id,a.id`, connection, group, identities)
	if err != nil {
		return nil, ErrUnavailable
	}
	members, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (directoryMember, error) {
		var m directoryMember
		err := r.Scan(&m.User, &m.Identity, &m.SCIM, &m.Active, &m.Enabled, &m.Removed, &m.Assignment, &m.Custom, &m.Role, &m.Source, &m.Scope.Limited, &m.Scope.GroupIDs, &m.Matches, &m.UserName, &m.DisplayName)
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

func (member directoryMember) winner(group string, choice GroupMappingChoice) (ProvisionedRole, MappingScope, error) {
	var matches []DirectoryGroupMatch
	scopes := map[MappingKey]MappingScope{}
	for _, m := range member.Matches {
		key := MappingKey{ExternalGroupID: m.Group}
		scope := MappingScope{Limited: m.Limited, GroupIDs: m.Groups}
		if m.Group == group && group != "" {
			m.Role, scope = choice.Role, choice.Scope
		}
		if m.Role == "" {
			continue
		}
		if err := (GroupMappingChoice{Role: m.Role, Scope: scope.Normalise()}).validate(); err != nil {
			return "", MappingScope{}, err
		}
		matches = append(matches, DirectoryGroupMatch{Key: key, Role: m.Role})
		scopes[key] = scope
	}
	role, winners := ProjectWinningMappings(matches)
	keys := make([]MappingKey, len(winners))
	for i, w := range winners {
		keys[i] = w.Key
	}
	return role, combineWinningScopes(keys, scopes), nil
}

func (member directoryMember) changed(role ProvisionedRole, scope MappingScope) bool {
	if member.Role == nil {
		return role != ""
	}
	return *member.Role != string(role) || member.Source == nil || *member.Source != "scim" || !member.Scope.Equal(scope)
}

func readMapping(ctx context.Context, tx pgx.Tx, connection uuid.UUID, group string) (GroupMappingChoice, error) {
	var current GroupMappingChoice
	err := tx.QueryRow(ctx, `SELECT role,limited,ARRAY(SELECT group_id FROM access_mapping_groups WHERE connection_id=$1 AND external_group_id=$2 ORDER BY group_id)
 FROM scim_group_role_mappings WHERE connection_id=$1 AND external_group_id=$2`, connection, group).Scan(&current.Role, &current.Scope.Limited, &current.Scope.GroupIDs)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return current, ErrUnavailable
	}
	return current, nil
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

func mappingPreview(ctx context.Context, tx pgx.Tx, connection uuid.UUID, group string, choice GroupMappingChoice) (GroupMappingPreview, GroupMappingChoice, error) {
	var preview GroupMappingPreview
	current, err := readMapping(ctx, tx, connection, group)
	if err != nil {
		return preview, current, err
	}
	if err := checkScopeGroups(ctx, tx, choice.Scope); err != nil {
		return preview, current, err
	}
	members, err := directoryMembers(ctx, tx, connection, group, nil)
	if err != nil {
		return preview, current, err
	}
	encoded, err := json.Marshal([]any{connection, group, current, members})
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
	preview, _, err = mappingPreview(ctx, tx, connection, group, choice)
	return preview, err
}

// MatchesCurrentMapping rechecks the pending preset and its complete scope
// under the sign-in transaction's user lock. It never repairs an assignment.
func MatchesCurrentMapping(ctx context.Context, tx pgx.Tx, connection, identity, user uuid.UUID, preset authz.Role) (bool, error) {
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
	role, scope, err := m.winner("", GroupMappingChoice{})
	return err == nil && role != "" && string(role) == string(preset) && !m.changed(role, scope), err
}
