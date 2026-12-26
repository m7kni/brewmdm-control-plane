package scim

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ConsoleStatus contains setup metadata only. The credential itself is write-only.
type ConsoleStatus struct {
	ConnectionID    uuid.UUID      `json:"-"`
	BearerCreatedAt *time.Time     `json:"bearerCreatedAt"`
	Groups          []ConsoleGroup `json:"groups"`
}

// ConsoleGroup is a pushed group or a mapping still waiting for the provider.
type ConsoleGroup struct {
	ExternalGroupID string          `json:"externalGroupId"`
	DisplayName     *string         `json:"displayName"`
	MemberCount     int64           `json:"memberCount"`
	Role            ProvisionedRole `json:"role"`
	Scope           MappingScope    `json:"scope"`
	LastPushedAt    *time.Time      `json:"lastPushedAt"`
}

// ReadConsoleStatus reads the active connection and its mappings in one snapshot.
func (service *Service) ReadConsoleStatus(ctx context.Context) (ConsoleStatus, error) {
	status := ConsoleStatus{Groups: []ConsoleGroup{}}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return status, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	err = tx.QueryRow(ctx, `SELECT o.id,c.created_at FROM oidc_connections o
		LEFT JOIN scim_bearer_credentials c ON c.connection_id=o.id AND c.state='active'
		WHERE o.state='active'`).Scan(&status.ConnectionID, &status.BearerCreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return status, nil
	}
	if err != nil {
		return status, ErrUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT m.external_group_id,g.display_name,count(gm.scim_identity_id),m.role,g.updated_at,m.limited,
        ARRAY(SELECT group_id FROM access_mapping_groups WHERE connection_id=m.connection_id AND external_group_id=m.external_group_id ORDER BY group_id)
		FROM scim_group_role_mappings m
		LEFT JOIN scim_groups g USING (connection_id,external_group_id)
		LEFT JOIN scim_group_memberships gm USING (connection_id,external_group_id)
		WHERE m.connection_id=$1
		GROUP BY m.connection_id,m.external_group_id,g.display_name,m.role,g.updated_at,m.limited
		ORDER BY g.display_name NULLS LAST,m.external_group_id`, status.ConnectionID)
	if err != nil {
		return status, ErrUnavailable
	}
	groups, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ConsoleGroup, error) {
		var group ConsoleGroup
		err := row.Scan(&group.ExternalGroupID, &group.DisplayName, &group.MemberCount, &group.Role, &group.LastPushedAt, &group.Scope.Limited, &group.Scope.GroupIDs)
		group.Scope = group.Scope.Normalise()
		return group, err
	})
	if err != nil {
		return status, ErrUnavailable
	}
	status.Groups = groups
	return status, nil
}

// MappingChange includes manual assignments that will pass to directory control,
// even if the preset does not change. A nil current scope means no assignment.
type MappingChange struct {
	UserID              uuid.UUID       `json:"userId"`
	UserName            string          `json:"userName"`
	DisplayName         *string         `json:"displayName"`
	Active              bool            `json:"active"`
	CurrentRole         *string         `json:"currentRole"`
	CurrentCustomRoleID uuid.NullUUID   `json:"currentCustomRoleId"`
	CurrentSource       *string         `json:"currentSource"`
	CurrentScope        *MappingScope   `json:"currentScope"`
	NextRole            ProvisionedRole `json:"nextRole"`
	NextScope           MappingScope    `json:"nextScope"`
}

// Include disabled members whose assignment would take effect on reinstatement.
func projectMappingChanges(members []directoryMember, group string, choice GroupMappingChoice) ([]MappingChange, error) {
	changes := []MappingChange{}
	for _, m := range members {
		if m.Removed {
			return nil, ErrConflict
		}
		if protectedSCIMRole(m.Role) {
			return nil, ErrLastOwner
		}
		next, scope, err := m.winner(group, choice)
		if err != nil {
			return nil, err
		}
		if !m.changed(next, scope) {
			continue
		}
		var current *MappingScope
		if m.Role != nil {
			current = &m.Scope
		}
		changes = append(changes, MappingChange{
			UserID: m.User, UserName: m.UserName, DisplayName: m.DisplayName, Active: m.Active && m.Enabled,
			CurrentRole: m.Role, CurrentSource: m.Source, CurrentCustomRoleID: m.Custom, CurrentScope: current,
			NextRole: next, NextScope: scope,
		})
	}
	return changes, nil
}
