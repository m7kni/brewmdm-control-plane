package scim

import (
	"context"
	"errors"
	"strings"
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
	rows, err := tx.Query(ctx, `SELECT m.external_group_id,g.display_name,count(gm.scim_identity_id),m.role,g.updated_at
		FROM scim_group_role_mappings m
		LEFT JOIN scim_groups g USING (connection_id,external_group_id)
		LEFT JOIN scim_group_memberships gm USING (connection_id,external_group_id)
		WHERE m.connection_id=$1
		GROUP BY m.external_group_id,g.display_name,m.role,g.updated_at
		ORDER BY g.display_name NULLS LAST,m.external_group_id`, status.ConnectionID)
	if err != nil {
		return status, ErrUnavailable
	}
	groups, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ConsoleGroup, error) {
		var group ConsoleGroup
		err := row.Scan(&group.ExternalGroupID, &group.DisplayName, &group.MemberCount, &group.Role, &group.LastPushedAt)
		return group, err
	})
	if err != nil {
		return status, ErrUnavailable
	}
	status.Groups = groups
	return status, nil
}

// MappingChange shows the effective console role before and after a proposed mapping.
type MappingChange struct {
	UserID      uuid.UUID       `json:"userId"`
	UserName    string          `json:"userName"`
	DisplayName *string         `json:"displayName"`
	CurrentRole *string         `json:"currentRole"`
	NextRole    ProvisionedRole `json:"nextRole"`
}

// PreviewGroupMapping shows role changes for active users, taking all their
// mapped groups into account. It is a read, not an authority to save later.
func (service *Service) PreviewGroupMapping(ctx context.Context, groupID string, role ProvisionedRole) ([]MappingChange, error) {
	if strings.TrimSpace(groupID) == "" {
		return nil, ErrInvalidRequest
	}
	if !role.valid() {
		return nil, ErrInvalidRole
	}
	rows, err := service.pool.Query(ctx, `SELECT u.id,s.user_name,u.display_name,u.role,u.state='active',projected.role
		FROM scim_group_memberships target
		JOIN oidc_connections o ON o.id=target.connection_id AND o.state='active'
		JOIN scim_identities s ON s.connection_id=target.connection_id AND s.id=target.scim_identity_id
		JOIN users u ON u.id=s.user_id
		CROSS JOIN LATERAL (
			SELECT m.role FROM (
				SELECT CASE WHEN gm.external_group_id=$1 THEN $2::text ELSE mapping.role END AS role
				FROM scim_group_memberships gm
				LEFT JOIN scim_group_role_mappings mapping USING (connection_id,external_group_id)
				WHERE gm.connection_id=s.connection_id AND gm.scim_identity_id=s.id
				  AND (gm.external_group_id=$1 OR mapping.role IS NOT NULL)
			) m ORDER BY `+scimRoleOrder+` LIMIT 1
		) projected
		WHERE target.external_group_id=$1
		ORDER BY s.user_name,u.id`, groupID, string(role))
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	changes := []MappingChange{}
	for rows.Next() {
		var change MappingChange
		var active bool
		if err := rows.Scan(&change.UserID, &change.UserName, &change.DisplayName, &change.CurrentRole, &active, &change.NextRole); err != nil {
			return nil, ErrUnavailable
		}
		if protectedSCIMRole(change.CurrentRole) {
			return nil, ErrLastOwner
		}
		if active && (change.CurrentRole == nil || *change.CurrentRole != string(change.NextRole)) {
			changes = append(changes, change)
		}
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return changes, nil
}
