package access

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A role edit supersedes the assignment evidence. A scope-only edit keeps it.
func (service *Service) roleEditEvidence(ctx context.Context, tx pgx.Tx, actor, user uuid.UUID, role authz.Role, custom uuid.UUID) (uuid.NullUUID, error) {
	var connection uuid.UUID
	var identity uuid.NullUUID
	var pending bool
	err := tx.QueryRow(ctx, `SELECT c.id,i.id,
 EXISTS(SELECT 1 FROM oidc_email_preassignments p WHERE p.user_id=$1 AND p.connection_id=c.id AND p.issuer=c.issuer)
 FROM oidc_connections c LEFT JOIN oidc_identities i ON i.connection_id=c.id AND i.issuer=c.issuer AND i.user_id=$1 AND i.state='active'
 WHERE c.state='active'`, user).Scan(&connection, &identity, &pending)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.NullUUID{}, nil
	}
	if err != nil {
		return uuid.NullUUID{}, ErrUnavailable
	}
	if pending && identity.Valid {
		return uuid.NullUUID{}, ErrConflict
	}
	if !pending && !identity.Valid {
		return uuid.NullUUID{}, nil
	}
	id, err := audit.AppendRoleAssignment(ctx, tx, service.appender, audit.RoleAssignment{Actor: actor, User: user, Source: "edit", Connection: connection, Identity: identity.UUID, Role: role, CustomRole: custom})
	if err != nil {
		return uuid.NullUUID{}, fmt.Errorf("%w: append role edit: %w", ErrUnavailable, err)
	}
	return uuid.NullUUID{UUID: id, Valid: true}, nil
}
