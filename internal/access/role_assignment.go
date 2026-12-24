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

// roleEditEvidence runs under the already locked subject. A temporary preset
// override on a managed user is not a directory mapping. Keep the existing
// role-change audit and management source, but forget any superseded pointer.
func (service *Service) roleEditEvidence(ctx context.Context, tx pgx.Tx, actor, user uuid.UUID, role authz.Role, custom uuid.UUID, directoryEligible bool) (uuid.NullUUID, string, error) {
	var connection uuid.UUID
	var identity uuid.NullUUID
	var pending, managed bool
	err := tx.QueryRow(ctx, `SELECT c.id,i.id,
 EXISTS(SELECT 1 FROM oidc_email_preassignments p WHERE p.user_id=$1 AND p.connection_id=c.id AND p.issuer=c.issuer),
 EXISTS(SELECT 1 FROM scim_identities s WHERE s.user_id=$1 AND s.connection_id=c.id)
 FROM oidc_connections c LEFT JOIN oidc_identities i ON i.connection_id=c.id AND i.issuer=c.issuer AND i.user_id=$1 AND i.state='active'
 WHERE c.state='active'`, user).Scan(&connection, &identity, &pending, &managed)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.NullUUID{}, RoleSourceLocal, nil
	}
	if err != nil {
		return uuid.NullUUID{}, "", ErrUnavailable
	}
	if managed && directoryEligible {
		return uuid.NullUUID{}, "scim", nil
	}
	if pending && identity.Valid {
		return uuid.NullUUID{}, "", ErrConflict
	}
	if !pending && !identity.Valid {
		return uuid.NullUUID{}, RoleSourceLocal, nil
	}
	id, err := audit.AppendRoleAssignment(ctx, tx, service.appender, audit.RoleAssignment{Actor: actor, User: user, Source: "edit", Connection: connection, Identity: identity.UUID, Role: role, CustomRole: custom})
	if err != nil {
		return uuid.NullUUID{}, "", fmt.Errorf("%w: append role edit: %w", ErrUnavailable, err)
	}
	return uuid.NullUUID{UUID: id, Valid: true}, RoleSourceLocal, nil
}
