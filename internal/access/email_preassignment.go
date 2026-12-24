package access

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// An email assignment must not become an indirect way to grant Owner.
func canChangeRoleWhileEmailPending(role authz.Role) bool { return role != authz.Owner }

func lockPendingEmail(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, issuer string, index []byte) (existingBinding, bool, error) {
	var binding existingBinding
	var role *string
	var active bool
	err := tx.QueryRow(ctx, `
SELECT u.id, u.role, u.custom_role_id, u.role_source, u.state='active' AND u.removed_at IS NULL
FROM oidc_email_preassignments p JOIN users u ON u.id=p.user_id
WHERE p.connection_id=$1 AND p.issuer=$2 AND p.email_blind_index=$3
FOR UPDATE OF u`, connectionID, issuer, index).Scan(&binding.userID, &role, &binding.customRoleID, &binding.roleSource, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		// An address already projected on a bound account is not a request
		// to extend or replace that account's authority. It can be managed
		// by subject or through the existing person row instead.
		var alreadyUsed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_email_identities WHERE blind_index_version=1 AND blind_index=$1 AND state IN ('active','verified'))`, index).Scan(&alreadyUsed); err != nil {
			return existingBinding{}, false, ErrUnavailable
		}
		if alreadyUsed {
			return existingBinding{}, false, ErrConflict
		}
		return existingBinding{}, false, nil
	}
	if err != nil {
		return existingBinding{}, false, ErrUnavailable
	}
	if !active || role == nil {
		return existingBinding{}, true, ErrConflict
	}
	binding.role = *role
	return binding, true, nil
}

func hasPendingEmail(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (bool, error) {
	var pending bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM oidc_email_preassignments WHERE user_id=$1)`, userID).Scan(&pending)
	return pending, err
}
