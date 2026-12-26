package accessread

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// The picker searches source data in the current directory namespace only.
// It shares the People page bound and cursor, but does not add personal data
// to searches made through the ordinary People list or delegated reads.
func (service *Service) listDirectoryPeople(ctx context.Context, tx pgx.Tx, query UserQuery, afterID pgtype.UUID, afterCreatedAt pgtype.Timestamptz) ([]accessUserLifecycleRow, error) {
	rows, err := tx.Query(ctx, `
SELECT u.id, a.role, u.state, u.created_at, u.disabled_at, s.user_name
FROM scim_identities s
JOIN oidc_connections c ON c.id=s.connection_id AND c.state='active' AND c.issuer=s.oidc_issuer
JOIN oidc_identities i ON i.id=s.oidc_identity_id AND i.state='active' AND i.connection_id=c.id AND i.issuer=c.issuer
JOIN users u ON u.id=s.user_id AND u.id=i.user_id
LEFT JOIN access_assignments a ON a.user_id=u.id
WHERE s.active AND u.removed_at IS NULL
  AND ($1='' OR a.role=$1)
  AND ($2='' OR u.state=$2)
  AND ($3='' OR s.user_name ILIKE '%' || $3 || '%' ESCAPE '\' OR u.display_name ILIKE '%' || $3 || '%' ESCAPE '\')
  AND ($4::uuid IS NULL
       OR ($6 AND (u.created_at,u.id) > ($5::timestamptz,$4))
       OR (NOT $6 AND (u.created_at,u.id) < ($5::timestamptz,$4)))
ORDER BY CASE WHEN $6 THEN u.created_at END ASC, CASE WHEN $6 THEN u.id END ASC,
         u.created_at DESC, u.id DESC
LIMIT $7`, query.Role, query.State, escapeLike(query.Search), afterID, afterCreatedAt, query.Direction == "asc", service.queryLimit())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (accessUserLifecycleRow, error) {
		var result accessUserLifecycleRow
		err := row.Scan(&result.ID, &result.Role, &result.State, &result.CreatedAt, &result.DisabledAt, &result.DirectoryUsername)
		return result, err
	})
}
