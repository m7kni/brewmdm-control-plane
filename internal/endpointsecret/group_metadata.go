package endpointsecret

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// GroupMetadata identifies an active secret assigned directly to the requested
// group. Its projection has no environment name, targets, revision or value.
type GroupMetadata struct {
	ID, Name string
}

// ListGroupMetadata commits a sensitive metadata read fact before returning a
// bounded group-matched projection. It uses the same persisted session authority
// and audit custody as the standalone secret list, including for empty reads.
// baseItemBytes is the caller's per-item JSON overhead, excluding the contents
// of the UUID and label strings. Only rows fitting the remaining wire budget
// contribute to the audit count or leave this service.
func (service *Service) ListGroupMetadata(ctx context.Context, session auth.Session, group string, pageItems, remaining, baseItemBytes uint64) ([]GroupMetadata, bool, error) {
	groupID, err := canonicalID(group)
	limits, limitErr := adminapi.LimitsV1()
	if limitErr != nil {
		return nil, false, ErrUnavailable
	}
	if err != nil || pageItems == 0 || pageItems > limits.PageItems || remaining > limits.ResponseBytes || baseItemBytes > limits.ResponseBytes {
		return nil, false, ErrInvalid
	}
	var result []GroupMetadata
	var truncated bool
	err = service.withTx(ctx, session, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH candidates AS (
				SELECT secret.id, CASE WHEN octet_length(secret.display_name) <= $3::bigint THEN secret.display_name END AS display_name
				FROM endpoint_secret_group_targets target
				JOIN endpoint_secrets secret ON secret.id = target.secret_id
				WHERE target.group_id = $1 AND secret.deleted_at IS NULL AND secret.current_revision_id IS NOT NULL
				ORDER BY target.secret_id LIMIT $2
			)
			SELECT id::text,
				CASE WHEN sum(coalesce(octet_length(display_name), 0)) OVER (ORDER BY id ROWS UNBOUNDED PRECEDING) <= $3 THEN display_name END
			FROM candidates ORDER BY id`, groupID, pageItems+1, remaining)
		if err != nil {
			return err
		}
		defer rows.Close()
		var count uint64
		for rows.Next() {
			if count == pageItems {
				truncated = true
				break
			}
			count++
			var item GroupMetadata
			var name *string
			if err := rows.Scan(&item.ID, &name); err != nil {
				return err
			}
			base := baseItemBytes + uint64(len(item.ID))
			if name == nil || base > remaining || uint64(len(*name)) > remaining-base {
				truncated = true
				continue
			}
			encoded, err := json.Marshal(*name)
			if err != nil {
				return err
			}
			quoted, err := unquotedBytes(encoded)
			if err != nil {
				return err
			}
			cost := base + quoted // String quotes are in baseItemBytes.
			if cost > remaining {
				truncated = true
				continue
			}
			remaining -= cost
			item.Name = *name
			result = append(result, item)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// Use the existing closed list fact. Only the number of returned rows
		// is recorded, not group or secret names, or any overflow count.
		entry, err := audit.NewEndpointSecretMetadataList(session.UserID, len(result))
		if err != nil {
			return err
		}
		return service.audit.Append(ctx, tx, entry)
	})
	if err != nil {
		return nil, false, err
	}
	return result, truncated, nil
}

// unquotedBytes returns the length of a JSON string encoding without its two
// quotes. A shorter encoding is not a JSON string and is refused, so the
// subtraction cannot wrap.
func unquotedBytes(encoded []byte) (uint64, error) {
	size := uint64(len(encoded))
	if size < 2 {
		return 0, errors.New("endpointsecret: encoded group metadata name is not a JSON string")
	}
	return size - 2, nil
}
