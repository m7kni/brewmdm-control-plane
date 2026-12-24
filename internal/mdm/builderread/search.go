package builderread

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// SearchItem identifies a current Library entry without payload or target data.
type SearchItem struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// SearchPage is the bounded set of matches for one palette query.
type SearchPage struct {
	Items     []SearchItem `json:"items"`
	Truncated bool         `json:"truncated"`
}

// SearchLibrary matches the visible Library name, identifier or ID before the
// result limit applies. The caller holds fleet.read in the supplied transaction.
func SearchLibrary(ctx context.Context, tx pgx.Tx, search string, limit uint64) (SearchPage, error) {
	rows, err := tx.Query(ctx, `WITH profile_heads AS (
    SELECT DISTINCT ON (p.profile_identifier) p.id, p.profile_identifier, p.display_name
    FROM mdm_profiles p WHERE p.source <> 'layer_compiled' AND p.archived_at IS NULL
    ORDER BY p.profile_identifier, p.created_at DESC, p.id DESC
  ), entries AS (
    SELECT 'profile' AS kind, id, profile_identifier AS identifier,
           COALESCE(NULLIF(display_name, ''), profile_identifier) AS name FROM profile_heads
    UNION ALL
    SELECT 'declaration', d.id, d.identifier, COALESCE(d.display_name, d.identifier)
    FROM mdm_declarations d
    JOIN mdm_declaration_revisions r ON r.id = d.current_revision_id AND r.declaration_id = d.id
    WHERE `+operatorDeclarationPredicate()+`
  )
  SELECT kind, id::text, name FROM entries
  WHERE strpos(lower(name), lower($1)) > 0 OR strpos(lower(identifier), lower($1)) > 0
     OR strpos(id::text, lower($1)) > 0
  ORDER BY lower(name), kind, id LIMIT $2`, search, limit+1)
	if err != nil {
		return SearchPage{}, ErrUnavailable
	}
	defer rows.Close()
	page := SearchPage{Items: []SearchItem{}}
	for rows.Next() {
		var item SearchItem
		if err := rows.Scan(&item.Kind, &item.ID, &item.Name); err != nil {
			return SearchPage{}, ErrUnavailable
		}
		page.Items = append(page.Items, item)
	}
	if rows.Err() != nil {
		return SearchPage{}, ErrUnavailable
	}
	if uint64(len(page.Items)) > limit {
		page.Items = page.Items[:limit]
		page.Truncated = true
	}
	return page, nil
}
