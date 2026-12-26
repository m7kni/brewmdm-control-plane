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
	return SearchLibraryScoped(ctx, tx, search, limit, Scope{})
}

// SearchLibraryScoped filters entries to items assigned to at least one
// visible device before matching and pagination when scope.Restricted is true.
func SearchLibraryScoped(ctx context.Context, tx pgx.Tx, search string, limit uint64, scope Scope) (SearchPage, error) {
	var rows pgx.Rows
	var err error
	if !scope.Restricted {
		rows, err = tx.Query(ctx, `WITH profile_heads AS (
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
	} else {
		rows, err = tx.Query(ctx, visibleProfilesCTESQL("$3", "$4", "$5", "$6")+`, profile_heads AS (
    SELECT DISTINCT ON (p.profile_identifier) p.id, p.profile_identifier, p.display_name
    FROM mdm_profiles p
    JOIN visible_profile_rows vp ON vp.profile_id = p.id
    LEFT JOIN mdm_profile_library_revisions library ON library.profile_id = p.id
    ORDER BY p.profile_identifier, library.revision DESC NULLS LAST, p.created_at DESC, p.id DESC
  ), entries AS (
    SELECT 'profile' AS kind, id, profile_identifier AS identifier,
           COALESCE(NULLIF(display_name, ''), profile_identifier) AS name FROM profile_heads
    UNION ALL
    SELECT 'declaration', d.id, d.identifier, COALESCE(d.display_name, d.identifier)
    FROM mdm_declarations d
    JOIN mdm_declaration_revisions r ON r.id = d.current_revision_id AND r.declaration_id = d.id
    WHERE `+operatorDeclarationPredicate()+`
      AND (
        EXISTS (SELECT 1 FROM mdm_declaration_assignments a JOIN active e ON e.id = a.enrolment_id WHERE a.declaration_id = d.id)
        OR EXISTS (
          SELECT 1 FROM mdm_cohort_target_heads t
          JOIN active e ON e.id = t.enrolment_id AND e.authentication_generation = t.authentication_generation
          JOIN mdm_cohort_desired_revisions rev ON rev.id = t.effective_revision_id
          WHERE t.desired_present AND (rev.body ->> 'declarationId')::uuid = d.id
        )
      )
  )
  SELECT kind, id::text, name FROM entries
  WHERE strpos(lower(name), lower($1)) > 0 OR strpos(lower(identifier), lower($1)) > 0
     OR strpos(id::text, lower($1)) > 0
  ORDER BY lower(name), kind, id LIMIT $2`, search, limit+1, scope.UserID, scope.Qualified, standingMacPayloadExclusions, standingIOSPayloadExclusions)
	}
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
