package builderread

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// ProfileRevision is metadata about an exact stored profile body. CreatedAt
// records storage time, not delivery time. Author is the recorded saving
// user's display name, when available; it is never inferred from a delivery.
// Reinstall is the choice recorded when the file was numbered as a library
// revision: whether devices that held an earlier revision were to move to it.
// It is null for a file that no library revision numbers.
type ProfileRevision struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	Author    *string   `json:"author"`
	Reinstall *bool     `json:"reinstall"`
}

// ProfileRevisions keeps the exact requested id, even when a byte-identical
// copy is represented by its earlier record in the list of recorded files.
type ProfileRevisions struct {
	Status     string            `json:"status"`
	Identifier string            `json:"identifier"`
	Profile    ProfileRevision   `json:"profile"`
	Revisions  []ProfileRevision `json:"revisions"`
}

// ReadProfileRevisionsScoped reads stored metadata, not an authoring timeline.
// Every numbered library revision under the same PayloadIdentifier appears once
// with its own reinstall choice, even when a rollback re-uploads earlier bytes;
// any other distinct unnumbered raw-upload file appears once at its first
// retained row. Editor bodies and compiled output do not participate in
// raw-file history. When scope.Restricted is true, only revisions assigned to
// at least one visible device are included, and an invisible profileID returns
// ErrNotFound.
func ReadProfileRevisionsScoped(ctx context.Context, tx pgx.Tx, profileID string, scope Scope) (ProfileRevisions, error) {
	return ReadProfileRevisionPageScoped(ctx, tx, profileID, "", scope)
}

func ReadProfileRevisionPageScoped(ctx context.Context, tx pgx.Tx, profileID, before string, scope Scope) (ProfileRevisions, error) {
	anchor, err := revisionPageAnchor(before)
	if err != nil {
		return ProfileRevisions{}, err
	}
	id, err := canonicalid.Read(profileID)
	if err != nil {
		return ProfileRevisions{}, ErrInvalid
	}
	result := ProfileRevisions{Status: "complete"}
	if !scope.Restricted {
		err = tx.QueryRow(ctx, `SELECT p.id::text, p.profile_identifier, p.created_at, u.display_name, library.reinstall
FROM mdm_profiles p
LEFT JOIN mdm_profile_library_revisions library ON library.profile_id=p.id
LEFT JOIN users u ON u.id=COALESCE(p.author_user_id, library.author_user_id)
WHERE p.id=$1 AND p.source='raw_upload'`, id).Scan(&result.Profile.ID, &result.Identifier, &result.Profile.CreatedAt, &result.Profile.Author, &result.Profile.Reinstall)
	} else {
		err = tx.QueryRow(ctx, visibleProfilesCTESQL("$2", "$3", "$4", "$5")+`
SELECT p.id::text, p.profile_identifier, p.created_at, u.display_name, library.reinstall
FROM mdm_profiles p
JOIN visible_profile_rows vp ON vp.profile_id=p.id
LEFT JOIN mdm_profile_library_revisions library ON library.profile_id=p.id
LEFT JOIN users u ON u.id=COALESCE(p.author_user_id, library.author_user_id)
WHERE p.id=$1 AND p.source='raw_upload'`, id, scope.UserID, scope.Qualified, standingMacPayloadExclusions, standingIOSPayloadExclusions).Scan(&result.Profile.ID, &result.Identifier, &result.Profile.CreatedAt, &result.Profile.Author, &result.Profile.Reinstall)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ProfileRevisions{}, ErrNotFound
	}
	if err != nil {
		return ProfileRevisions{}, ErrUnavailable
	}
	result.Profile.CreatedAt = result.Profile.CreatedAt.UTC()
	var rows pgx.Rows
	if !scope.Restricted {
		rows, err = tx.Query(ctx, `WITH revisions AS (
SELECT p.id, p.created_at, COALESCE(p.author_user_id, library.author_user_id) AS author_user_id, library.reinstall, library.revision
FROM mdm_profile_library_revisions library
JOIN mdm_profiles p ON p.id=library.profile_id
WHERE library.profile_identifier=$1 AND p.source='raw_upload'
UNION ALL
SELECT unnumbered.id, unnumbered.created_at, unnumbered.author_user_id, NULL::boolean AS reinstall, NULL::integer AS revision
FROM (SELECT DISTINCT ON (p.raw_sha256) p.id, p.created_at, p.author_user_id
      FROM mdm_profiles p
      WHERE p.profile_identifier=$1 AND p.source='raw_upload'
        AND NOT EXISTS (SELECT 1 FROM mdm_profile_library_revisions library
                        JOIN mdm_profiles numbered ON numbered.id=library.profile_id
                        WHERE library.profile_identifier=$1 AND numbered.source='raw_upload' AND numbered.raw_sha256=p.raw_sha256)
      ORDER BY p.raw_sha256, p.created_at, p.id) AS unnumbered
), ordered AS (
SELECT id, created_at, author_user_id, reinstall,
       row_number() OVER (ORDER BY created_at DESC, revision DESC NULLS LAST, id DESC) AS position
FROM revisions
)
SELECT r.id::text, r.created_at, u.display_name, r.reinstall
FROM ordered r LEFT JOIN users u ON u.id=r.author_user_id
WHERE $3::uuid IS NULL OR position > (SELECT position FROM ordered WHERE id=$3)
ORDER BY position LIMIT $2`, result.Identifier, MaximumRevisions+1, anchor)
	} else {
		rows, err = tx.Query(ctx, visibleProfilesCTESQL("$4", "$5", "$6", "$7")+`, revisions AS (
SELECT p.id, p.created_at, COALESCE(p.author_user_id, library.author_user_id) AS author_user_id, library.reinstall, library.revision
FROM mdm_profile_library_revisions library
JOIN mdm_profiles p ON p.id=library.profile_id
JOIN visible_profile_rows vp ON vp.profile_id=p.id
WHERE library.profile_identifier=$1 AND p.source='raw_upload'
UNION ALL
SELECT unnumbered.id, unnumbered.created_at, unnumbered.author_user_id, NULL::boolean AS reinstall, NULL::integer AS revision
FROM (SELECT DISTINCT ON (p.raw_sha256) p.id, p.created_at, p.author_user_id
      FROM mdm_profiles p
      JOIN visible_profile_rows vp ON vp.profile_id=p.id
      WHERE p.profile_identifier=$1 AND p.source='raw_upload'
        AND NOT EXISTS (SELECT 1 FROM mdm_profile_library_revisions library
                        JOIN mdm_profiles numbered ON numbered.id=library.profile_id
                        JOIN visible_profile_rows vp2 ON vp2.profile_id=numbered.id
                        WHERE library.profile_identifier=$1 AND numbered.source='raw_upload' AND numbered.raw_sha256=p.raw_sha256)
      ORDER BY p.raw_sha256, p.created_at, p.id) AS unnumbered
), ordered AS (
SELECT id, created_at, author_user_id, reinstall,
       row_number() OVER (ORDER BY created_at DESC, revision DESC NULLS LAST, id DESC) AS position
FROM revisions
)
SELECT r.id::text, r.created_at, u.display_name, r.reinstall
FROM ordered r LEFT JOIN users u ON u.id=r.author_user_id
WHERE $3::uuid IS NULL OR position > (SELECT position FROM ordered WHERE id=$3)
ORDER BY position LIMIT $2`, result.Identifier, MaximumRevisions+1, anchor, scope.UserID, scope.Qualified, standingMacPayloadExclusions, standingIOSPayloadExclusions)
	}
	if err != nil {
		return ProfileRevisions{}, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var revision ProfileRevision
		if err := rows.Scan(&revision.ID, &revision.CreatedAt, &revision.Author, &revision.Reinstall); err != nil {
			return ProfileRevisions{}, ErrUnavailable
		}
		revision.CreatedAt = revision.CreatedAt.UTC()
		result.Revisions = append(result.Revisions, revision)
	}
	if rows.Err() != nil {
		return ProfileRevisions{}, ErrUnavailable
	}
	if len(result.Revisions) == 0 {
		if anchor.Valid {
			return ProfileRevisions{}, ErrNotFound
		}
		return ProfileRevisions{}, ErrUnavailable
	}
	if len(result.Revisions) > MaximumRevisions {
		result.Revisions = result.Revisions[:MaximumRevisions]
		result.Status = "partial"
	}
	return result, nil
}
