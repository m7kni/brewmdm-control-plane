package profiles

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// libraryOperationKey scopes a caller's idempotency key to its credential, so
// two credentials of one issuer never share a retry.
func libraryOperationKey(session auth.Session, key string) string {
	if session.AgentGrant != nil {
		return session.AgentGrant.TokenID.String() + "\x00" + key
	}
	return key
}

// RecordLibraryRevision numbers a raw upload that an authoring path has just
// stored as the next revision of its library profile. Imports and
// replacements number their own files; the direct and layered uploads use this
// so that the profile they store can be replaced from its page. The same file
// under one identifier is numbered once. An identifier that a profile editor
// owns is not a library profile. Such an upload reaches nothing by itself, so
// a revision after the first asks for no reinstall.
func RecordLibraryRevision(ctx context.Context, tx pgx.Tx, profile, author uuid.UUID) error {
	var identifier, source string
	var digest []byte
	if err := tx.QueryRow(ctx, `SELECT profile_identifier, source, raw_sha256 FROM mdm_profiles WHERE id=$1`, profile).Scan(&identifier, &source, &digest); err != nil {
		return err
	}
	if source != "raw_upload" {
		return nil
	}
	// Import and replacement take this lock; it orders the revision numbers.
	if err := lockProfileDigest(ctx, tx, profileDeliveryDigest("brewmdm.mdm-library-profile-identifier/v1", []byte(identifier))); err != nil {
		return err
	}
	var by any
	if author != uuid.Nil {
		by = author
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_profile_library_revisions(profile_id,profile_identifier,revision,reinstall,author_user_id)
SELECT $1::uuid, $2::varchar, next.revision, next.revision=1, $3::uuid
FROM (SELECT COALESCE(max(revision),0)+1 AS revision FROM mdm_profile_library_revisions WHERE profile_identifier=$2::varchar) next
WHERE NOT EXISTS(SELECT 1 FROM mdm_profiles editor WHERE editor.profile_identifier=$2::varchar AND editor.source NOT IN ('raw_upload','layer_compiled'))
  AND NOT EXISTS(SELECT 1 FROM mdm_profile_library_revisions held JOIN mdm_profiles p ON p.id=held.profile_id
    WHERE held.profile_identifier=$2::varchar AND p.raw_sha256=$4::bytea)
ON CONFLICT (profile_id) DO NOTHING`, profile, identifier, by, digest)
	return err
}
