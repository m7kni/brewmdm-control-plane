package profiledelivery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

type PostgresRepository struct {
	pool          *pgxpool.Pool
	profileOrigin string
}

// NewPostgresRepository serves only profiles whose declaration names
// profileOrigin, the configured asset origin. Without one it serves nothing.
func NewPostgresRepository(pool *pgxpool.Pool, profileOrigin string) *PostgresRepository {
	if pool == nil || profileOrigin == "" {
		return nil
	}
	return &PostgresRepository{pool: pool, profileOrigin: profileOrigin}
}

func (repository *PostgresRepository) Profile(ctx context.Context, profileID uuid.UUID, certificateDER []byte, certificateDigest [sha256.Size]byte) (Profile, error) {
	if repository == nil || repository.pool == nil || profileID == uuid.Nil || len(certificateDER) == 0 || sha256.Sum256(certificateDER) != certificateDigest {
		return Profile{}, ErrUnavailable
	}
	profile, err := repository.recordedProfile(ctx, profileID, certificateDER, certificateDigest)
	var pgErr *pgconn.PgError
	// Concurrent first fetches may race on the receipt. Retry the entire read
	// and write once, before the HTTP handler has written any response bytes.
	if errors.As(err, &pgErr) && pgErr.Code == "40001" && ctx.Err() == nil {
		profile, err = repository.recordedProfile(ctx, profileID, certificateDER, certificateDigest)
	}
	switch {
	case err == nil:
		return profile, nil
	case errors.Is(err, ErrRefused):
		return Profile{}, ErrRefused
	default:
		return Profile{}, ErrUnavailable
	}
}

type profileFetch struct {
	Action       uuid.UUID
	Raw, Digest  []byte
	XMLReference bool
}

func (repository *PostgresRepository) recordedProfile(ctx context.Context, profileID uuid.UUID, der []byte, certificateDigest [sha256.Size]byte) (Profile, error) {
	var profile Profile
	err := storepkg.WithTx(ctx, repository.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, selectProfileForIdentity, certificateDigest[:], der, profileID, repository.profileOrigin)
		if err != nil {
			return err
		}
		fetched, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[profileFetch])
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, pgx.ErrTooManyRows) {
			return storepkg.ExpectedRollback(ErrRefused)
		}
		if err != nil {
			return err
		}
		if len(fetched.Raw) == 0 || len(fetched.Digest) != sha256.Size || configvariable.HasXMLMarker(fetched.Raw) {
			return storepkg.ExpectedRollback(ErrRefused)
		}
		calculated := sha256.Sum256(fetched.Raw)
		if !bytes.Equal(calculated[:], fetched.Digest) {
			return ErrUnavailable
		}
		var recorded bool
		if err := tx.QueryRow(ctx, `SELECT public.mdm_record_profile_fetch($1,$2,$3,$4,$5)`, der, profileID, repository.profileOrigin, fetched.Action, calculated[:]).Scan(&recorded); err != nil {
			return err
		}
		if !recorded {
			return storepkg.ExpectedRollback(ErrRefused)
		}
		profile = Profile{Bytes: fetched.Raw, Length: int64(len(fetched.Raw)), SHA256: calculated, XMLReference: fetched.XMLReference}
		return nil
	})
	if err != nil {
		clear(profile.Bytes)
		return Profile{}, err
	}
	return profile, nil
}

const selectProfileForIdentity = `SELECT apply_action.id, profile.raw_profile, profile.raw_sha256,
       COALESCE(asset_reference.content_type = 'application/xml', false)
FROM mdm_scep_identities AS identity
JOIN mdm_certificate_auth_associations AS certificate_assignment
  ON certificate_assignment.certificate_sha256 = identity.certificate_sha256
 AND certificate_assignment.device_channel_id = identity.device_channel_id
JOIN mdm_enrolments AS enrolment
  ON enrolment.device_channel_id = certificate_assignment.device_channel_id
JOIN mdm_enrolment_declarative_state AS ddm ON ddm.enrolment_id = enrolment.id
JOIN mdm_profile_assignments AS assignment ON assignment.enrolment_id = enrolment.id
JOIN mdm_profiles AS profile ON profile.id = assignment.desired_profile_id
JOIN mdm_declarations AS declaration ON declaration.id = assignment.profile_declaration_id
JOIN mdm_declaration_revisions AS revision ON revision.id = declaration.current_revision_id
JOIN mdm_declaration_assignments AS declaration_assignment
  ON declaration_assignment.declaration_id=declaration.id
 AND declaration_assignment.enrolment_id=enrolment.id
JOIN mdm_profile_route_actions AS apply_action
  ON apply_action.assignment_id=assignment.id
 AND apply_action.generation=assignment.generation
 AND apply_action.profile_id=profile.id
 AND apply_action.declaration_id=declaration.id
 AND apply_action.declaration_server_token=revision.server_token
 AND apply_action.action='declarative_apply'
 AND apply_action.state IN ('pending','acknowledged')
LEFT JOIN LATERAL (
  SELECT ar.payload#>>'{Reference,ContentType}' AS content_type
  FROM mdm_declarations asset JOIN mdm_declaration_revisions ar ON ar.id=asset.current_revision_id
  JOIN mdm_declaration_assignments aa ON aa.declaration_id=asset.id AND aa.enrolment_id=enrolment.id
  WHERE NOT (revision.payload ? 'ProfileURL')
    AND asset.identifier=revision.payload->>'ProfileAssetReference' AND asset.identifier=declaration.identifier||'.asset'
    AND asset.origin='profile_route' AND asset.declaration_type='com.apple.asset.data'
    AND ar.server_token=apply_action.asset_server_token AND ar.payload#>>'{Authentication,Type}'='MDM'
    AND ar.payload#>>'{Reference,DataURL}'=$4::text || '/mdm/v1/profiles/' || profile.id::text
    AND ar.payload#>>'{Reference,Hash-SHA-256}'=encode(profile.raw_sha256,'hex')
    AND ar.payload#>>'{Reference,Size}'=octet_length(profile.raw_profile)::text
    AND ar.payload#>>'{Reference,ContentType}' IN ('application/x-apple-aspen-config', 'application/xml')
) asset_reference ON true
WHERE identity.certificate_sha256 = $1
  AND identity.certificate_der = $2
  AND identity.revoked_at IS NULL
  AND identity.expires_at > clock_timestamp()
  AND identity.device_channel_id IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id = identity.device_channel_id)
  AND NOT EXISTS (SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING (challenge_sha256) WHERE issued.certificate_sha256 = identity.certificate_sha256)
  AND (SELECT count(*) FROM mdm_certificate_auth_associations AS sole
       WHERE sole.certificate_sha256 = identity.certificate_sha256) = 1
  AND enrolment.user_channel_id IS NULL
  AND enrolment.enrolment_type IN ('device', 'user-enrollment-device')
  AND enrolment.enabled AND NOT enrolment.checked_out
  AND assignment.desired_present
  AND assignment.blocking_predecessor_queue_id IS NULL
  AND assignment.desired_route = 'declarative'
  AND assignment.desired_profile_id = $3
  AND profile.id = $3
  AND declaration.origin = 'profile_route'
  AND declaration.declaration_type = CASE assignment.presentation WHEN 'interactive' THEN 'com.apple.configuration.legacy.interactive' ELSE 'com.apple.configuration.legacy' END
  AND (revision.payload->>'VisibleName') IS NOT DISTINCT FROM assignment.visible_name
  AND ((apply_action.asset_server_token IS NULL AND NOT (revision.payload ? 'ProfileAssetReference')
        AND revision.payload->>'ProfileURL' = $4::text || '/mdm/v1/profiles/' || profile.id::text)
    OR asset_reference.content_type IS NOT NULL)
LIMIT 2`
