package assetdelivery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetstorage"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// PostgresRepository is the only asset handler repository. Its single query
// proves identity and assignment before any stored asset row is exposed.
type PostgresRepository struct {
	pool   *pgxpool.Pool
	cipher *brewcrypto.HostedAssetCipher
}

// LoadHostedAssetCipher binds the listener to its database's single installation.
// The listener role can read only the instance_id column, never instance custody.
func LoadHostedAssetCipher(ctx context.Context, pool *pgxpool.Pool, keys brewcrypto.KeyCustody) (*brewcrypto.HostedAssetCipher, error) {
	var value string
	if pool == nil || keys == nil || pool.QueryRow(ctx, `SELECT instance_id::text FROM public.brewmdm_instance_identity`).Scan(&value) != nil {
		return nil, ErrUnavailable
	}
	instance, err := brewcrypto.ParseInstanceIdentity(value)
	if err != nil {
		return nil, ErrUnavailable
	}
	return brewcrypto.NewHostedAssetCipher(keys, instance), nil
}

// WithHostedAssetCipher configures the listener before it serves requests.
func (repository *PostgresRepository) WithHostedAssetCipher(cipher *brewcrypto.HostedAssetCipher) *PostgresRepository {
	repository.cipher = cipher
	return repository
}

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	if pool == nil {
		return nil
	}
	return &PostgresRepository{pool: pool}
}

func (repository *PostgresRepository) Asset(ctx context.Context, declarationID uuid.UUID, certificateDER []byte, certificateDigest [sha256.Size]byte) (declarative.Asset, error) {
	if repository == nil || repository.pool == nil || declarationID == uuid.Nil || len(certificateDER) == 0 {
		return declarative.Asset{}, ErrUnavailable
	}
	var asset declarative.Asset
	err := storepkg.WithTx(ctx, repository.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		// The locator is a declaration id for the file saved with the declaration
		// and a revision id for a replacement file; neither is both.
		results, err := queryAssetRows(ctx, tx, selectAssetForIdentityDigest, certificateDigest[:], certificateDER, declarationID)
		if err == nil && len(results) == 0 {
			results, err = queryAssetRows(ctx, tx, selectRevisionAssetForIdentityDigest, certificateDigest[:], certificateDER, declarationID)
		}
		if err != nil {
			return ErrUnavailable
		}
		if len(results) != 1 {
			return ErrRefused
		}
		row := results[0]
		if row.declarationType == "com.apple.asset.data" && row.keyVersion != nil {
			var authorised bool
			if err := tx.QueryRow(ctx, selectManagedAppAsset, certificateDigest[:], certificateDER, declarationID).Scan(&authorised); err != nil {
				return ErrUnavailable
			}
			if !authorised || row.contentType != "application/plist" {
				return ErrRefused
			}
			row.managedApp = true
		}
		asset, err = repository.openAsset(declarationID, row)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrRefused) {
			return declarative.Asset{}, ErrRefused
		}
		return declarative.Asset{}, ErrUnavailable
	}
	return asset, nil
}

func queryAssetRows(ctx context.Context, tx pgx.Tx, query string, args ...any) ([]assetRow, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var results []assetRow
	for rows.Next() {
		var row assetRow
		if err := rows.Scan(&row.contentType, &row.content, &row.length, &row.digest, &row.declarationType, &row.keyVersion); err != nil {
			return nil, err
		}
		results = append(results, row)
	}
	return results, rows.Err()
}

func verifiedAsset(contentType string, content []byte, length int64, storedDigest []byte) (declarative.Asset, error) {
	if contentType == "" || length != int64(len(content)) || len(storedDigest) != sha256.Size {
		return declarative.Asset{}, errors.New("invalid stored declaration asset triple")
	}
	digest := sha256.Sum256(content)
	if !bytes.Equal(digest[:], storedDigest) {
		return declarative.Asset{}, errors.New("stored declaration asset digest mismatch")
	}
	return declarative.Asset{ContentType: contentType, Bytes: append([]byte(nil), content...), Length: length, SHA256: hex.EncodeToString(digest[:])}, nil
}

func (repository *PostgresRepository) openAsset(id uuid.UUID, row assetRow) (declarative.Asset, error) {
	if !assetstorage.IsCredential(row.declarationType) && !row.managedApp {
		if row.keyVersion != nil {
			return declarative.Asset{}, ErrUnavailable
		}
		asset, err := verifiedAsset(row.contentType, row.content, row.length, row.digest)
		if err != nil {
			return declarative.Asset{}, err
		}
		if row.declarationType == "com.apple.asset.data" && configvariable.HasDataAssetMarker(row.contentType, asset.Bytes) {
			return declarative.Asset{}, ErrRefused
		}
		return asset, nil
	}
	if row.keyVersion == nil || row.length != int64(len(row.content)) {
		return declarative.Asset{}, ErrUnavailable
	}
	storedDigest := sha256.Sum256(row.content)
	if !bytes.Equal(storedDigest[:], row.digest) {
		return declarative.Asset{}, ErrUnavailable
	}
	content, err := repository.cipher.Open(id, row.contentType, *row.keyVersion, row.content)
	if err != nil {
		return declarative.Asset{}, ErrUnavailable
	}
	return declarative.Asset{ContentType: row.contentType, Bytes: content, Length: int64(len(content))}, nil
}

type assetRow struct {
	contentType     string
	content         []byte
	length          int64
	digest          []byte
	declarationType string
	keyVersion      *int32
	managedApp      bool
}

const selectAssetForIdentityDigest = `SELECT asset.content_type, asset.content, asset.content_length, asset.content_sha256,
       declaration.declaration_type, asset.content_key_version
` + assignedAssetIdentityJoins + `
JOIN mdm_declaration_assets AS asset ON asset.declaration_id = declaration.id
` + assignedAssetIdentityPredicates + `
  AND declaration.id = $3
  AND (NOT starts_with(declaration.identifier,'app.brewmdm.managed-app.') OR asset.content_key_version IS NOT NULL)
LIMIT 2`

// Only the current, assigned app and its activation can authorise this sealed
// data asset. The listener has no Library or Apps and Books table access.
const selectManagedAppAsset = `SELECT EXISTS(SELECT 1
` + assignedAssetIdentityJoins + `
JOIN mdm_declaration_assets file ON file.declaration_id=declaration.id AND file.content_key_version IS NOT NULL
JOIN mdm_declaration_assignments ca ON ca.enrolment_id=enrolment.id AND ca.cohort_workload_id IS NULL
JOIN mdm_declarations cfg ON cfg.id=ca.declaration_id AND cfg.declaration_type='com.apple.configuration.app.managed' AND cfg.archived_at IS NULL
JOIN mdm_declaration_revisions cr ON cr.id=cfg.current_revision_id AND cr.payload->>'LegacyAppConfigAssetReference'=declaration.identifier
JOIN mdm_declarations act ON act.identifier=cfg.identifier||'.activation' AND act.declaration_type='com.apple.activation.simple' AND act.archived_at IS NULL
JOIN mdm_declaration_assignments aa ON aa.declaration_id=act.id AND aa.enrolment_id=enrolment.id AND aa.cohort_workload_id IS NULL
JOIN mdm_declaration_revisions ar ON ar.id=act.current_revision_id AND ar.payload=jsonb_build_object('StandardConfigurations',jsonb_build_array(cfg.identifier))
` + assignedAssetIdentityPredicates + `
 AND declaration.id=$3 AND declaration.declaration_type='com.apple.asset.data' AND declaration.archived_at IS NULL
 AND enrolment.enrolment_type='device' AND assignment.cohort_workload_id IS NULL
 AND starts_with(cfg.identifier,'app.brewmdm.managed-app.') AND starts_with(declaration.identifier,cfg.identifier||'.config.')
 AND NOT EXISTS(SELECT FROM mdm_declaration_assignments other WHERE other.declaration_id IN (cfg.id,act.id,declaration.id) AND other.enrolment_id<>enrolment.id)
 AND mdm_asset_generation_matches(enrolment.device_channel_id,substring(declaration.identifier from '[.]config[.]([0-9a-f-]{36})[.]')::uuid))`

// An earlier revision stays readable while its declaration is assigned, so a
// device that fetches a stale Reference still receives the bytes it was told to hash.
const selectRevisionAssetForIdentityDigest = `SELECT asset.content_type, asset.content, asset.content_length, asset.content_sha256,
       declaration.declaration_type, asset.content_key_version
` + assignedAssetIdentityJoins + `
JOIN mdm_declaration_asset_revisions AS asset ON asset.declaration_id = declaration.id
` + assignedAssetIdentityPredicates + `
  AND asset.revision_id = $3
LIMIT 2`

const assignedAssetIdentityJoins = `FROM mdm_scep_identities AS identity
JOIN mdm_certificate_auth_associations AS association
  ON association.certificate_sha256 = identity.certificate_sha256
 AND association.device_channel_id = identity.device_channel_id
JOIN mdm_enrolments AS enrolment ON enrolment.device_channel_id = association.device_channel_id
JOIN mdm_enrolment_declarative_state AS ddm ON ddm.enrolment_id = enrolment.id
JOIN mdm_declaration_assignments AS assignment ON assignment.enrolment_id = enrolment.id
JOIN mdm_declarations AS declaration ON declaration.id = assignment.declaration_id`

const assignedAssetIdentityPredicates = `WHERE identity.certificate_sha256 = $1
  AND identity.certificate_der = $2
  AND identity.revoked_at IS NULL
  AND identity.expires_at > clock_timestamp()
  AND identity.device_channel_id IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id = identity.device_channel_id)
  AND NOT EXISTS (SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING (challenge_sha256) WHERE issued.certificate_sha256 = identity.certificate_sha256)
  AND (SELECT count(*) FROM mdm_certificate_auth_associations AS sole WHERE sole.certificate_sha256 = identity.certificate_sha256) = 1
  AND enrolment.user_channel_id IS NULL
  AND enrolment.enrolment_type IN ('device', 'user-enrollment-device')
  AND enrolment.enabled
  AND NOT enrolment.checked_out
  AND declaration.declaration_class = 'asset'`
