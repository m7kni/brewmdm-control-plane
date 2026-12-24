package assetdelivery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// IssuedRevisionRepository reads only sealed revisions issued to the current
// assignment and signer. There is no fallback to the former plaintext table.
type IssuedRevisionRepository struct {
	pool     *pgxpool.Pool
	custody  brewcrypto.KeyCustody
	instance brewcrypto.InstanceIdentity
}

// NewIssuedRevisionRepository takes only dedicated asset wrapping custody.
// It is not a production composition or a new delivery endpoint.
func NewIssuedRevisionRepository(pool *pgxpool.Pool, custody brewcrypto.KeyCustody, instance brewcrypto.InstanceIdentity) *IssuedRevisionRepository {
	return &IssuedRevisionRepository{pool: pool, custody: custody, instance: instance}
}

// Asset resolves a revision locator through the existing device certificate
// and assignment checks, plus a receipt for that exact revision and signer.
func (repository *IssuedRevisionRepository) Asset(ctx context.Context, revisionID uuid.UUID, certificateDER []byte, certificateDigest [sha256.Size]byte) (declarative.Asset, error) {
	if repository == nil || repository.pool == nil || repository.custody == nil || revisionID == uuid.Nil || len(certificateDER) == 0 {
		return declarative.Asset{}, ErrUnavailable
	}
	var asset declarative.Asset
	err := storepkg.WithTx(ctx, repository.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, selectIssuedRevision, certificateDigest[:], certificateDER, revisionID)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return err
			}
			return ErrRefused
		}
		binding := brewcrypto.AssetRevisionBinding{RevisionID: revisionID}
		var sealed brewcrypto.SealedAssetRevision
		var version int64
		var reference string
		var storedDigest []byte
		if err := rows.Scan(&binding.DeclarationID, &binding.ContentType, &reference, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag, &storedDigest, &version,
			&sealed.AssetRevisionKey.Nonce, &sealed.AssetRevisionKey.Ciphertext, &sealed.AssetRevisionKey.Tag); err != nil {
			return err
		}
		if rows.Next() {
			return ErrRefused
		}
		if err := rows.Err(); err != nil {
			return err
		}
		digest := sha256.Sum256(sealed.Ciphertext)
		if !bytes.Equal(storedDigest, digest[:]) || version <= 0 || version > math.MaxUint32 {
			return ErrUnavailable
		}
		binding.ReferenceSHA256 = sha256.Sum256([]byte(reference))
		sealed.Version = uint32(version)
		plain, err := brewcrypto.OpenAssetRevision(repository.custody, repository.instance, binding, sealed)
		if err != nil {
			return err
		}
		asset = declarative.Asset{ContentType: binding.ContentType, Bytes: plain, Length: int64(len(plain))}
		return nil
	})
	if err != nil {
		clear(asset.Bytes)
		if errors.Is(err, ErrRefused) {
			return declarative.Asset{}, ErrRefused
		}
		return declarative.Asset{}, ErrUnavailable
	}
	return asset, nil
}

const selectIssuedRevision = `SELECT asset.declaration_id, asset.content_type, asset.reference_payload::text, asset.content_nonce,
    asset.content_ciphertext, asset.content_tag, asset.content_sha256,
    asset.wrapping_key_version, asset.key_nonce, asset.key_ciphertext, asset.key_tag
` + assignedAssetIdentityJoins + `
JOIN mdm_sealed_asset_revisions AS asset ON asset.declaration_id = declaration.id
JOIN mdm_sealed_asset_issues AS receipt ON receipt.revision_id = asset.revision_id
  AND receipt.assignment_id = assignment.id
  AND receipt.certificate_sha256 = identity.certificate_sha256
  AND mdm_asset_generation_matches(enrolment.device_channel_id, receipt.authentication_generation)
` + assignedAssetIdentityPredicates + `
  AND asset.revision_id = $3
  AND (declaration.current_revision_id = asset.revision_id OR declaration.declaration_type = 'com.apple.asset.data')
LIMIT 2`
