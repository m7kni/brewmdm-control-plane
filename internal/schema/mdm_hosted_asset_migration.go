package schema

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetstorage"
)

const hostedCredentialAssetMigration = "-- brewmdm-migration: seal-mdm-hosted-assets-v1\n" // #nosec G101 -- public SQL migration marker, not credential material.

// sealHostedCredentialAssets runs after the step's ALTER has locked the existing
// table and before its ledger entry. It never derives a historical Reference.
func sealHostedCredentialAssets(ctx context.Context, tx pgx.Tx, keys brewcrypto.KeyCustody) error {
	const readNext = `SELECT a.declaration_id,a.content_type,a.content,a.content_length,a.content_sha256
FROM public.mdm_declaration_assets AS a
JOIN public.mdm_declarations AS d ON d.id=a.declaration_id
WHERE d.declaration_type=ANY($1::text[]) AND a.content_key_version IS NULL
  AND ($2::uuid IS NULL OR a.declaration_id>$2)
ORDER BY a.declaration_id LIMIT 1`
	const writeSealed = `UPDATE public.mdm_declaration_assets
SET content=$2,content_length=octet_length($2::bytea),content_sha256=sha256($2::bytea),content_key_version=$3
WHERE declaration_id=$1 AND content_key_version IS NULL
RETURNING content,content_key_version`
	types := assetstorage.CredentialTypes()
	var after *uuid.UUID
	var cipher *brewcrypto.HostedAssetCipher
	for {
		var id uuid.UUID
		var mediaType string
		var raw, digest []byte
		var length int64
		err := tx.QueryRow(ctx, readNext, types, after).Scan(&id, &mediaType, &raw, &length, &digest)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return brewcrypto.ErrEnvelopeUnavailable
		}
		err = func() error {
			defer clear(raw)
			if cipher == nil {
				var installation string
				if keys == nil || tx.QueryRow(ctx, `SELECT instance_id::text FROM public.brewmdm_instance_identity WHERE singleton`).Scan(&installation) != nil {
					return brewcrypto.ErrEnvelopeUnavailable
				}
				instance, err := brewcrypto.ParseInstanceIdentity(installation)
				if err != nil {
					return brewcrypto.ErrEnvelopeUnavailable
				}
				cipher = brewcrypto.NewHostedAssetCipher(keys, instance)
				// This is a storage conversion, not a target movement. Do not append
				// an audit record containing another hash of the predecessor row.
				if _, err := tx.Exec(ctx, `ALTER TABLE public.mdm_declaration_assets DISABLE TRIGGER mdm_cohort_source_movement`); err != nil {
					return brewcrypto.ErrEnvelopeUnavailable
				}
			}
			before := sha256.Sum256(raw)
			if length != int64(len(raw)) || !bytes.Equal(before[:], digest) {
				return brewcrypto.ErrEnvelopeUnavailable
			}
			version, packed, err := cipher.Seal(rand.Reader, id, mediaType, raw)
			if err != nil {
				return err
			}
			var saved []byte
			var savedVersion int32
			if err := tx.QueryRow(ctx, writeSealed, id, packed, version).Scan(&saved, &savedVersion); err != nil {
				return brewcrypto.ErrEnvelopeUnavailable
			}
			opened, err := cipher.Open(id, mediaType, savedVersion, saved)
			defer clear(opened)
			if err != nil || !bytes.Equal(raw, opened) {
				return brewcrypto.ErrEnvelopeUnavailable
			}
			return nil
		}()
		if err != nil {
			return err
		}
		after = &id
	}
	if cipher != nil {
		if _, err := tx.Exec(ctx, `ALTER TABLE public.mdm_declaration_assets ENABLE TRIGGER mdm_cohort_source_movement`); err != nil {
			return brewcrypto.ErrEnvelopeUnavailable
		}
	}
	var unsealed bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
SELECT 1 FROM public.mdm_declaration_assets AS a JOIN public.mdm_declarations AS d ON d.id=a.declaration_id
WHERE d.declaration_type=ANY($1::text[]) AND a.content_key_version IS NULL)`, types).Scan(&unsealed); err != nil || unsealed {
		return brewcrypto.ErrEnvelopeUnavailable
	}
	return nil
}
