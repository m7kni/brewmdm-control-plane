package update

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

// StoreRollbackDirective verifies and persists offline-signed rollback material.
// This service has verification-only custody: no signer or private key can enter
// this API or its stored state.
func (service *Service) StoreRollbackDirective(ctx context.Context, session auth.Session, raw SignedRollbackDirective) error {
	if service == nil || service.pool == nil || service.verifyRollback == nil || ctx == nil {
		return ErrUnavailable
	}
	directive, err := endpointupdate.DecodeRollbackDirectiveV1(raw)
	if err != nil {
		return ErrInvalidInput
	}
	ok, err := service.verifyRollback(directive)
	if err != nil || !ok {
		return ErrInvalidInput
	}
	directiveVariant, ok := rollbackRootVariant(directive.RollbackTrustRootID)
	if !ok {
		return ErrInvalidInput
	}
	directiveID, validID := canonicalid.Parse(directive.DirectiveID)
	fromDigest, fromErr := base64.RawURLEncoding.DecodeString(directive.FromManifestDigest)
	toDigest, toErr := base64.RawURLEncoding.DecodeString(directive.ToManifestDigest)
	if !validID || fromErr != nil || toErr != nil || len(fromDigest) != int(endpointupdate.EndpointUpdateV1DigestBytes) || len(toDigest) != int(endpointupdate.EndpointUpdateV1DigestBytes) {
		return ErrInvalidInput
	}
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		now, err := databaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if now.Unix() < 0 {
			return ErrUnavailable
		}
		nowSeconds := uint64(now.Unix()) // #nosec G115 -- negative values are rejected above.
		if directive.IssuedAt > nowSeconds || directive.ExpiresAt <= nowSeconds {
			return ErrInvalidInput
		}
		if _, err := authorizeFresh(ctx, tx, session, now, authz.EndpointUpdateManage); err != nil {
			return err
		}
		fromVariant, err := verifiedManifestVariant(ctx, tx, fromDigest)
		if err != nil {
			return err
		}
		toVariant, err := verifiedManifestVariant(ctx, tx, toDigest)
		if err != nil {
			return err
		}
		if fromVariant != directiveVariant || toVariant != directiveVariant {
			return ErrConflict
		}
		issuedAt := time.Unix(int64(directive.IssuedAt), 0).UTC()   // #nosec G115 -- protocol limit is bounded to the safe integer range.
		expiresAt := time.Unix(int64(directive.ExpiresAt), 0).UTC() // #nosec G115 -- protocol limit is bounded to the safe integer range.
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_update_rollback_directives (directive_id, from_manifest_digest, to_manifest_digest, endpoint_update_variant, signed_directive, issued_at, expires_at, verified_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, directiveID, fromDigest, toDigest, directiveVariant, []byte(raw), issuedAt, expiresAt, now); err != nil {
			return ErrConflict
		}
		if auth.RecordAgentResource(ctx, tx, directiveID.String()) != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return mapStoreError(err)
	}
	return nil
}

func verifiedManifestVariant(ctx context.Context, tx pgx.Tx, digest []byte) (Variant, error) {
	var value string
	err := tx.QueryRow(ctx, `SELECT endpoint_update_variant FROM endpoint_update_release_manifests WHERE manifest_digest = $1 LIMIT 1 FOR KEY SHARE`, digest).Scan(&value)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrConflict
	}
	variant, ok := updatevariant.Parse(value)
	if err != nil || !ok {
		return "", ErrUnavailable
	}
	return variant, nil
}
