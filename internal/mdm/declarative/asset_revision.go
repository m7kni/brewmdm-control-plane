package declarative

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// SealedAssetSave is the input to the dormant asset-only save path. The caller
// must recheck operator authority and hold the existing declaration write scope.
// ReceiptID comes from the new operation's idempotency binding, not a legacy receipt.
type SealedAssetSave struct {
	Actor, DeclarationID, RevisionID uuid.UUID
	ReceiptID                        [sha256.Size]byte
	Metadata                         SealedAssetMetadata
	Upload                           AssetInput
}

// SealedAssetMetadata is the closed set of operator-supplied, non-secret
// declaration metadata. The Reference and authentication mode are server-owned.
type SealedAssetMetadata struct {
	Accessible AssetAccessibility
}

// AssetAccessibility selects one of Apple's documented keychain access modes.
type AssetAccessibility uint8

const (
	AssetAccessibilityOmitted AssetAccessibility = iota
	AssetAccessibilityDefault
	AssetAccessibilityAfterFirstUnlock
)

func sealedAssetMetadataPayload(declarationType, contentType string, metadata SealedAssetMetadata) ([]byte, error) {
	var allowsAccessible bool
	switch declarationType {
	case "com.apple.asset.credential.acme", identityAssetType, scepAssetType:
		allowsAccessible = true
	case "com.apple.asset.credential.certificate", userPasswordAssetType, "com.apple.asset.data":
	default:
		return nil, errDeclarationValidation
	}
	if declarationType == "com.apple.asset.data" {
		// Only canonical labels: parameters and arbitrary text must not reach the Reference.
		switch contentType {
		case "application/octet-stream", "application/zip", "application/json", "text/plain",
			"application/plist", "application/x-plist", "application/xml", "text/xml":
		default:
			return nil, errDeclarationValidation
		}
	} else if !slices.Contains(schema.AssetContentTypes[declarationType]["Reference"], contentType) {
		return nil, errDeclarationValidation
	}
	if metadata.Accessible == AssetAccessibilityOmitted {
		return []byte(`{}`), nil
	}
	if !allowsAccessible {
		return nil, errDeclarationValidation
	}
	switch metadata.Accessible {
	case AssetAccessibilityDefault:
		return []byte(`{"Accessible":"Default"}`), nil
	case AssetAccessibilityAfterFirstUnlock:
		return []byte(`{"Accessible":"AfterFirstUnlock"}`), nil
	default:
		return nil, errDeclarationValidation
	}
}

// PrepareAndSealAssetRevision derives the Reference from the bytes being sealed
// and writes its revision, asset and keyed receipt as one operation. It does
// not select the new revision; the owning transaction does that and refreshes
// manifests before commit. Receipt custody stays in the control plane and is
// never passed to the asset reader. Duplicate receipt IDs fail without replay.
// assetOrigin is the deployment's configured delivery origin, not a save input.
func PrepareAndSealAssetRevision(ctx context.Context, tx pgx.Tx, assetCustody, receiptCustody brewcrypto.KeyCustody, instance brewcrypto.InstanceIdentity, assetOrigin string, save SealedAssetSave) ([]byte, error) {
	if tx == nil || save.Actor == uuid.Nil || save.DeclarationID == uuid.Nil || save.RevisionID == uuid.Nil {
		return nil, errDeclarationValidation
	}
	nested, err := tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = nested.Rollback(ctx) }()
	var declarationType string
	if err := nested.QueryRow(ctx, `SELECT declaration_type FROM mdm_declarations
WHERE id=$1 AND declaration_class='asset' AND origin='operator'`, save.DeclarationID).Scan(&declarationType); err != nil {
		return nil, err
	}
	metadataPayload, err := sealedAssetMetadataPayload(declarationType, save.Upload.ContentType, save.Metadata)
	if err != nil {
		return nil, err
	}
	if err := validateAssetContent(declarationType, save.Upload.ContentType, save.Upload.Content); err != nil {
		return nil, err
	}
	payload, err := DeriveAssetReferencePayload(metadataPayload, assetOrigin, save.RevisionID, declarationType, save.Upload.ContentType, save.Upload.Content)
	if err != nil {
		return nil, err
	}
	if err := insertOperatorRevision(ctx, nested, save.RevisionID, save.DeclarationID, payload, save.Actor); err != nil {
		return nil, err
	}
	var reference string
	if err := nested.QueryRow(ctx, `SELECT (payload->'Reference')::text FROM mdm_declaration_revisions WHERE id=$1`, save.RevisionID).Scan(&reference); err != nil {
		return nil, err
	}
	binding := brewcrypto.AssetRevisionBinding{RevisionID: save.RevisionID, DeclarationID: save.DeclarationID,
		ContentType: save.Upload.ContentType, ReferenceSHA256: sha256.Sum256([]byte(reference))}
	sealed, err := brewcrypto.SealAssetRevision(rand.Reader, assetCustody, instance, binding, save.Upload.Content)
	if err != nil {
		return nil, err
	}
	fingerprint, err := brewcrypto.AssetRevisionSaveFingerprint(receiptCustody, instance, binding, save.Actor, save.ReceiptID, payload, save.Upload.Content)
	if err != nil {
		return nil, err
	}
	if _, err := nested.Exec(ctx, `INSERT INTO mdm_sealed_asset_revisions (
    revision_id, declaration_id, content_type, reference_payload, content_nonce, content_ciphertext,
    content_tag, wrapping_key_version, key_nonce, key_ciphertext, key_tag
) VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9,$10,$11)`, binding.RevisionID, binding.DeclarationID,
		binding.ContentType, reference, sealed.Nonce, sealed.Ciphertext, sealed.Tag, int64(sealed.Version),
		sealed.AssetRevisionKey.Nonce, sealed.AssetRevisionKey.Ciphertext, sealed.AssetRevisionKey.Tag); err != nil {
		return nil, err
	}
	if _, err := nested.Exec(ctx, `INSERT INTO mdm_sealed_asset_save_receipts (receipt_id, revision_id, actor_user_id, request_mac)
VALUES ($1,$2,$3,$4)`, save.ReceiptID[:], save.RevisionID, save.Actor, fingerprint[:]); err != nil {
		return nil, err
	}
	if err := nested.Commit(ctx); err != nil {
		return nil, err
	}
	return payload, nil
}

// RewrapSealedAssetRevision updates only the key envelope after authenticating
// the old one. The caller owns the transaction and decides which row to rotate.
func RewrapSealedAssetRevision(ctx context.Context, tx pgx.Tx, custody brewcrypto.KeyCustody, instance brewcrypto.InstanceIdentity, revisionID uuid.UUID) error {
	if tx == nil || revisionID == uuid.Nil {
		return errDeclarationValidation
	}
	binding := brewcrypto.AssetRevisionBinding{RevisionID: revisionID}
	var version int64
	var reference string
	var key brewcrypto.AssetRevisionKey
	if err := tx.QueryRow(ctx, `SELECT declaration_id, content_type, reference_payload::text, wrapping_key_version, key_nonce, key_ciphertext, key_tag
FROM mdm_sealed_asset_revisions WHERE revision_id=$1 FOR UPDATE`, revisionID).Scan(&binding.DeclarationID,
		&binding.ContentType, &reference, &version, &key.Nonce, &key.Ciphertext, &key.Tag); err != nil {
		return err
	}
	if version <= 0 || version > math.MaxUint32 {
		return brewcrypto.ErrEnvelopeUnavailable
	}
	binding.ReferenceSHA256 = sha256.Sum256([]byte(reference))
	key.Version = uint32(version)
	wrapped, err := brewcrypto.RewrapAssetRevision(rand.Reader, custody, instance, binding, key)
	if err != nil || wrapped.Version == key.Version {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_sealed_asset_revisions SET wrapping_key_version=$2,
key_nonce=$3, key_ciphertext=$4, key_tag=$5 WHERE revision_id=$1`, revisionID, int64(wrapped.Version),
		wrapped.Nonce, wrapped.Ciphertext, wrapped.Tag)
	return err
}

// ServeSealedAssetDeclaration is the dormant signed-read entry point. It
// couples the normal eligibility choice and response encoding with the receipt
// in one transaction and does not return the response before commit.
func (engine *PostgresEngine) ServeSealedAssetDeclaration(ctx context.Context, request Request, identifier string) (Response, error) {
	if engine == nil || engine.pool == nil || request.EnrolmentID == uuid.Nil || len(request.SignerCertificateDER) == 0 {
		return Response{}, ErrDeclarationNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, protectedReadBudget)
	defer cancel()
	digest := sha256.Sum256(request.SignerCertificateDER)
	var response Response
	err := storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, targetLockTimeout); err != nil {
			return err
		}
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{
			EnrolmentIDs: []uuid.UUID{request.EnrolmentID}, CertificateSHA256: [][]byte{digest[:]}, RequireIssuedIdentity: request.RequireIssuedIdentity,
		})
		if err != nil {
			return err
		}
		row, err := servedRow(ctx, mdmdb.New(tx), pgconv.ZeroToNullUUID(request.EnrolmentID), identifier)
		if err != nil {
			return err
		}
		selected, err := encodeDeclarationResponse(storedPayload{row.DeclarationClass, row.DeclarationType, row.Identifier, row.ServerToken, row.Payload}, "asset")
		if err != nil {
			return err
		}
		issued, err := RecordIssuedAssetRevision(ctx, tx, scope, request, selected)
		if err != nil {
			return err
		}
		if !issued {
			return ErrDeclarationNotFound
		}
		response = selected
		return nil
	})
	if err != nil {
		return Response{}, err
	}
	return response, nil
}

// RecordIssuedAssetRevision binds the exact selected response to the locked
// current signer and authentication generation. Pass the actual response about
// to be returned by the signed declaration path, after eligibility selection.
// A false result must refuse that response; there is no fallback.
func RecordIssuedAssetRevision(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, request Request, response Response) (bool, error) {
	if request.EnrolmentID == uuid.Nil || len(request.SignerCertificateDER) == 0 || request.Channel.UserChannelID != "" || response.ContentType != declarativeJSONContentType {
		return false, errDeclarationValidation
	}
	if err := scope.Require(tx, []uuid.UUID{request.EnrolmentID}); err != nil {
		return false, err
	}
	var selected struct {
		Type, Identifier, ServerToken string
		Payload                       json.RawMessage
	}
	if err := json.Unmarshal(response.Body, &selected); err != nil || selected.Identifier == "" || selected.ServerToken == "" || len(selected.Payload) == 0 {
		return false, errDeclarationValidation
	}
	digest := sha256.Sum256(request.SignerCertificateDER)
	channel := request.Channel
	if _, err := mdmdb.New(tx).GetMDMDeclarationStatusSigner(ctx, mdmdb.GetMDMDeclarationStatusSignerParams{
		EnrolmentID: pgconv.ZeroToNullUUID(request.EnrolmentID), NormalisedID: channel.NormalisedID, DeviceChannelID: channel.DeviceChannelID,
		EnrolmentType: channel.Type, CertificateSha256: digest[:], CertificateDer: request.SignerCertificateDER,
		RequireIssuedIdentity: request.RequireIssuedIdentity,
	}); err != nil {
		return false, err
	}
	generation, err := mdmboundary.ReadAuthenticationGeneration(ctx, tx, channel.DeviceChannelID)
	if err != nil || !generation.Valid || uuid.UUID(generation.Bytes) == uuid.Nil {
		return false, err
	}
	var recorded bool
	err = tx.QueryRow(ctx, `WITH selected AS (
    SELECT asset.revision_id, assignment.id AS assignment_id
    FROM mdm_declaration_assignments assignment
    JOIN mdm_declarations declaration ON declaration.id = assignment.declaration_id
    JOIN mdm_sealed_asset_revisions asset ON asset.revision_id = declaration.current_revision_id
        AND asset.declaration_id = declaration.id
    JOIN mdm_declaration_revisions revision ON revision.id = asset.revision_id
    WHERE assignment.enrolment_id = $1 AND declaration.identifier = $2
        AND declaration.declaration_class = 'asset' AND revision.server_token = $3
        AND declaration.declaration_type = $6 AND revision.payload = $7::jsonb
        AND revision.payload->'Reference' = asset.reference_payload
        AND revision.payload->'Authentication' = '{"Type":"MDM"}'::jsonb
), recorded AS (
    INSERT INTO mdm_sealed_asset_issues (revision_id, assignment_id, certificate_sha256, authentication_generation)
    SELECT revision_id, assignment_id, $4, $5 FROM selected
    ON CONFLICT DO NOTHING
)
SELECT EXISTS (SELECT 1 FROM selected)`, request.EnrolmentID, selected.Identifier, selected.ServerToken,
		digest[:], pgtype.UUID{Bytes: generation.Bytes, Valid: true}, selected.Type, selected.Payload).Scan(&recorded)
	return recorded, err
}
