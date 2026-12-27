package sbom

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom/validation"
	"github.com/m7kni/brewmdm-control-plane/internal/store/sbomdb"
)

type DocumentValidator interface {
	Validate(context.Context, Format, []byte) error
}

type StandardValidator struct {
	SPDX validation.SPDXSemanticAdapter
}

func (validator StandardValidator) Validate(ctx context.Context, format Format, document []byte) error {
	switch format {
	case CycloneDX17JSON:
		return validation.ValidateCycloneDX(document)
	case SPDX301JSONLD:
		return validation.ValidateSPDX(ctx, document, validator.SPDX)
	default:
		return ErrInvalidInput
	}
}

type Service struct {
	pool      *pgxpool.Pool
	keys      AttestationWrappingKeyProvider
	validator DocumentValidator
	maximum   int
	retention time.Duration
	newID     func() uuid.UUID
	logger    *slog.Logger
}

func NewService(pool *pgxpool.Pool, keys AttestationWrappingKeyProvider, validator DocumentValidator) (*Service, error) {
	return NewServiceWithLogger(pool, keys, validator, nil)
}

func NewServiceWithLogger(pool *pgxpool.Pool, keys AttestationWrappingKeyProvider, validator DocumentValidator, logger *slog.Logger) (*Service, error) {
	if pool == nil || keys == nil || validator == nil {
		return nil, ErrUnavailable
	}
	return &Service{pool: pool, keys: keys, validator: validator, maximum: MaximumComponents, retention: ArtifactRetention, newID: uuid.New, logger: logger}, nil
}

// Bootstrap establishes the independent singleton authority and its first
// epoch. It is safe to call repeatedly during application startup.
func (service *Service) Bootstrap(ctx context.Context) error {
	if service == nil || service.pool == nil || ctx == nil || ValidateAttestationWrappingProvider(ctx, service.keys) != nil {
		return ErrUnavailable
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := sbomdb.New(tx)
	var instanceID uuid.UUID
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT instance_id, clock_timestamp() FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID, &now); err != nil {
		return ErrUnavailable
	}
	sourceID, err := service.keys.SourceID(ctx)
	if err != nil || !canonicalid.Valid(sourceID) {
		return ErrUnavailable
	}
	authority, err := queries.LockSBOMAuthority(ctx)
	if err == nil {
		if uuidString(authority.AuthorityID) == "" || authority.SourceID != sourceID {
			return ErrUnavailable
		}
		active, err := queries.LockActiveSBOMEpoch(ctx, authority.AuthorityID)
		if err != nil {
			return ErrUnavailable
		}
		activeReference, wrapping, err := service.keys.Active(ctx)
		wipe(wrapping)
		if err != nil || !validReference(activeReference) {
			return ErrUnavailable
		}
		if active.Epoch <= 0 {
			return ErrUnavailable
		}
		epochs, err := queries.LockSBOMEpochsForRewrap(ctx, authority.AuthorityID)
		if err != nil || len(epochs) == 0 {
			return ErrUnavailable
		}
		authorityID := uuidFromPG(authority.AuthorityID)
		for _, epoch := range epochs {
			if epoch.WrappingKeyReference == activeReference {
				continue
			}
			if epoch.Epoch <= 0 {
				return ErrUnavailable
			}
			sealed, err := RewrapSealedSigningKey(ctx, service.keys, instanceID, authorityID, SealedSigningKey{
				Epoch: uint64(epoch.Epoch), PublicKey: epoch.PublicKey, KeyFingerprint: epoch.KeyFingerprint,
				SourceID: authority.SourceID, WrappingKeyReference: epoch.WrappingKeyReference,
				Nonce: epoch.Nonce, Ciphertext: epoch.Ciphertext, Tag: epoch.Tag,
			})
			if err != nil || sealed.WrappingKeyReference != activeReference {
				return ErrUnavailable
			}
			rewrapped, err := queries.RewrapSBOMEpoch(ctx, sbomdb.RewrapSBOMEpochParams{
				WrappingKeyReference: sealed.WrappingKeyReference, Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, Tag: sealed.Tag,
				AuthorityID: authority.AuthorityID, Epoch: epoch.Epoch, PreviousWrappingKeyReference: epoch.WrappingKeyReference,
			})
			if err != nil || rewrapped != epoch.Epoch {
				return ErrUnavailable
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return ErrUnavailable
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return ErrUnavailable
	}
	authorityID := service.newID()
	sealed, err := GenerateSealedSigningKey(ctx, service.keys, instanceID, authorityID, 1)
	if err != nil {
		return ErrUnavailable
	}
	if err := queries.InsertSBOMAuthority(ctx, sbomdb.InsertSBOMAuthorityParams{AuthorityID: pgconv.ZeroToNullUUID(authorityID), SourceID: sourceID, CreatedAt: pgconv.ZeroToNullTimestamptz(now.UTC())}); err != nil {
		return ErrUnavailable
	}
	if err := queries.InsertSBOMEpoch(ctx, sbomdb.InsertSBOMEpochParams{
		AuthorityID: pgconv.ZeroToNullUUID(authorityID), Epoch: 1, State: "active", ActivatedAt: pgconv.ZeroToNullTimestamptz(now.UTC()),
		PublicKey: sealed.PublicKey, KeyFingerprint: sealed.KeyFingerprint, WrappingKeyReference: sealed.WrappingKeyReference,
		Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, Tag: sealed.Tag,
	}); err != nil {
		return ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (service *Service) Create(ctx context.Context, requester string, scope Scope, format Format) (Artifact, error) {
	if service == nil || service.pool == nil || ctx == nil || !canonicalid.Valid(requester) || !scope.valid() || !format.valid() {
		return Artifact{}, ErrInvalidInput
	}
	requesterID := uuid.MustParse(requester)
	for attempt := 0; attempt < 3; attempt++ {
		artifact, unsupported, err := service.createAttempt(ctx, requesterID, scope, format)
		if err == nil {
			return artifact, nil
		}
		if unsupported >= 0 {
			if auditErr := service.auditUnsupportedEvidence(ctx, requesterID, scope, format, unsupported); auditErr != nil {
				return service.failCreate(ctx, unavailable("unsupported evidence audit", auditErr))
			}
			return service.failCreate(ctx, ErrUnsupportedEvidence)
		}
		if isSerializationFailure(err) && attempt < 2 {
			continue
		}
		return service.failCreate(ctx, err)
	}
	return service.failCreate(ctx, unavailable("serialization retry budget", nil))
}

func (service *Service) failCreate(ctx context.Context, err error) (Artifact, error) {
	if service != nil && service.logger != nil {
		stage, errorType := "unknown", "unavailable"
		var staged *stagedUnavailableError
		if errors.As(err, &staged) {
			stage = staged.stage
		} else if errors.Is(err, ErrUnsupportedEvidence) {
			stage, errorType = "unsupported-evidence", "unsupported-evidence"
		}
		service.logger.ErrorContext(ctx, "brewmdm.sbom.export.failed",
			"error.type", errorType,
			"error.subsystem", "sbom",
			"error.stage", stage,
		)
	}
	return Artifact{}, err
}

type exportSnapshot struct {
	sourceAt      time.Time
	instanceID    uuid.UUID
	selections    []InventorySelection
	selectionRows int
	omitted       int
	components    []Component
	truncated     bool
	authority     sbomdb.LockSBOMAuthorityRow
	active        sbomdb.LockActiveSBOMEpochRow
	epochs        []EpochMetadata
}

func (service *Service) createAttempt(ctx context.Context, requesterID uuid.UUID, scope Scope, format Format) (Artifact, int, error) {
	snapshot, unsupported, err := service.readExportSnapshot(ctx, requesterID, scope)
	if err != nil || unsupported >= 0 {
		return Artifact{}, unsupported, err
	}
	var generatedAt time.Time
	if err := service.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&generatedAt); err != nil || generatedAt.Before(snapshot.sourceAt) || generatedAt.Before(snapshot.active.ActivatedAt.Time) {
		return Artifact{}, -1, unavailable("generation time", err)
	}
	authorityID := uuidFromPG(snapshot.authority.AuthorityID)
	artifactID := service.newID()
	summary := summarizeEvidence(snapshot.selections, snapshot.selectionRows, snapshot.omitted, snapshot.components)
	document, err := Materialize(MaterializeInput{InstanceID: snapshot.instanceID.String(), ArtifactID: artifactID.String(), Format: format, Scope: scope, SourceAt: snapshot.sourceAt.UTC(), GeneratedAt: generatedAt.UTC(), MaximumComponents: service.maximum, Truncated: snapshot.truncated, Selections: snapshot.selections, Components: snapshot.components, Summary: summary})
	if err != nil {
		return Artifact{}, len(snapshot.components), ErrUnsupportedEvidence
	}
	if err := service.validator.Validate(ctx, format, document.Content); err != nil {
		if errors.Is(err, ErrUnsupportedEvidence) {
			return Artifact{}, len(snapshot.components), ErrUnsupportedEvidence
		}
		return Artifact{}, -1, unavailable("document validation", err)
	}
	return service.writeExportArtifact(ctx, requesterID, scope, format, snapshot, artifactID, generatedAt, document, summary, authorityID)
}

func (service *Service) readExportSnapshot(ctx context.Context, requesterID uuid.UUID, scope Scope) (exportSnapshot, int, error) {
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return exportSnapshot{}, -1, unavailable("begin selection read", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := auth.CheckAdmittedAgent(ctx, tx, requesterID.String(), authz.SBOMExport, false); err != nil {
		return exportSnapshot{}, -1, err
	}
	queries := sbomdb.New(tx)
	snapshot := exportSnapshot{}
	var sourceAt time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&sourceAt); err != nil {
		return snapshot, -1, unavailable("selection source time", err)
	}
	if err := tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&snapshot.instanceID); err != nil {
		return snapshot, -1, unavailable("instance identity", err)
	}
	deviceFilter := pgtype.UUID{}
	if scope.Type == "device" {
		deviceFilter = pgconv.ZeroToNullUUID(uuid.MustParse(scope.DeviceID))
	}
	selectionRows, err := queries.ListSBOMInventorySelections(ctx, deviceFilter)
	if err != nil || scope.Type == "device" && len(selectionRows) != 1 {
		return snapshot, -1, unavailable("inventory selections", err)
	}
	selections, deviceIDs, omitted, err := decodeSelectionRows(selectionRows, scope.Type == "device")
	if err != nil {
		return snapshot, -1, unavailable("inventory selection decoding", err)
	}
	if service.maximum <= 0 || service.maximum >= int(^uint32(0)>>1) {
		return snapshot, -1, unavailable("component limit", nil)
	}
	packageRows, err := queries.ListSBOMCurrentPackages(ctx, sbomdb.ListSBOMCurrentPackagesParams{DeviceIds: deviceIDs, ComponentLimit: int32(service.maximum + 1)})
	if err != nil {
		return snapshot, -1, unavailable("inventory components", err)
	}
	truncated := len(packageRows) > service.maximum
	if truncated {
		packageRows = packageRows[:service.maximum]
	}
	components, err := decodeComponentRows(packageRows)
	if err != nil {
		return snapshot, len(packageRows), ErrUnsupportedEvidence
	}
	snapshot.authority, err = queries.LockSBOMAuthority(ctx)
	if err != nil || snapshot.authority.SourceID == "" {
		return snapshot, -1, unavailable("SBOM authority", err)
	}
	snapshot.active, err = queries.LockActiveSBOMEpoch(ctx, snapshot.authority.AuthorityID)
	if err != nil || snapshot.active.Epoch <= 0 {
		return snapshot, -1, unavailable("active SBOM epoch", err)
	}
	epochRows, err := queries.ListSBOMEpochsThrough(ctx, sbomdb.ListSBOMEpochsThroughParams{AuthorityID: snapshot.authority.AuthorityID, SigningEpoch: snapshot.active.Epoch})
	if err != nil {
		return snapshot, -1, unavailable("verifier metadata epochs", err)
	}
	snapshot.sourceAt, snapshot.selections, snapshot.selectionRows, snapshot.omitted, snapshot.components, snapshot.truncated, snapshot.epochs = sourceAt, selections, len(selectionRows), omitted, components, truncated, decodeEpochRows(epochRows)
	if err := tx.Commit(ctx); err != nil {
		return snapshot, -1, unavailable("selection read commit", err)
	}
	return snapshot, -1, nil
}

func (service *Service) writeExportArtifact(ctx context.Context, requesterID uuid.UUID, scope Scope, format Format, snapshot exportSnapshot, artifactID uuid.UUID, generatedAt time.Time, document MaterializedDocument, summary ProvenanceSummary, authorityID uuid.UUID) (Artifact, int, error) {
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return Artifact{}, -1, unavailable("begin artifact write", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := auth.CheckAdmittedAgent(ctx, tx, requesterID.String(), authz.SBOMExport, true); err != nil {
		return Artifact{}, -1, err
	}
	queries := sbomdb.New(tx)
	authority, err := queries.LockSBOMAuthority(ctx)
	if err != nil || authority.SourceID == "" {
		return Artifact{}, -1, unavailable("write SBOM authority", err)
	}
	active, err := queries.LockActiveSBOMEpoch(ctx, authority.AuthorityID)
	if err != nil || active.Epoch <= 0 {
		return Artifact{}, -1, unavailable("write active SBOM epoch", err)
	}
	if authority.AuthorityID != snapshot.authority.AuthorityID || authority.SourceID != snapshot.authority.SourceID || active.Epoch != snapshot.active.Epoch || active.KeyFingerprint == nil || !bytes.Equal(active.KeyFingerprint, snapshot.active.KeyFingerprint) {
		return Artifact{}, -1, unavailable("authority changed during validation", nil)
	}
	deviceFilter := pgtype.UUID{}
	if scope.Type == "device" {
		deviceFilter = pgconv.ZeroToNullUUID(uuid.MustParse(scope.DeviceID))
	}
	selectionRows, err := queries.ListSBOMInventorySelections(ctx, deviceFilter)
	if err != nil {
		return Artifact{}, -1, unavailable("write inventory recheck", err)
	}
	selections, _, omitted, err := decodeSelectionRows(selectionRows, scope.Type == "device")
	if err != nil || omitted != snapshot.omitted || !sameSelections(selections, snapshot.selections) {
		return Artifact{}, -1, unavailable("inventory observations changed during validation", err)
	}
	metadata, err := NewVerifierMetadata(snapshot.instanceID, authorityID, generatedAt.UTC(), snapshot.epochs)
	if err != nil {
		return Artifact{}, -1, unavailable("verifier metadata", err)
	}
	metadataJSON, err := CanonicalJSON(metadata)
	if err != nil {
		return Artifact{}, -1, unavailable("canonical verifier metadata", err)
	}
	documentDigest, metadataDigest := sha256.Sum256(document.Content), sha256.Sum256(metadataJSON)
	sealed := SealedSigningKey{Epoch: uint64(active.Epoch), PublicKey: active.PublicKey, KeyFingerprint: active.KeyFingerprint, SourceID: authority.SourceID, WrappingKeyReference: active.WrappingKeyReference, Nonce: active.Nonce, Ciphertext: active.Ciphertext, Tag: active.Tag}
	privateKey, err := OpenSealedSigningKey(ctx, service.keys, snapshot.instanceID, authorityID, sealed)
	if err != nil {
		return Artifact{}, -1, unavailable("open signing key", err)
	}
	attestation := Attestation{SchemaVersion: 1, Type: "brewmdm.sbom-attestation", InstanceID: snapshot.instanceID.String(), AuthorityID: authorityID.String(), ArtifactID: artifactID.String(), Format: format, SigningEpoch: uint64(active.Epoch), SourceAt: snapshot.sourceAt.UTC(), GeneratedAt: generatedAt.UTC(), MaximumComponents: service.maximum, ComponentCount: len(snapshot.components), Truncated: snapshot.truncated, DocumentLength: len(document.Content), DocumentSHA256: hex.EncodeToString(documentDigest[:]), VerifierMetadataSHA256: hex.EncodeToString(metadataDigest[:]), KeyFingerprint: hex.EncodeToString(active.KeyFingerprint), Scope: scope, ProvenanceSummary: summary, InventorySelections: selections, SignatureAlgorithm: SignatureAlgorithm, SignatureEncoding: SignatureEncoding}
	fields, err := attestation.signedFields(documentDigest[:], metadataDigest[:])
	if err != nil {
		return Artifact{}, -1, unavailable("attestation signed fields", err)
	}
	preimage, err := fields.Bytes()
	if err != nil {
		return Artifact{}, -1, unavailable("attestation preimage", err)
	}
	signature, err := SignP1363(privateKey, preimage)
	if err != nil {
		return Artifact{}, -1, unavailable("attestation signature", err)
	}
	attestation.Signature = encodeSignature(signature)
	bundle, _, _, err := buildBundle(attestation, document.Content, metadata)
	if err != nil {
		return Artifact{}, -1, unavailable("attestation bundle", err)
	}
	bundleDigest := sha256.Sum256(bundle)
	expiresAt := generatedAt.UTC().Add(service.retention)
	artifact := Artifact{ID: artifactID.String(), Format: format, Scope: scope, SigningEpoch: uint64(active.Epoch), KeyFingerprint: attestation.KeyFingerprint, SourceAt: snapshot.sourceAt.UTC(), GeneratedAt: generatedAt.UTC(), MaximumComponents: service.maximum, ComponentCount: len(snapshot.components), Truncated: snapshot.truncated, DocumentSHA256: attestation.DocumentSHA256, VerifierMetadataSHA256: attestation.VerifierMetadataSHA256, BundleSHA256: hex.EncodeToString(bundleDigest[:]), Content: bundle, ExpiresAt: expiresAt}
	if err := persistArtifact(ctx, queries, requesterID, authorityID, artifact, attestation, selections, documentDigest[:], metadataDigest[:], bundleDigest[:]); err != nil {
		return Artifact{}, -1, unavailable("persist artifact", err)
	}
	if err := auth.RecordAgentResource(ctx, tx, artifactID.String()); err != nil {
		return Artifact{}, -1, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return Artifact{}, -1, unavailable("artifact write commit", err)
	}
	return artifact, -1, nil
}

func (service *Service) Open(ctx context.Context, requester, artifactID string) (Artifact, error) {
	if service == nil || service.pool == nil || ctx == nil || !canonicalid.Valid(requester) || !canonicalid.Valid(artifactID) {
		return Artifact{}, ErrInvalidInput
	}
	requesterID, requestedArtifactID := uuid.MustParse(requester), uuid.MustParse(artifactID)
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Artifact{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := auth.CheckAdmittedAgent(ctx, tx, requesterID.String(), authz.SBOMExport, true); err != nil {
		return Artifact{}, err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return Artifact{}, ErrUnavailable
	}
	queries := sbomdb.New(tx)
	row, err := queries.OpenSBOMArtifact(ctx, sbomdb.OpenSBOMArtifactParams{ArtifactID: pgconv.ZeroToNullUUID(requestedArtifactID), RequestedByUserID: pgconv.ZeroToNullUUID(requesterID), Now: pgconv.ZeroToNullTimestamptz(now.UTC())})
	if errors.Is(err, pgx.ErrNoRows) {
		return Artifact{}, ErrNotFound
	}
	if err != nil || len(row.BundleSha256) != sha256.Size {
		return Artifact{}, ErrUnavailable
	}
	verifiedBundleDigest := sha256.Sum256(row.Bundle)
	if subtle.ConstantTimeCompare(verifiedBundleDigest[:], row.BundleSha256) != 1 {
		return Artifact{}, ErrUnavailable
	}
	detail, err := queries.DescribeSBOMArtifact(ctx, sbomdb.DescribeSBOMArtifactParams{ArtifactID: pgconv.ZeroToNullUUID(requestedArtifactID), RequestedByUserID: pgconv.ZeroToNullUUID(requesterID)})
	if err != nil {
		return Artifact{}, ErrUnavailable
	}
	if detail.SigningEpoch <= 0 || detail.MaximumComponents <= 0 || detail.MaximumComponents > MaximumComponents || detail.ComponentCount < 0 || detail.ComponentCount > detail.MaximumComponents {
		return Artifact{}, ErrUnavailable
	}
	scope := Scope{Type: detail.ScopeType, DeviceID: uuidString(detail.ScopeDeviceID)}
	scopeJSON, err := CanonicalJSON(scope)
	if err != nil || !scope.valid() {
		return Artifact{}, ErrUnavailable
	}
	if err := queries.InsertSBOMAccessBulkRead(ctx, sbomdb.InsertSBOMAccessBulkReadParams{
		ID: pgconv.ZeroToNullUUID(service.newID()), Operation: "artifact.download", ActorUserID: pgconv.ZeroToNullUUID(requesterID), Capability: "sbom.export",
		ArtifactID: pgconv.ZeroToNullUUID(requestedArtifactID), AppliedScope: scopeJSON, ContentSha256: verifiedBundleDigest[:], OccurredAt: pgconv.ZeroToNullTimestamptz(now.UTC()),
	}); err != nil {
		return Artifact{}, ErrUnavailable
	}
	if err := auth.RecordAgentResource(ctx, tx, artifactID); err != nil {
		return Artifact{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return Artifact{}, ErrUnavailable
	}
	return Artifact{ID: artifactID, Format: Format(row.Format), Scope: scope, SigningEpoch: uint64(detail.SigningEpoch), KeyFingerprint: hex.EncodeToString(detail.KeyFingerprint), SourceAt: detail.SourceAt.Time.UTC(), GeneratedAt: detail.GeneratedAt.Time.UTC(), MaximumComponents: int(detail.MaximumComponents), ComponentCount: int(detail.ComponentCount), Truncated: detail.Truncated, DocumentSHA256: hex.EncodeToString(detail.DocumentSha256), VerifierMetadataSHA256: hex.EncodeToString(detail.VerifierMetadataSha256), BundleSHA256: hex.EncodeToString(row.BundleSha256), Content: row.Bundle, ExpiresAt: row.ExpiresAt.Time.UTC()}, nil
}

func (service *Service) ExportVerifierMetadata(ctx context.Context, requester string) ([]byte, error) {
	if service == nil || service.pool == nil || ctx == nil || !canonicalid.Valid(requester) {
		return nil, ErrInvalidInput
	}
	requesterID := uuid.MustParse(requester)
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := auth.CheckAdmittedAgent(ctx, tx, requesterID.String(), authz.SBOMVerifierMetadata, true); err != nil {
		return nil, err
	}
	queries := sbomdb.New(tx)
	authority, err := queries.GetSBOMAuthority(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	rows, err := queries.DescribeSBOMVerifierMetadata(ctx)
	if err != nil || len(rows) == 0 {
		return nil, ErrUnavailable
	}
	var instanceID uuid.UUID
	var generatedAt time.Time
	if err := tx.QueryRow(ctx, `SELECT instance_id, clock_timestamp() FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID, &generatedAt); err != nil {
		return nil, ErrUnavailable
	}
	epochs := make([]EpochMetadata, len(rows))
	for index, row := range rows {
		epochs[index] = epochMetadata(row.Epoch, row.State, row.ActivatedAt, row.RetiredAt, row.PublicKey, row.KeyFingerprint)
	}
	metadata, err := NewVerifierMetadata(instanceID, uuidFromPG(authority.AuthorityID), generatedAt.UTC(), epochs)
	if err != nil {
		return nil, ErrUnavailable
	}
	content, err := CanonicalJSON(metadata)
	if err != nil {
		return nil, ErrUnavailable
	}
	digest := sha256.Sum256(content)
	scopeJSON, err := CanonicalJSON(map[string]string{"authorityId": uuidString(authority.AuthorityID), "type": "attestation-authority"})
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := queries.InsertSBOMAccessBulkRead(ctx, sbomdb.InsertSBOMAccessBulkReadParams{
		ID: pgconv.ZeroToNullUUID(service.newID()), Operation: "verifier-metadata.export", ActorUserID: pgconv.ZeroToNullUUID(requesterID), Capability: "sbom.verifier-metadata.export",
		AppliedScope: scopeJSON, ContentSha256: digest[:], OccurredAt: pgconv.ZeroToNullTimestamptz(generatedAt.UTC()),
	}); err != nil {
		return nil, ErrUnavailable
	}
	if err := auth.RecordAgentResource(ctx, tx, uuidString(authority.AuthorityID)); err != nil {
		return nil, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, ErrUnavailable
	}
	return content, nil
}

func (service *Service) auditUnsupportedEvidence(ctx context.Context, requesterID uuid.UUID, scope Scope, format Format, affected int) error {
	scopeJSON, err := CanonicalJSON(scope)
	if err != nil {
		return err
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := auth.CheckAdmittedAgent(ctx, tx, requesterID.String(), authz.SBOMExport, true); err != nil {
		return err
	}
	var occurredAt time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&occurredAt); err != nil {
		return err
	}
	if err := sbomdb.New(tx).InsertSBOMUnsupportedEvidenceAudit(ctx, sbomdb.InsertSBOMUnsupportedEvidenceAuditParams{ID: pgconv.ZeroToNullUUID(service.newID()), RequesterUserID: pgconv.ZeroToNullUUID(requesterID), Format: string(format), AppliedScope: scopeJSON, AffectedComponentCount: int64(affected), OccurredAt: pgconv.ZeroToNullTimestamptz(occurredAt.UTC())}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func decodeSelectionRows(rows []sbomdb.ListSBOMInventorySelectionsRow, deviceScope bool) ([]InventorySelection, []pgtype.UUID, int, error) {
	selections := make([]InventorySelection, 0, len(rows))
	deviceIDs := make([]pgtype.UUID, 0, len(rows))
	omitted := 0
	for _, row := range rows {
		if !row.DeviceID.Valid {
			return nil, nil, 0, ErrUnavailable
		}
		if !row.InventoryHeadObservationID.Valid {
			if deviceScope {
				return nil, nil, 0, ErrUnavailable
			}
			omitted++
			continue
		}
		if !row.InventoryContentObservationID.Valid || !row.SourceCollectionTime.Valid || !row.ContentCollectionTime.Valid || len(row.EvidenceDigest) != sha256.Size || !row.EvidenceContentHash.Valid || row.EvidenceContentHash.String == "" {
			return nil, nil, 0, ErrUnavailable
		}
		deviceIDs = append(deviceIDs, row.DeviceID)
		selections = append(selections, InventorySelection{DeviceID: uuidString(row.DeviceID), InventoryHeadObservationID: uuidString(row.InventoryHeadObservationID), InventoryContentObservationID: uuidString(row.InventoryContentObservationID), SourceCollectionTime: row.SourceCollectionTime.Time.UTC(), ContentCollectionTime: row.ContentCollectionTime.Time.UTC(), EvidenceDigest: hex.EncodeToString(row.EvidenceDigest), EvidenceContentHash: row.EvidenceContentHash.String, EvidenceContentHashAlgorithm: "brewmdm-content-hash"})
	}
	return selections, deviceIDs, omitted, nil
}

func decodeComponentRows(rows []sbomdb.ListSBOMCurrentPackagesRow) ([]Component, error) {
	components := make([]Component, 0, len(rows))
	for _, row := range rows {
		if !row.DeviceID.Valid || !row.InventoryHeadObservationID.Valid || !row.InventoryContentObservationID.Valid || !row.SourceCollectionTime.Valid || !row.ContentCollectionTime.Valid || len(row.EvidenceDigest) != sha256.Size || row.EvidenceContentHash == "" || row.InstalledVersionSubindex < 0 {
			return nil, ErrUnsupportedEvidence
		}
		version := ""
		switch value := row.InstalledVersion.(type) {
		case nil:
		case string:
			version = value
		case []byte:
			version = string(value)
		default:
			return nil, ErrUnsupportedEvidence
		}
		var licence *string
		if row.Kind == "formula" && row.License.Valid {
			value := row.License.String
			licence = &value
		}
		components = append(components, Component{DeviceID: uuidString(row.DeviceID), InventoryHeadObservationID: uuidString(row.InventoryHeadObservationID), InventoryContentObservationID: uuidString(row.InventoryContentObservationID), SourceCollectionTime: row.SourceCollectionTime.Time.UTC(), ContentCollectionTime: row.ContentCollectionTime.Time.UTC(), EvidenceDigest: hex.EncodeToString(row.EvidenceDigest), EvidenceContentHash: row.EvidenceContentHash, EvidenceContentHashAlgorithm: "brewmdm-content-hash", Kind: row.Kind, Tap: row.TapKey, Token: row.Token, InstalledVersion: version, InstalledVersionSubindex: int(row.InstalledVersionSubindex), Licence: licence})
	}
	return components, nil
}

func summarizeEvidence(selections []InventorySelection, inScope, omitted int, components []Component) ProvenanceSummary {
	summary := ProvenanceSummary{DevicesInScope: inScope, DevicesRepresented: len(selections), DevicesOmittedNoSnapshot: omitted}
	for _, component := range components {
		if _, ok := packageURL(component); !ok {
			summary.PURLsOmittedUnmappable++
		}
		if component.Licence == nil || (!affirmativeNoLicence(*component.Licence) && !validLicenceExpression(*component.Licence)) {
			summary.LicencesNoAssertion++
		}
	}
	if len(selections) > 0 {
		earliest, latest := selections[0].SourceCollectionTime, selections[0].SourceCollectionTime
		for _, selection := range selections[1:] {
			if selection.SourceCollectionTime.Before(earliest) {
				earliest = selection.SourceCollectionTime
			}
			if selection.SourceCollectionTime.After(latest) {
				latest = selection.SourceCollectionTime
			}
		}
		summary.SourceCollectionTimeEarliest, summary.SourceCollectionTimeLatest = &earliest, &latest
	}
	return summary
}

func decodeEpochRows(rows []sbomdb.ListSBOMEpochsThroughRow) []EpochMetadata {
	epochs := make([]EpochMetadata, len(rows))
	for index, row := range rows {
		epochs[index] = epochMetadata(row.Epoch, row.State, row.ActivatedAt, row.RetiredAt, row.PublicKey, row.KeyFingerprint)
	}
	return epochs
}

func epochMetadata(epoch int64, state string, activated, retired pgtype.Timestamptz, public, fingerprint []byte) EpochMetadata {
	if epoch <= 0 {
		return EpochMetadata{}
	}
	var retiredAt *time.Time
	if retired.Valid {
		value := retired.Time.UTC()
		retiredAt = &value
	}
	return EpochMetadata{Epoch: uint64(epoch), State: state, ActivatedAt: activated.Time.UTC(), RetiredAt: retiredAt, PublicKey: base64.RawURLEncoding.EncodeToString(public), KeyFingerprint: hex.EncodeToString(fingerprint)} //nolint:gosec // The positive int64 check above makes this conversion exact.
}

func persistArtifact(ctx context.Context, queries *sbomdb.Queries, requesterID, authorityID uuid.UUID, artifact Artifact, attestation Attestation, selections []InventorySelection, documentDigest, metadataDigest, bundleDigest []byte) error {
	if artifact.SigningEpoch == 0 || artifact.SigningEpoch > uint64(^uint64(0)>>1) || artifact.MaximumComponents <= 0 || artifact.ComponentCount < 0 || attestation.DocumentLength <= 0 {
		return ErrUnavailable
	}
	scopeJSON, err := CanonicalJSON(artifact.Scope)
	if err != nil {
		return err
	}
	receiptSelections := make([]map[string]string, len(selections))
	for index, selection := range selections {
		receiptSelections[index] = map[string]string{"deviceId": selection.DeviceID, "inventoryHeadObservationId": selection.InventoryHeadObservationID, "inventoryContentObservationId": selection.InventoryContentObservationID}
	}
	receiptJSON, err := CanonicalJSON(receiptSelections)
	if err != nil {
		return err
	}
	scopeDevice := pgtype.UUID{}
	if artifact.Scope.Type == "device" {
		scopeDevice = pgconv.ZeroToNullUUID(uuid.MustParse(artifact.Scope.DeviceID))
	}
	artifactID := uuid.MustParse(artifact.ID)
	if err := queries.InsertSBOMArtifact(ctx, sbomdb.InsertSBOMArtifactParams{ID: pgconv.ZeroToNullUUID(artifactID), RequestedByUserID: pgconv.ZeroToNullUUID(requesterID), Format: string(artifact.Format), ScopeType: artifact.Scope.Type, ScopeDeviceID: scopeDevice, SourceAt: pgconv.ZeroToNullTimestamptz(artifact.SourceAt.UTC()), GeneratedAt: pgconv.ZeroToNullTimestamptz(artifact.GeneratedAt.UTC()), AuthorityID: pgconv.ZeroToNullUUID(authorityID), SigningEpoch: int64(artifact.SigningEpoch), KeyFingerprint: mustHex(artifact.KeyFingerprint), MaximumComponents: int64(artifact.MaximumComponents), ComponentCount: int64(artifact.ComponentCount), Truncated: artifact.Truncated, DocumentLength: int64(attestation.DocumentLength), DocumentSha256: documentDigest, VerifierMetadataSha256: metadataDigest, BundleSha256: bundleDigest, Bundle: artifact.Content, CreatedAt: pgconv.ZeroToNullTimestamptz(artifact.GeneratedAt.UTC()), ExpiresAt: pgconv.ZeroToNullTimestamptz(artifact.ExpiresAt.UTC())}); err != nil {
		return err
	}
	for _, selection := range selections {
		if err := queries.InsertSBOMArtifactInventorySelection(ctx, sbomdb.InsertSBOMArtifactInventorySelectionParams{ArtifactID: pgconv.ZeroToNullUUID(artifactID), DeviceID: pgconv.ZeroToNullUUID(uuid.MustParse(selection.DeviceID)), InventoryHeadObservationID: pgconv.ZeroToNullUUID(uuid.MustParse(selection.InventoryHeadObservationID)), InventoryContentObservationID: pgconv.ZeroToNullUUID(uuid.MustParse(selection.InventoryContentObservationID)), SourceCollectionTime: pgconv.ZeroToNullTimestamptz(selection.SourceCollectionTime.UTC()), ContentCollectionTime: pgconv.ZeroToNullTimestamptz(selection.ContentCollectionTime.UTC()), EvidenceDigest: mustHex(selection.EvidenceDigest), EvidenceContentHash: selection.EvidenceContentHash, EvidenceContentHashAlgorithm: pgtype.Text{String: selection.EvidenceContentHashAlgorithm, Valid: true}}); err != nil {
			return err
		}
	}
	return queries.InsertSBOMExportBulkRead(ctx, sbomdb.InsertSBOMExportBulkReadParams{ID: pgconv.ZeroToNullUUID(uuid.New()), ArtifactID: pgconv.ZeroToNullUUID(artifactID), ActorUserID: pgconv.ZeroToNullUUID(requesterID), Format: string(artifact.Format), AppliedScope: scopeJSON, SigningEpoch: int64(artifact.SigningEpoch), KeyFingerprint: mustHex(artifact.KeyFingerprint), MaximumComponents: int64(artifact.MaximumComponents), ComponentCount: int64(artifact.ComponentCount), Truncated: artifact.Truncated, DocumentSha256: documentDigest, VerifierMetadataSha256: metadataDigest, BundleSha256: bundleDigest, InventorySelections: receiptJSON, OccurredAt: pgconv.ZeroToNullTimestamptz(artifact.GeneratedAt.UTC())})
}

type stagedUnavailableError struct {
	stage string
	cause error
}

func (err *stagedUnavailableError) Error() string {
	if err.cause == nil {
		return fmt.Sprintf("%s: %s", ErrUnavailable, err.stage)
	}
	return fmt.Sprintf("%s: %s: %s", ErrUnavailable, err.stage, err.cause)
}

func (err *stagedUnavailableError) Unwrap() []error {
	if err.cause == nil {
		return []error{ErrUnavailable}
	}
	return []error{ErrUnavailable, err.cause}
}

func unavailable(stage string, cause error) error {
	return &stagedUnavailableError{stage: stage, cause: cause}
}

func isSerializationFailure(err error) bool {
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && postgresError.Code == "40001"
}

func sameSelections(left, right []InventorySelection) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index].DeviceID != right[index].DeviceID || left[index].InventoryHeadObservationID != right[index].InventoryHeadObservationID || left[index].InventoryContentObservationID != right[index].InventoryContentObservationID || !left[index].SourceCollectionTime.Equal(right[index].SourceCollectionTime) || !left[index].ContentCollectionTime.Equal(right[index].ContentCollectionTime) || left[index].EvidenceDigest != right[index].EvidenceDigest || left[index].EvidenceContentHash != right[index].EvidenceContentHash || left[index].EvidenceContentHashAlgorithm != right[index].EvidenceContentHashAlgorithm {
			return false
		}
	}
	return true
}

func uuidFromPG(value pgtype.UUID) uuid.UUID {
	if !value.Valid {
		return uuid.Nil
	}
	return uuid.UUID(value.Bytes)
}
func uuidString(value pgtype.UUID) string {
	id := uuidFromPG(value)
	if id == uuid.Nil {
		return ""
	}
	return id.String()
}
