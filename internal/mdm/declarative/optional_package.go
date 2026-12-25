package declarative

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// OptionalPackagePrefix reserves the server's catalogue configuration and activation identifiers.
const OptionalPackagePrefix = observation.OptionalPackagePrefix

// OptionalPackageReferenceOrigin is inert; it is never a device download origin.
const OptionalPackageReferenceOrigin = "https://package-reference.invalid/"
const optionalPackageType = "com.apple.configuration.package"

// SupportsPackageSystemView checks the OS floor for Apple's ManagedPackageView,
// not the floor for the package declaration itself.
// https://developer.apple.com/documentation/managedappdistribution/managedpackageview
func SupportsPackageSystemView(version string) bool {
	order, err := updateenforcement.CompareVersions(version, "26.4")
	return err == nil && order >= 0
}

// ErrOptionalPackageUnavailable means the whole pair cannot be served to this Mac.
var ErrOptionalPackageUnavailable = errors.New("optional package declaration pair unavailable")

// OptionalPackageMaterialiser resolves only the assigned optional publication
// selected in the authenticated declaration read's database snapshot. Maintenance
// can revise a still-authorised publication without issuing any bearer URL.
type OptionalPackageMaterialiser interface {
	MaterialiseOptionalPackage(context.Context, pgx.Tx, uuid.UUID, uuid.UUID, string, string, string) (string, error)
	RenewOptionalPackageLinks(context.Context, pgx.Tx, *mdm.TargetMutationScope, uuid.UUID) error
}

// WithOptionalPackageMaterialiser connects the device read to signed catalogue delivery.
func (engine *PostgresEngine) WithOptionalPackageMaterialiser(materialiser OptionalPackageMaterialiser) *PostgresEngine {
	engine.optionalPackage = materialiser
	return engine
}

// PublishOptionalPackageTx stores the configuration and activation together.
// The caller owns offer authorisation, the target scope and the transaction.
func (engine *PostgresEngine) PublishOptionalPackageTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, offer uuid.UUID) error {
	identifier := OptionalPackagePrefix + offer.String()
	cfg, err := json.Marshal(map[string]any{"ManifestURL": OptionalPackageReferenceOrigin + offer.String(), "InstallBehavior": map[string]string{"Install": "Optional"}})
	if err != nil {
		return err
	}
	activation, err := json.Marshal(map[string][]string{"StandardConfigurations": {identifier}})
	if err != nil {
		return err
	}
	var affected []pgtype.UUID
	for _, request := range []SaveRequest{
		{DeclarationClass: "configuration", DeclarationType: optionalPackageType, Identifier: identifier, Payload: cfg},
		{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: identifier + ".activation", Payload: activation},
	} {
		request.EnrolmentIDs = []uuid.UUID{enrolment}
		request.optionalPackage = true
		request.deferredManifests = &affected
		if _, err := engine.saveTx(ctx, tx, request, scope); err != nil {
			return err
		}
	}
	return engine.finishPackagePairManifest(ctx, mdmdb.New(tx), pgconv.ZeroToNullUUID(enrolment), identifier, ErrOptionalPackageUnavailable)
}

// RefreshOptionalPackageTx revises the configuration without changing the offer,
// activation, package version or assignment. The inert suffix changes the
// ServerToken so Apple's normal DDM sync fetches a new ManifestURL.
func (engine *PostgresEngine) RefreshOptionalPackageTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, offer uuid.UUID) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	identifier := OptionalPackagePrefix + offer.String()
	var id uuid.UUID
	var body []byte
	err := tx.QueryRow(ctx, `SELECT d.id,r.payload FROM mdm_declarations d
 JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
 JOIN mdm_declaration_assignments a ON a.declaration_id=d.id AND a.enrolment_id=$1
 WHERE d.identifier=$2 AND d.declaration_type=$3`, enrolment, identifier, optionalPackageType).Scan(&id, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrOptionalPackageUnavailable
	}
	if err != nil {
		return err
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil {
		return err
	}
	payload["ManifestURL"], err = json.Marshal(OptionalPackageReferenceOrigin + offer.String() + "/" + uuid.NewString())
	if err != nil {
		return err
	}
	body, err = json.Marshal(payload)
	if err != nil {
		return err
	}
	var affected []pgtype.UUID
	if _, err := engine.saveTx(ctx, tx, SaveRequest{DeclarationID: id, DeclarationClass: "configuration", DeclarationType: optionalPackageType,
		Identifier: identifier, Payload: body, optionalPackage: true, deferredManifests: &affected}, scope); err != nil {
		return err
	}
	return engine.finishPackagePairManifest(ctx, mdmdb.New(tx), pgconv.ZeroToNullUUID(enrolment), identifier, ErrOptionalPackageUnavailable)
}

// WithdrawOptionalPackageTx removes both assignments and queues an ordinary DDM sync.
func (engine *PostgresEngine) WithdrawOptionalPackageTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, offer uuid.UUID) error {
	return engine.withdrawServerPairTx(ctx, tx, scope, enrolment, OptionalPackagePrefix+offer.String())
}

func (engine *PostgresEngine) optionalPackagePayload(ctx context.Context, tx pgx.Tx, request Request, row mdmdb.GetMDMDeclarativeManifestRow) ([]byte, error) {
	var body struct {
		ManifestURL string
	}
	if err := json.Unmarshal(row.Payload, &body); err != nil {
		return nil, err
	}
	reserved := strings.HasPrefix(row.Identifier, OptionalPackagePrefix)
	if !reserved && !strings.HasPrefix(body.ManifestURL, OptionalPackageReferenceOrigin) {
		return row.Payload, nil
	}
	if !reserved || engine.optionalPackage == nil || request.Channel.UserChannelID != "" {
		return nil, ErrDeclarationNotFound
	}
	basis, err := readEligibility(ctx, mdmdb.New(tx), pgconv.ZeroToNullUUID(request.EnrolmentID))
	if errors.Is(err, errEligibilityUnavailable) {
		return nil, ErrDeclarationNotFound
	}
	if err != nil {
		return nil, err
	}
	if !basis.capabilities.Known || !basis.capabilities.Permits("configuration", optionalPackageType) || !basis.capabilities.Permits("activation", "com.apple.activation.simple") {
		return nil, ErrDeclarationNotFound
	}
	certificate, err := x509.ParseCertificate(request.SignerCertificateDER)
	now := engine.now()
	if err != nil || now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) {
		return nil, ErrDeclarationNotFound
	}
	digest := sha256.Sum256(certificate.Raw)
	channel := request.Channel
	if _, err := mdmdb.New(tx).GetMDMDeclarationStatusSigner(ctx, mdmdb.GetMDMDeclarationStatusSignerParams{
		EnrolmentID: pgconv.ZeroToNullUUID(request.EnrolmentID), NormalisedID: channel.NormalisedID, DeviceChannelID: channel.DeviceChannelID,
		EnrolmentType: channel.Type, CertificateSha256: digest[:], CertificateDer: certificate.Raw, RequireIssuedIdentity: request.RequireIssuedIdentity,
	}); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrDeclarationNotFound
	} else if err != nil {
		return nil, err
	}
	generation, err := mdm.ReadAuthenticationGeneration(ctx, tx, channel.DeviceChannelID)
	if err != nil {
		return nil, err
	}
	if !generation.Valid || generation.Bytes == uuid.Nil {
		return nil, ErrDeclarationNotFound
	}
	materialised, err := engine.optionalPackage.MaterialiseOptionalPackage(ctx, tx, request.EnrolmentID, generation.Bytes, row.Identifier, row.ServerToken, body.ManifestURL)
	if err != nil {
		return nil, err
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(row.Payload, &payload); err != nil {
		return nil, err
	}
	payload["ManifestURL"], err = json.Marshal(materialised)
	if err != nil {
		return nil, err
	}
	return json.Marshal(payload)
}
