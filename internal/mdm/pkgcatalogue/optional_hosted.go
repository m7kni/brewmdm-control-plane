package pkgcatalogue

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deliveryurl"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// OptionalPackageManifestReference names a pinned offer in a stored declaration
// without granting access. It must be replaced at authenticated device readback,
// never handed to a device as a usable manifest URL.
func OptionalPackageManifestReference(offer uuid.UUID) string {
	return declarative.OptionalPackageReferenceOrigin + offer.String()
}

// OptionalPackagePublication names the exact configuration and activation
// selected for an optional package offer. A replacement publication must use
// fresh assignments; withdrawal removes an assignment, rather than merely
// waiting for the device to report removal.
type OptionalPackagePublication struct {
	ConfigurationAssignment, ConfigurationRevision uuid.UUID
	ActivationAssignment, ActivationRevision       uuid.UUID
	Offer                                          uuid.UUID
}

// OptionalPackageManifestURL materialises the private manifest URL for an
// already-selected Optional declaration. The caller must supply the enrolment
// and generation of the authenticated device, in the same transaction as
// selection, and send the result only in that response. This does not publish
// declarations, grant ownership or make a device eligible to see the offer.
func (s *Service) OptionalPackageManifestURL(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID, p OptionalPackagePublication) (string, error) {
	if s == nil || s.hosted == nil || tx == nil || enrolment == uuid.Nil || generation == uuid.Nil {
		return "", ErrNotFound
	}
	ids := deliveryurl.Publication{Activation: p.ActivationAssignment, Offer: p.Offer}
	delivery, err := s.loadOptionalHosted(ctx, tx, p.ConfigurationAssignment, ids)
	if err != nil {
		return "", err
	}
	if delivery.enrolment != enrolment || delivery.generation != generation ||
		delivery.configurationRevision != p.ConfigurationRevision || delivery.activationRevision != p.ActivationRevision {
		return "", ErrNotFound
	}
	access, err := s.hosted.Sign(ctx, tx, delivery.binding(deliveryurl.ResourcePackageManifest), delivery.now)
	if err != nil {
		return "", err
	}
	return s.hostedURL("/manifest.plist", delivery, access), nil
}

// MaterialiseOptionalPackage issues access only for the currently assigned pair
// and the configuration revision selected by the authenticated DDM read.
func (s *Service) MaterialiseOptionalPackage(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID, identifier, serverToken, reference string) (string, error) {
	offer, err := canonicalid.Read(strings.TrimPrefix(identifier, declarative.OptionalPackagePrefix))
	if err != nil || identifier != declarative.OptionalPackagePrefix+offer.String() || !validOptionalReference(reference, offer) {
		return "", declarative.ErrDeclarationNotFound
	}
	publication, err := readOptionalPublication(ctx, tx, enrolment, offer, serverToken)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", declarative.ErrDeclarationNotFound
	}
	if err != nil {
		return "", err
	}
	signed, err := s.OptionalPackageManifestURL(ctx, tx, enrolment, generation, publication)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrObjectUnavailable) {
		return "", declarative.ErrDeclarationNotFound
	}
	return signed, err
}

// The optional second segment changes the DDM revision without carrying any authority.
func validOptionalReference(reference string, offer uuid.UUID) bool {
	base, suffix, revised := strings.Cut(reference, OptionalPackageManifestReference(offer)+"/")
	if !revised {
		return reference == OptionalPackageManifestReference(offer)
	}
	return base == "" && canonicalid.Valid(suffix)
}

func readOptionalPublication(ctx context.Context, tx pgx.Tx, enrolment, offer uuid.UUID, token string) (OptionalPackagePublication, error) {
	identifier := declarative.OptionalPackagePrefix + offer.String()
	publication := OptionalPackagePublication{Offer: offer}
	err := tx.QueryRow(ctx, `SELECT ca.id, cr.id, aa.id, ar.id
 FROM mdm_declarations c JOIN mdm_declaration_revisions cr ON cr.id=c.current_revision_id
 JOIN mdm_declaration_assignments ca ON ca.declaration_id=c.id AND ca.enrolment_id=$1
 JOIN mdm_declarations a ON a.identifier=$3
 JOIN mdm_declaration_revisions ar ON ar.id=a.current_revision_id
 JOIN mdm_declaration_assignments aa ON aa.declaration_id=a.id AND aa.enrolment_id=ca.enrolment_id
 WHERE c.identifier=$2 AND ($4='' OR cr.server_token=$4)`, enrolment, identifier, identifier+".activation", token).Scan(
		&publication.ConfigurationAssignment, &publication.ConfigurationRevision, &publication.ActivationAssignment, &publication.ActivationRevision)
	return publication, err
}

// readOptionalPackageTarget uses the same device and current-generation capability
// inputs for operator readback and for publication. It does not check an offer.
func readOptionalPackageTarget(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (OptionalPackagePrerequisites, error) {
	var enabled bool
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state WHERE enrolment_id=e.id), `+statusfacts.CurrentCapabilitiesExpression("e")+`
 FROM mdm_enrolments e WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL`, enrolment).Scan(&enabled, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return OptionalPackagePrerequisites{}, ErrNotFound
	}
	if err != nil {
		return OptionalPackagePrerequisites{}, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return OptionalPackagePrerequisites{}, ErrNotFound
	}
	if err != nil {
		return OptionalPackagePrerequisites{}, err
	}
	capabilities := declarative.ParseClientCapabilities(raw)
	return OptionalPackagePrerequisites{Target: target, Capabilities: capabilities, DDMEnabled: enabled && capabilities.Known}, nil
}

func (s *Service) publishOptionalPackage(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment, item, revision, offer uuid.UUID) error {
	if s.hosted == nil {
		return ErrDeliveryUnavailable
	}
	prerequisites, err := readOptionalPackageTarget(ctx, tx, enrolment)
	if err != nil {
		return err
	}
	// The choice of this Mac is the Owner's, or their agent credential's, confirmation that a compatible
	// management app is already installed. Device capability is not inferred.
	prerequisites.PinnedApprovalFreeOffer = true
	prerequisites.ManagementAppAvailable = true
	prerequisites.PrivateDeliveryReady = true
	route, _ := QualifyPackageRoute(prerequisites)
	if route != "system-view" {
		return ErrConflict
	}
	if err := requirePackageMinimum(ctx, tx, revision, enrolment); err != nil {
		return err
	}
	var previousDevice uuid.UUID
	err = tx.QueryRow(ctx, `SELECT device_id FROM mdm_self_service_requests WHERE enrolment_id=$1 AND item_id=$2 ORDER BY requested_at DESC,id DESC LIMIT 1`, enrolment, item).Scan(&previousDevice)
	if err == nil {
		if open, err := openDeviceRequest(ctx, tx, previousDevice, enrolment, item); err != nil {
			return err
		} else if open != nil {
			return ErrConflict
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var busy bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 `+observation.OptionalPackageOwnerSQL+` AND native_offer.item_id=$2 AND native_assignment.enrolment_id=$1)`, enrolment, item).Scan(&busy); err != nil {
		return err
	}
	if busy {
		return ErrConflict
	}
	engine := declarative.NewPostgresEngine(s.pool, false).WithStatusSubscriptionsEnabled(true)
	if err := engine.PublishOptionalPackageTx(ctx, tx, scope, enrolment, offer); errors.Is(err, declarative.ErrOptionalPackageUnavailable) {
		return ErrConflict
	} else if err != nil {
		return err
	}
	publication, err := readOptionalPublication(ctx, tx, enrolment, offer, "")
	if err != nil {
		return err
	}
	_, err = s.loadOptionalHosted(ctx, tx, publication.ConfigurationAssignment, deliveryurl.Publication{Activation: publication.ActivationAssignment, Offer: offer})
	if errors.Is(err, ErrNotFound) {
		return ErrConflict
	}
	return err
}

func (s *Service) refreshOptionalPackage(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment, offer uuid.UUID) error {
	if s.hosted == nil {
		return ErrDeliveryUnavailable
	}
	publication, err := readOptionalPublication(ctx, tx, enrolment, offer, "")
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if _, err := s.loadOptionalHosted(ctx, tx, publication.ConfigurationAssignment, deliveryurl.Publication{Activation: publication.ActivationAssignment, Offer: offer}); errors.Is(err, ErrNotFound) {
		return ErrConflict
	} else if err != nil {
		return err
	}
	engine := declarative.NewPostgresEngine(s.pool, false).WithStatusSubscriptionsEnabled(true)
	err = engine.RefreshOptionalPackageTx(ctx, tx, scope, enrolment, offer)
	if errors.Is(err, declarative.ErrOptionalPackageUnavailable) {
		return ErrConflict
	}
	return err
}

func optionalOfferTarget(ctx context.Context, tx pgx.Tx, offer uuid.UUID) (uuid.UUID, error) {
	var target uuid.UUID
	err := tx.QueryRow(ctx, `SELECT a.enrolment_id FROM mdm_declarations d
 JOIN mdm_declaration_assignments a ON a.declaration_id=d.id WHERE d.identifier=$1`, declarative.OptionalPackagePrefix+offer.String()).Scan(&target)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	return target, err
}

// The existing catalogue group-coverage rules apply to this exact offer too.
// Start at the supplied lookup IDs, then require the current paired DDM
// revisions, the offer named by the configuration and the current group target.
const optionalHostedSQL = `WITH live AS (
 SELECT id, NULL::uuid AS enrolment_id, group_id FROM mdm_self_service_offers WHERE id=$3 AND withdrawn_at IS NULL
)` + coveredTail + `
SELECT ca.enrolment_id, e.device_channel_id, d.authentication_generation, cr.id, ar.id,
       r.item_id, r.id, r.package_sha256, r.package_size, i.installer_identifier, r.installer_version, i.display_name,
       COALESCE(cr.payload->>'ManifestURL',''), i.target_bundle_identifier
FROM mdm_declaration_assignments ca
JOIN mdm_enrolments e ON e.id=ca.enrolment_id AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation IS NOT NULL
JOIN mdm_enrolment_declarative_state ddm ON ddm.enrolment_id=e.id
JOIN mdm_declarations c ON c.id=ca.declaration_id AND c.declaration_class='configuration' AND c.declaration_type='com.apple.configuration.package'
JOIN mdm_declaration_revisions cr ON cr.id=c.current_revision_id AND cr.payload #>> '{InstallBehavior,Install}' = 'Optional'
JOIN mdm_declaration_assignments aa ON aa.id=$2 AND aa.enrolment_id=e.id
JOIN mdm_declarations a ON a.id=aa.declaration_id AND a.declaration_class='activation' AND a.declaration_type='com.apple.activation.simple'
JOIN mdm_declaration_revisions ar ON ar.id=a.current_revision_id AND ar.payload->'StandardConfigurations' = jsonb_build_array(c.identifier)
JOIN mdm_self_service_offers o ON o.id=$3 AND o.withdrawn_at IS NULL AND o.approval='not-required' AND o.version_policy='fixed'
JOIN mdm_package_catalogue_revisions r ON r.id=o.revision_id AND r.item_id=o.item_id AND r.approved_at IS NOT NULL AND r.source_url IS NULL AND r.retired_at IS NULL
JOIN mdm_package_catalogue_items i ON i.id=r.item_id AND i.retired_at IS NULL
WHERE ca.id=$1
  AND EXISTS (SELECT 1 FROM covered WHERE enrolment_id=e.id)`

func (s *Service) loadOptionalHosted(ctx context.Context, tx pgx.Tx, configuration uuid.UUID, publication deliveryurl.Publication) (hostedDelivery, error) {
	if configuration == uuid.Nil || publication.Activation == uuid.Nil || publication.Offer == uuid.Nil {
		return hostedDelivery{}, ErrNotFound
	}
	out := hostedDelivery{id: configuration, publication: publication}
	var channel, reference, targetBundle string
	var digest []byte
	// DDM uses the installer's identity and version to detect a package
	// update. The catalogue name is only a display title; the command loader
	// still uses the inventory target app.
	err := tx.QueryRow(ctx, optionalHostedSQL, configuration, publication.Activation, publication.Offer).Scan(
		&out.enrolment, &channel, &out.generation, &out.configurationRevision, &out.activationRevision,
		&out.item, &out.revision, &digest, &out.size, &out.bundle, &out.version, &out.title, &reference, &targetBundle,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return hostedDelivery{}, ErrNotFound
	}
	if err != nil {
		return hostedDelivery{}, err
	}
	if !validOptionalReference(reference, publication.Offer) {
		return hostedDelivery{}, ErrNotFound
	}
	if len(digest) != len(out.sha256) {
		return hostedDelivery{}, ErrObjectUnavailable
	}
	copy(out.sha256[:], digest)
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return hostedDelivery{}, ErrNotFound
	} else if err != nil {
		return hostedDelivery{}, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), out.enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return hostedDelivery{}, ErrNotFound
	}
	if err != nil {
		return hostedDelivery{}, err
	}
	if out.generation == uuid.Nil || target.OS != "macOS" || target.Channel != "device" || !target.SupervisionKnown || !target.Supervised ||
		!declarative.SupportsPackageSystemView(target.OSVersion) || schema.Validate(schema.FamilyDeclaration, string(appsbooks.PackageDeclaration), target) != nil {
		return hostedDelivery{}, ErrNotFound
	}
	if err := requirePackageMinimum(ctx, tx, out.revision, out.enrolment); errors.Is(err, ErrConflict) {
		return hostedDelivery{}, ErrNotFound
	} else if err != nil {
		return hostedDelivery{}, err
	}
	if required, err := coveringAssignments(ctx, tx, out.item, out.enrolment); err != nil {
		return hostedDelivery{}, err
	} else if len(required) != 0 {
		return hostedDelivery{}, ErrNotFound
	}
	// Publication uses this same check before committing. Authorise against
	// the inventory target, not the installer's package identifier.
	if busy, err := enterpriseDeliveryInProgress(ctx, tx, out.enrolment, targetBundle, true); err != nil {
		return hostedDelivery{}, err
	} else if busy {
		return hostedDelivery{}, ErrNotFound
	}
	if owned, err := nativeDeliveryHeld(ctx, tx, out.enrolment, targetBundle); err != nil {
		return hostedDelivery{}, err
	} else if owned {
		return hostedDelivery{}, ErrNotFound
	}
	out.now, err = s.hostedNow(ctx, tx)
	return out, err
}

// Existing app.managed ownership (confirmed latch or an active assigned
// declaration naming the same bundle) is never taken over by package catalogue
// delivery (#1710).
const managedAppOwnedBundleSQL = `SELECT EXISTS (
 SELECT 1 FROM mdm_app_management_ownership o
 WHERE o.enrolment_id = $2 AND lower(o.bundle_identifier) = lower($1)
) OR EXISTS (
 SELECT 1 FROM mdm_enrolments target
 JOIN mdm_enrolments e ON e.device_channel_id = target.device_channel_id AND e.enabled AND NOT e.checked_out
 JOIN mdm_declaration_assignments a ON a.enrolment_id = e.id
 JOIN mdm_declarations d ON d.id = a.declaration_id AND d.declaration_type = 'com.apple.configuration.app.managed'
 JOIN mdm_declaration_revisions r ON r.id = d.current_revision_id
 WHERE target.id = $2 AND lower(COALESCE(
  NULLIF(r.payload->>'BundleID', ''),
  NULLIF(split_part(r.payload->>'AppComposedIdentifier', ' ', 1), ''),
  (SELECT b.bundle_identifier FROM mdm_apps_books_asset_bundles b WHERE b.adam_id = r.payload->>'AppStoreID')
 )) = lower($1)
)`

const patcherBundleHeldSQL = `EXISTS (` + observation.LivePatcherTitleClaimsSQL + `
 AND claim.enrolment_id=$2 AND lower(item.target_bundle_identifier)=lower($1))`

func nativeDeliveryHeld(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string) (bool, error) {
	if enrolment == uuid.Nil || bundle == "" {
		return false, nil
	}
	var owned bool
	err := tx.QueryRow(ctx, managedAppOwnedBundleSQL+` OR `+patcherBundleHeldSQL, bundle, enrolment).Scan(&owned)
	return owned, err
}
