package appinstall

import (
	"context"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Hosted reports whether this producer can deliver packages the server stores.
func (p *ScheduledCatalogueProducer) Hosted() bool { return p != nil && p.origin != "" }

// CreateDefinitionTx queues one install command for a definition delivery that
// the rollout has already recorded under the same target lock. The package has
// no app of its own, so nothing here can be verified from app inventory. The
// delivery insert guard rechecks live consent, the approved revision, custody
// and the applied ignore-all profile; this method never widens them.
func (p *ScheduledCatalogueProducer) CreateDefinitionTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment, binding uuid.UUID) (uuid.UUID, error) {
	if !p.Hosted() || scope.Require(tx, []uuid.UUID{enrolment}) != nil || binding == uuid.Nil {
		return uuid.Nil, ErrInvalidDelivery
	}
	if err := refusePersonalEnrolment(ctx, tx, enrolment); err != nil {
		return uuid.Nil, err
	}
	var revision, generation, assignment uuid.UUID
	var publication, size int64
	var raw []byte
	var identifier, version string
	err := tx.QueryRow(ctx, `SELECT r.id,b.patcher_generation,b.patcher_assignment_id,b.patcher_publication,r.package_sha256,r.package_size,i.installer_identifier,r.installer_version
 FROM third_party_patcher_definition_deliveries b
 JOIN mdm_package_catalogue_revisions r ON r.id=b.definition_revision_id AND r.definition_files IS NOT NULL
  AND r.approved_at IS NOT NULL AND r.retired_at IS NULL AND r.source_url IS NULL
 JOIN mdm_package_catalogue_items i ON i.id=r.item_id AND i.delivery_route='definitions' AND i.retired_at IS NULL
 WHERE b.id=$1 AND b.enrolment_id=$2`, binding, enrolment).Scan(&revision, &generation, &assignment, &publication, &raw, &size, &identifier, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrForbidden
	}
	if err != nil {
		return uuid.Nil, err
	}
	return p.queuePatcherPackage(ctx, tx, patcherPackage{enrolment: enrolment, generation: generation, assignment: assignment, revision: revision,
		publication: publication, size: size, sha256: raw, identifier: identifier, version: version, definition: &binding})
}

// PatcherInstaller names the consent under which the patcher itself is sent.
type PatcherInstaller struct {
	Enrolment, Generation, Assignment uuid.UUID
	Publication                       int64
}

// CreatePatcherInstallerTx queues one install command for the exact patcher
// package that a publication reviewed. The delivery insert guard admits it only
// for a Mac that holds the ignore-all preferences and whose own recent reading
// confirms the definition files; this method never widens that. The caller has
// checked that the store holds the package, which is always sent from there and
// never from the vendor URL it may have been admitted from. The queue then
// verifies the app from inventory as it does for any other hosted package.
func (p *ScheduledCatalogueProducer) CreatePatcherInstallerTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, want PatcherInstaller) (uuid.UUID, error) {
	if !p.Hosted() || scope.Require(tx, []uuid.UUID{want.Enrolment}) != nil || want.Generation == uuid.Nil || want.Assignment == uuid.Nil || want.Publication < 1 {
		return uuid.Nil, ErrInvalidDelivery
	}
	if err := refusePersonalEnrolment(ctx, tx, want.Enrolment); err != nil {
		return uuid.Nil, err
	}
	pkg := patcherPackage{enrolment: want.Enrolment, generation: want.Generation, assignment: want.Assignment, publication: want.Publication}
	err := tx.QueryRow(ctx, `SELECT r.id,r.package_sha256,r.package_size,i.target_bundle_identifier,r.target_version
 FROM third_party_patcher_profile_publications p
 JOIN mdm_package_catalogue_revisions r ON r.id=p.installer_revision_id AND r.definition_files IS NULL
  AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
 JOIN mdm_package_catalogue_items i ON i.id=r.item_id AND i.retired_at IS NULL
 WHERE p.publication=$1 AND p.definition_revision_id IS NOT NULL`, want.Publication).Scan(&pkg.revision, &pkg.sha256, &pkg.size, &pkg.identifier, &pkg.version)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrForbidden
	}
	if err != nil {
		return uuid.Nil, err
	}
	return p.queuePatcherPackage(ctx, tx, pkg)
}

// refusePersonalEnrolment admits a Device Enrollment on its device channel and
// nothing else. Apple permits InstallEnterpriseApplication on a Mac's User
// Enrollment, so userenrollment.RefuseCommand lets it through: not sending the
// patcher to a personally owned Mac is this product's rule.
func refusePersonalEnrolment(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) error {
	var device bool
	if err := tx.QueryRow(ctx, `SELECT e.enrolment_type='device' AND e.user_channel_id IS NULL FROM mdm_enrolments e WHERE e.id=$1`, enrolment).Scan(&device); err != nil {
		return err
	}
	if !device {
		return fmt.Errorf("%w: patcher packages go to a Device Enrollment only", userenrollment.ErrRefused)
	}
	return nil
}

// patcherPackage is one hosted package of the patcher rollout. Only a
// definitions package has a definition binding; only the patcher is an app.
type patcherPackage struct {
	enrolment, generation, assignment, revision uuid.UUID
	publication, size                           int64
	sha256                                      []byte
	identifier, version                         string
	definition                                  *uuid.UUID
}

func (p *ScheduledCatalogueProducer) queuePatcherPackage(ctx context.Context, tx pgx.Tx, pkg patcherPackage) (uuid.UUID, error) {
	var digest [32]byte
	if len(pkg.sha256) != len(digest) {
		return uuid.Nil, ErrInvalidDelivery
	}
	copy(digest[:], pkg.sha256)
	file := Package{URL: p.origin + HostedRoutePrefix + "revisions/" + pkg.revision.String() + "/package", SHA256: digest, Size: pkg.size}
	manifest, err := file.Manifest(pkg.identifier, pkg.version)
	if err != nil {
		return uuid.Nil, ErrInvalidDelivery
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return uuid.Nil, err
	}
	var bundle, expected *string
	if pkg.definition == nil {
		bundle, expected = &pkg.identifier, &pkg.version
	}
	delivery, commandID, commandUUID := uuid.New(), uuid.New(), uuid.New()
	if err := commandorigin.Insert(ctx, tx, commandorigin.Automatic("catalogue patch policy"), commandID, commandUUID.String(), "InstallEnterpriseApplication", HostedCommandBody(), now.Add(commandTTL)); err != nil {
		return uuid.Nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
 SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), pkg.enrolment, commandID); err != nil {
		return uuid.Nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,
 patcher_publication,patcher_generation,patcher_assignment_id,definition_delivery_id,bundle_identifier,expected_version,requested_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, delivery, pkg.enrolment, commandUUID.String(), p.origin+hostedManifestLocator(delivery), manifest, file.URL, digest[:], pkg.size,
		pkg.publication, pkg.generation, pkg.assignment, pkg.definition, bundle, expected, now); err != nil {
		return uuid.Nil, fmt.Errorf("record patcher package delivery: %w", err)
	}
	if err := mdmdb.New(tx).RecordMDMHostedPackageDelivery(ctx, pgtype.UUID{Bytes: delivery, Valid: true}); err != nil {
		return uuid.Nil, err
	}
	// For a definitions package this names the package, not an installed app.
	entry, err := audit.NewMDMCatalogueSchedulerDeliveryRequested(audit.MDMCatalogueSchedulerDelivery{
		Enrolment: pkg.enrolment, Delivery: delivery, CommandUUID: commandUUID,
		BundleIdentifier: pkg.identifier, ExpectedVersion: pkg.version, PackageSHA256: digest, At: now.UTC(),
	})
	if err != nil {
		return uuid.Nil, err
	}
	return delivery, p.service.appender.Append(ctx, tx, entry)
}
