package pkgcatalogue

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deliveryurl"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// The device-facing routes of a hosted delivery, as router patterns. The path
// carries the delivery, the expiry and the signature (internal/mdm/deliveryurl).
const (
	HostedManifestRoute = appinstall.HostedRoutePrefix + "{deliveryId}/{expires}/{signature}/manifest.plist"
	HostedPackageRoute  = appinstall.HostedRoutePrefix + "{deliveryId}/{expires}/{signature}/package.pkg"
)

// HostedPackage is the exact stored bytes of one hosted delivery, already
// checked against their recorded digest.
type HostedPackage struct {
	Body   io.ReadSeekCloser
	Size   int64
	SHA256 [32]byte
}

// EnableHostedDelivery prepares a catalogue instance for private hosted
// delivery. The caller must already have a package store and a producer, and
// separately compose the private handler and command materialiser. This does
// not mount a route, select a store, or change the served catalogue.
func (s *Service) EnableHostedDelivery(origin string, authenticator deliveryurl.Authenticator) error {
	if s == nil || s.apps == nil || s.store == nil || !appinstall.ValidHostedOrigin(origin) {
		return ErrDeliveryUnavailable
	}
	limits, err := LimitsV1()
	if err != nil {
		return ErrDeliveryUnavailable
	}
	signer, err := deliveryurl.NewSigner(authenticator, limits.HostedURLLifetime)
	if err != nil {
		return ErrDeliveryUnavailable
	}
	s.packageOrigin, s.hosted = origin, signer
	return nil
}

// hostedOrigin is the origin a delivery of desired is hosted from, "" when the
// Mac fetches its vendor URL.
func (s *Service) hostedOrigin(desired *desiredRevision) string {
	if s.hosted == nil || desired.sourceURL != "" {
		return ""
	}
	return s.packageOrigin
}

// hostedDelivery is one hosted delivery that is authorised now.
type hostedDelivery struct {
	id, item, revision, enrolment, generation uuid.UUID
	request                                   pgtype.UUID
	bundle, version, title                    string
	sha256                                    [32]byte
	size                                      int64
	now                                       time.Time
	publication                               deliveryurl.Publication
	configurationRevision, activationRevision uuid.UUID
	files                                     *DefinitionFileEvidence // what the patcher installer rests on
	patcherAssignment                         uuid.UUID               // set for the rollout's own deliveries
}

func (d hostedDelivery) binding(resource deliveryurl.Resource) deliveryurl.Binding {
	return deliveryurl.Binding{
		Resource: resource, Delivery: d.id, Revision: d.revision, Enrolment: d.enrolment, Generation: d.generation,
		Publication: d.publication, ConfigurationRevision: d.configurationRevision, ActivationRevision: d.activationRevision,
	}
}

// loadHosted reads one hosted command delivery and rechecks its live authority.
// The app, files-only and patcher readers use disjoint lineages and never infer
// one from another. The unchanged URL binding names the attempt and revision; the
// immutable definition attempt also pins its enrolment, consent and publication.
func (s *Service) loadHosted(ctx context.Context, tx pgx.Tx, id uuid.UUID) (hostedDelivery, error) {
	out, err := s.loadHostedApplication(ctx, tx, id)
	if !errors.Is(err, ErrNotFound) {
		return out, err
	}
	out, err = s.loadHostedDefinition(ctx, tx, id)
	if errors.Is(err, ErrNotFound) {
		out, err = s.loadHostedPatcher(ctx, tx, id)
	}
	if err != nil {
		return hostedDelivery{}, err
	}
	// The files reader also serves reports about what is already on the Mac, so
	// only a send or a download asks whether the assignment needs a review, and
	// whether another route has taken its title since the command was queued.
	if needed, err := s.patcherNeedsReview(ctx, tx, out.enrolment); err != nil {
		return hostedDelivery{}, err
	} else if needed {
		return hostedDelivery{}, ErrNotFound
	}
	if contested, err := patcherTitleContested(ctx, tx, out.patcherAssignment, out.enrolment); err != nil {
		return hostedDelivery{}, err
	} else if contested {
		return hostedDelivery{}, ErrNotFound
	}
	return out, nil
}

func (s *Service) loadHostedApplication(ctx context.Context, tx pgx.Tx, id uuid.UUID) (hostedDelivery, error) {
	row, err := mdmdb.New(tx).GetMDMHostedPackageDeliveryBinding(ctx, mdmdb.GetMDMHostedPackageDeliveryBindingParams{
		DeliveryID: pgconv.ZeroToNullUUID(id), HostedCommandBody: appinstall.HostedCommandBody(), OneOffLocatorPrefix: appinstall.OneOffPackageLocator,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return hostedDelivery{}, ErrNotFound
	}
	if err != nil {
		return hostedDelivery{}, err
	}
	generation := row.AssignmentGeneration
	if row.RequestID.Valid {
		generation = row.SelfServiceGeneration
	} else if row.OneOffGeneration.Valid {
		generation = row.OneOffGeneration
	}
	if !generation.Valid || generation.Bytes == uuid.Nil {
		return hostedDelivery{}, ErrNotFound
	}
	out := hostedDelivery{
		id: id, enrolment: row.EnrolmentID.Bytes, item: row.ItemID.Bytes, revision: row.RevisionID.Bytes,
		generation: generation.Bytes, request: row.RequestID,
		size: row.PackageSize, bundle: row.BundleIdentifier, version: row.ExpectedVersion, title: row.BundleIdentifier,
	}
	if len(row.PackageDigest) != len(out.sha256) {
		return hostedDelivery{}, ErrObjectUnavailable
	}
	copy(out.sha256[:], row.PackageDigest)
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, row.DeviceChannelID); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return hostedDelivery{}, ErrNotFound
	} else if err != nil {
		return hostedDelivery{}, err
	}
	reason, current, err := eligibility(ctx, tx, out.enrolment)
	if err != nil {
		return hostedDelivery{}, err
	}
	if reason != "" || current != out.generation {
		return hostedDelivery{}, ErrNotFound
	}
	var held bool
	if err := tx.QueryRow(ctx, `SELECT `+patcherBundleHeldSQL, out.bundle, out.enrolment).Scan(&held); err != nil {
		return hostedDelivery{}, err
	} else if held {
		return hostedDelivery{}, ErrNotFound
	}
	// The one-off install was itself the browser's authorisation. Its stored
	// locator already binds the approved revision and authentication generation.
	if !row.OneOffGeneration.Valid {
		authorised, err := hostedAuthorised(ctx, tx, out)
		if err != nil {
			return hostedDelivery{}, err
		}
		if !authorised {
			return hostedDelivery{}, ErrNotFound
		}
	}
	out.now, err = storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return hostedDelivery{}, err
	}
	if allowed, err := observation.StandingHostedInventoryAllows(ctx, tx, id, out.now); err != nil {
		return hostedDelivery{}, err
	} else if !allowed {
		return hostedDelivery{}, ErrNotFound
	}
	if s.hostedClock != nil {
		out.now = s.hostedClock()
	}
	return out, nil
}

func (s *Service) hostedNow(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	if s.hostedClock != nil {
		return s.hostedClock(), nil
	}
	return storepkg.DatabaseNow(ctx, tx)
}

// hostedAuthorised reports whether the authority the delivery was queued under
// still stands: a live assignment that covers the Mac and is fixed to the
// revision, or follows approved releases and the item has promoted it; or the
// Mac's own self-service request, decided as its offer asks, while the exact
// companion offer still covers the Mac and the requester still has its verified
// correlation to the delivery's enrolment. A promotion changes neither the
// bytes nor the authority of a delivery already issued. Neither authority depends
// on who made the correlation.
func hostedAuthorised(ctx context.Context, tx pgx.Tx, d hostedDelivery) (bool, error) {
	queries := mdmdb.New(tx)
	if d.request.Valid {
		request, err := queries.GetMDMHostedSelfServiceRequest(ctx, d.request)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		approved := request.Approval == ApprovalRequired && request.Decision.Valid && request.Decision.String == "approved"
		unattended := request.Approval == ApprovalNotRequired && !request.Decision.Valid
		if !approved && !unattended {
			return false, nil
		}
		// A live offer is not a current endpoint-to-enrolment binding.
		if current, err := deviceEnrolment(ctx, tx, request.DeviceID.Bytes); err != nil || current != d.enrolment {
			return false, err
		}
		return observation.OfferCovers(ctx, tx, request.OfferID.Bytes, request.DeviceID.Bytes, d.enrolment)
	}
	// Serve already-issued work under its original authority. Retirement
	// cancels unsent commands in the queue; it does not unassign the item.
	assignments, err := readCoverage(ctx, tx, coveredSQL, d.item, d.enrolment)
	if err != nil || len(assignments) == 0 {
		return false, err
	}
	ids := make([]pgtype.UUID, len(assignments))
	for i, id := range assignments {
		ids[i] = pgconv.ZeroToNullUUID(id)
	}
	return queries.HasMDMHostedPackageAssignment(ctx, mdmdb.HasMDMHostedPackageAssignmentParams{
		ItemID: pgconv.ZeroToNullUUID(d.item), Assignments: ids, RevisionID: pgconv.ZeroToNullUUID(d.revision),
	})
}

func (s *Service) hostedURL(route string, d hostedDelivery, access deliveryurl.Access) string {
	return s.packageOrigin + appinstall.HostedRoutePrefix + d.id.String() + "/" + access.Expires() + "/" + access.Signature() + route
}

// Materialise implements command.SecretMaterialiser for a hosted delivery's
// install, in the transaction that sends it. It issues a manifest URL that lasts
// one lifetime from now, so a command sent again (after NotNow, or a Mac's
// absence) carries a fresh one for the same delivery and revision. A delivery
// that is no longer authorised parks: nothing is sent.
func (s *Service) Materialise(ctx context.Context, tx pgx.Tx, delivery command.SecretDelivery) ([]byte, error) {
	if s == nil || s.hosted == nil || tx == nil || delivery.RequestType != "InstallEnterpriseApplication" {
		return nil, command.ErrSecretUnavailable
	}
	id, err := mdmdb.New(tx).FindMDMHostedPackageDeliveryForCommand(ctx, mdmdb.FindMDMHostedPackageDeliveryForCommandParams{
		CommandID: pgconv.ZeroToNullUUID(delivery.CommandID), QueueID: pgconv.ZeroToNullUUID(delivery.QueueID),
		CommandUuid: delivery.CommandUUID, EnrolmentID: pgconv.ZeroToNullUUID(delivery.EnrolmentID),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, command.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	hosted, err := s.loadHosted(ctx, tx, id.Bytes)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrObjectUnavailable) {
		return nil, command.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	if hosted.files != nil {
		// Sending needs a reading as recent as queueing did.
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return nil, err
		}
		if !hosted.files.AdmitsInstaller(now) {
			return nil, command.ErrSecretUnavailable
		}
	}
	access, err := s.hosted.Sign(ctx, tx, hosted.binding(deliveryurl.ResourcePackageManifest), hosted.now)
	if err != nil {
		return nil, err
	}
	return appinstall.HostedInstallCommand(delivery.CommandUUID, s.hostedURL("/manifest.plist", hosted, access))
}

// verifyHosted reads the delivery and checks access against it in one read-only
// snapshot, then runs the callback in it. Every refusal is ErrNotFound.
func (s *Service) verifyHosted(ctx context.Context, resource deliveryurl.Resource, id uuid.UUID, access deliveryurl.Access, then func(pgx.Tx, hostedDelivery) error) error {
	if s == nil || s.hosted == nil || id == uuid.Nil {
		return ErrNotFound
	}
	read := func(tx pgx.Tx) error {
		var hosted hostedDelivery
		var err error
		if publication := access.Publication(); publication != (deliveryurl.Publication{}) {
			hosted, err = s.loadOptionalHosted(ctx, tx, id, publication)
		} else {
			hosted, err = s.loadHosted(ctx, tx, id)
		}
		if err != nil {
			return err
		}
		if err := s.hosted.Verify(ctx, tx, hosted.binding(resource), access, hosted.now); errors.Is(err, deliveryurl.ErrRefused) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		return then(tx, hosted)
	}
	return storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return refusalRollback(read(tx))
	})
}

// refusalRollback keeps a refused delivery out of the transaction failure log.
func refusalRollback(err error) error {
	if err == ErrNotFound { //nolint:errorlint // Only a direct refusal is expected: a wrapped or joined error can hold a real failure.
		return storepkg.ExpectedRollback(err)
	}
	return err
}

// HostedManifest returns the install manifest of a hosted delivery. Its package
// URL is signed for the same delivery and ends when access does.
func (s *Service) HostedManifest(ctx context.Context, id uuid.UUID, access deliveryurl.Access) ([]byte, error) {
	var manifest []byte
	err := s.verifyHosted(ctx, deliveryurl.ResourcePackageManifest, id, access, func(tx pgx.Tx, hosted hostedDelivery) error {
		packageAccess, err := s.hosted.SignWith(ctx, tx, hosted.binding(deliveryurl.ResourcePackage), access)
		if err != nil {
			return err
		}
		pkg := appinstall.Package{URL: s.hostedURL("/package.pkg", hosted, packageAccess), SHA256: hosted.sha256, Size: hosted.size}
		manifest, err = pkg.ManifestWithTitle(hosted.bundle, hosted.version, hosted.title)
		return err
	})
	if err != nil {
		return nil, err
	}
	return manifest, nil
}

// OpenHostedPackage opens the exact bytes of a hosted delivery's own revision,
// whatever the item's active revision is now. The whole object is checked
// against its digest before any byte of any range is served.
func (s *Service) OpenHostedPackage(ctx context.Context, id uuid.UUID, access deliveryurl.Access) (HostedPackage, error) {
	var hosted hostedDelivery
	if err := s.verifyHosted(ctx, deliveryurl.ResourcePackage, id, access, func(_ pgx.Tx, verified hostedDelivery) error {
		hosted = verified
		return nil
	}); err != nil {
		return HostedPackage{}, err
	}
	file, err := s.openRevisionObject(ctx, hosted.item, hosted.revision, hosted.sha256, hosted.size)
	if err != nil {
		return HostedPackage{}, err
	}
	return HostedPackage{Body: file, Size: hosted.size, SHA256: hosted.sha256}, nil
}
