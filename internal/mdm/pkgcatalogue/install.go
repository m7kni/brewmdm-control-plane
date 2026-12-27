package pkgcatalogue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// InstallOnMac queues one approved catalogue revision without creating an
// assignment. A nil revision selects the currently promoted approved release. The
// item's scripts run around it as they do for an assignment. With a pre-install
// script the answer says that the package waits, and the package goes later under
// the same id.
//
// Fleet-wide Owners, Admins and fleet-wide Operators require only approval and
// install rights. Limited callers additionally require a live approved
// assignment or self-service offer covering enrolment for the resolved revision.
func (s *Service) InstallOnMac(ctx context.Context, session auth.Session, enrolment, item, revision uuid.UUID, key string) (appinstall.Delivery, error) {
	if !s.deliveryEnabled() {
		return appinstall.Delivery{}, ErrDeliveryUnavailable
	}
	var delivery appinstall.Delivery
	err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		delivery, err = s.installOnMacTx(ctx, tx, session, enrolment, item, revision, key)
		return err
	})
	if err != nil {
		return appinstall.Delivery{}, err
	}
	return delivery, nil
}

func (s *Service) installOnMacTx(ctx context.Context, tx pgx.Tx, session auth.Session, enrolment, item, revision uuid.UUID, key string) (appinstall.Delivery, error) {
	if _, _, hasOp := auth.OperationFromContext(ctx); !hasOp && enrolment != uuid.Nil {
		ctx = auth.WithOperation(ctx, opCatalogueInstall, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
	}
	authorize := func(selectedRevision uuid.UUID) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		var resolvedActor auth.Actor
		if session.SelectedGrant != nil {
			resolvedActor, err = auth.ResolveSelectedActor(ctx, tx, session, "packages:install")
		} else {
			resolvedActor, err = auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsCreate, auth.LockUpdate)
		}
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		if err != nil {
			return err
		}
		return authorizeInstallForActor(ctx, tx, resolvedActor, session.SelectedGrant != nil, item, selectedRevision, enrolment)
	}
	return s.apps.CreateCatalogueSelectionTx(ctx, tx, session, enrolment, item, revision, key, authorize, func() (appinstall.CatalogueSelection, error) {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return appinstall.CatalogueSelection{}, err
		}
		input, resolved, generation, err := s.resolveInstall(ctx, tx, enrolment, item, revision)
		if err != nil {
			return appinstall.CatalogueSelection{}, err
		}
		selected := appinstall.CatalogueSelection{Input: input, Revision: resolved}
		scripts, err := s.readInstallScripts(ctx, tx, item, enrolment)
		if err != nil || scripts.device == uuid.Nil {
			return selected, err
		}
		person, err := packageActor(session)
		if err != nil {
			return appinstall.CatalogueSelection{}, err
		}
		asked := macRequest{id: uuid.New(), item: item, revision: resolved, enrolment: enrolment, generation: generation, user: pgconv.ZeroToNullUUID(person.user), agentUse: pgconv.ZeroToNullUUID(session.TokenUseID().UUID)}
		if scripts.pre == nil {
			selected.Sent = func(delivery appinstall.Delivery) error {
				if asked.id, err = canonicalid.Read(delivery.ID); err != nil {
					return err
				}
				return recordInstall(ctx, tx, asked, scripts, now)
			}
			return selected, nil
		}
		selected.Hold = func() (appinstall.Delivery, error) {
			if err := recordInstall(ctx, tx, asked, scripts, now); err != nil {
				return appinstall.Delivery{}, err
			}
			return appinstall.Delivery{ID: asked.id.String(), BundleIdentifier: input.BundleIdentifier, ExpectedVersion: input.ExpectedVersion,
				State: appinstall.StateWaitingForScript, RequestedAt: now.UTC()}, s.auditScriptAsk(ctx, tx, session, asked, scripts.pre, now)
		}
		return selected, nil
	})
}

// InstallOnMacs validates a multi-Mac selection atomically before queueing any
// install. Duplicate enrolments (for example from overlapping groups) are
// deduplicated so a Mac is never queued twice. If any selected Mac fails scope,
// offer/assignment coverage or eligibility checks, nothing is queued.
func (s *Service) InstallOnMacs(ctx context.Context, session auth.Session, enrolments []uuid.UUID, item, revision uuid.UUID, key string) ([]appinstall.Delivery, error) {
	if !s.deliveryEnabled() {
		return nil, ErrDeliveryUnavailable
	}
	if session.SelectedGrant != nil {
		return nil, ErrForbidden
	}
	if item == uuid.Nil || len(enrolments) == 0 || slices.Contains(enrolments, uuid.Nil) || !appinstall.ValidIdempotencyKey(key) {
		return nil, ErrInvalid
	}
	unique := uniqueSortedUUIDs(enrolments)
	out := make([]appinstall.Delivery, 0, len(unique))
	err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: unique}); errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		for _, enrolment := range unique {
			perKey := key
			if len(unique) > 1 {
				sum := sha256.Sum256([]byte("brewmdm.catalogue-batch-install/v1:" + key + ":" + enrolment.String()))
				perKey = "batch-" + hex.EncodeToString(sum[:16])
			}
			delivery, err := s.installOnMacTx(ctx, tx, session, enrolment, item, revision, perKey)
			if err != nil {
				return err
			}
			out = append(out, delivery)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) resolveInstall(ctx context.Context, tx pgx.Tx, enrolment, item, revision uuid.UUID) (appinstall.Input, uuid.UUID, uuid.UUID, error) {
	reason, generation, err := eligibility(ctx, tx, enrolment)
	if err != nil {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, err
	}
	if reason != "" {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, ErrForbidden
	}
	var desired desiredRevision
	var digest []byte
	var bundle string
	var approved bool
	locked, err := loadCatalogueItem(ctx, tx, item, true)
	if err != nil {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, err
	}
	if locked.retired {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, errItemRetired
	}
	if locked.route != RouteCommand {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, ErrDeliveryRoute
	}
	err = tx.QueryRow(ctx, `SELECT r.id, r.target_version, r.package_sha256, r.package_size, COALESCE(r.source_url, ''), i.target_bundle_identifier, r.approved_at IS NOT NULL AND r.retired_at IS NULL
 FROM mdm_package_catalogue_items i JOIN mdm_package_catalogue_revisions r ON r.item_id=i.id
 WHERE i.id=$1 AND r.id=COALESCE(NULLIF($2, '00000000-0000-0000-0000-000000000000'::uuid), i.active_revision_id)`,
		item, revision).Scan(&desired.id, &desired.targetVersion, &digest, &desired.size, &desired.sourceURL, &bundle, &approved)
	if errors.Is(err, pgx.ErrNoRows) {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, ErrNotFound
	}
	if err != nil {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, err
	}
	if !approved {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, errRevisionUnapproved
	}
	if owned, err := nativeDeliveryHeld(ctx, tx, enrolment, bundle); err != nil {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, err
	} else if owned {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, errRouteHeldOnMac
	}
	if err := requirePackageMinimum(ctx, tx, desired.id, enrolment); err != nil {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, err
	}
	if len(digest) != len(desired.sha256) {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, ErrObjectUnavailable
	}
	if err := s.prepareBuilds(ctx, tx, locked); err != nil {
		return appinstall.Input{}, uuid.Nil, uuid.Nil, err
	}
	copy(desired.sha256[:], digest)
	packageURL := desired.sourceURL
	hostedOrigin := s.hostedOrigin(&desired)
	if packageURL == "" {
		if hostedOrigin == "" {
			return appinstall.Input{}, uuid.Nil, uuid.Nil, ErrDeliveryUnavailable
		}
		packageURL = appinstall.OneOffPackageURL(hostedOrigin, desired.id, generation)
	}
	return appinstall.Input{
		Package:          appinstall.Package{URL: packageURL, SHA256: desired.sha256, Size: desired.size},
		BundleIdentifier: bundle,
		ExpectedVersion:  desired.targetVersion,
		HostedOrigin:     hostedOrigin,
	}, desired.id, generation, nil
}
