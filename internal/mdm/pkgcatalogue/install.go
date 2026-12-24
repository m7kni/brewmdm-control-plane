package pkgcatalogue

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// InstallOnMac queues one approved catalogue revision without creating an
// assignment. A nil revision selects the currently promoted approved release. The
// item's scripts run around it as they do for an assignment. With a pre-install
// script the answer says that the package waits, and the package goes later under
// the same id.
func (s *Service) InstallOnMac(ctx context.Context, session auth.Session, enrolment, item, revision uuid.UUID, key string) (appinstall.Delivery, error) {
	if !s.deliveryEnabled() {
		return appinstall.Delivery{}, ErrDeliveryUnavailable
	}
	return s.apps.CreateCatalogueSelection(ctx, session, enrolment, item, revision, key, func(tx pgx.Tx) (appinstall.CatalogueSelection, error) {
		input, resolved, generation, err := s.resolveInstall(ctx, tx, enrolment, item, revision)
		if err != nil {
			return appinstall.CatalogueSelection{}, err
		}
		selected := appinstall.CatalogueSelection{Input: input, Revision: resolved}
		scripts, err := s.readInstallScripts(ctx, tx, item, enrolment)
		if err != nil || scripts.device == uuid.Nil {
			return selected, err
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return appinstall.CatalogueSelection{}, err
		}
		person, err := browserActor(session)
		if err != nil {
			return appinstall.CatalogueSelection{}, err
		}
		asked := macRequest{id: uuid.New(), item: item, revision: resolved, enrolment: enrolment, generation: generation, user: hostedUUID(person.user), agentUse: agentUseOf(session)}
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
