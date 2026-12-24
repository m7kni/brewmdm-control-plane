package pkgcatalogue

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deliveryurl"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// SystemViewOfferEvidence describes the recorded native route, not the Mac's
// management app or an exclusive update-owner verdict. Available means the
// exact pair still passes device eligibility and private delivery checks.
// Neither an installer receipt nor a matching app version proves what ran.
type SystemViewOfferEvidence struct {
	EnrolmentID        *string    `json:"enrolmentId"`
	Available          bool       `json:"available"`
	PackageState       *string    `json:"packageState"`
	PackageObservedAt  *time.Time `json:"packageObservedAt"`
	ObservedAppVersion *string    `json:"observedAppVersion"`
	AppObservedAt      *time.Time `json:"appObservedAt"`
}

func (s *Service) readSystemViewOfferEvidence(ctx context.Context, tx pgx.Tx, item catalogueItem, offer Offer) (*SystemViewOfferEvidence, error) {
	out := &SystemViewOfferEvidence{}
	if offer.WithdrawnAt != nil {
		return out, nil
	}
	offerID := uuid.MustParse(offer.ID) // parsed database UUID from scanOffer
	enrolment, err := optionalOfferTarget(ctx, tx, offerID)
	if err != nil || enrolment == uuid.Nil {
		return out, err
	}
	enrolmentID := enrolment.String()
	out.EnrolmentID = &enrolmentID
	if s.hosted == nil {
		return out, nil
	}
	target, err := readOptionalPackageTarget(ctx, tx, enrolment)
	if errors.Is(err, ErrNotFound) {
		return out, nil
	}
	if err != nil || target.targetEligibility() != SystemViewTargetEligible {
		return out, err
	}
	publication, err := readOptionalPublication(ctx, tx, enrolment, offerID, "")
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	delivery, err := s.loadOptionalHosted(ctx, tx, publication.ConfigurationAssignment, deliveryurl.Publication{Activation: publication.ActivationAssignment, Offer: offerID})
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrObjectUnavailable) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	out.Available = true
	facts, current, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, enrolment)
	if err != nil || !current {
		return out, err
	}
	for _, fact := range facts.Items {
		if fact.StatusItem != "package.list" {
			continue
		}
		limits, err := LimitsV1()
		if err != nil {
			return nil, err
		}
		var appVersion string
		if err := tx.QueryRow(ctx, `SELECT target_version FROM mdm_package_catalogue_revisions WHERE id=$1 AND item_id=$2`, delivery.revision, item.id).Scan(&appVersion); err != nil {
			return nil, err
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return nil, err
		}
		// The offer is immutable. Renewing its URL does not create another
		// package publication or invalidate its exact declaration receipt.
		intent := DeclaredPackageRevision{
			Revision: delivery.revision, Enrolment: enrolment, Generation: delivery.generation,
			Configuration:    declarative.OptionalPackagePrefix + offer.ID,
			InstallerVersion: delivery.version, AppVersion: appVersion, PublishedAt: offer.CreatedAt,
		}
		app, err := observeAssignment(ctx, tx, enrolment, item, limits, true)
		if err != nil {
			return nil, err
		}
		progress := intent.Observe(enrolment, delivery.generation, fact, app, now, limits)
		if progress.PackageState != "" {
			out.PackageState, out.PackageObservedAt = &progress.PackageState, progress.PackageObservedAt
		}
		if progress.AppVersionObserved {
			out.ObservedAppVersion, out.AppObservedAt = app.Version, app.ObservedAt
		}
		break
	}
	return out, nil
}
