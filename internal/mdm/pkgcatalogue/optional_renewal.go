package pkgcatalogue

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deliveryurl"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// RenewOptionalPackageLinks advances due configurations during the normal DDM
// sweep. It queues a sync, not a download or an install. The authenticated
// declaration read remains the only path that signs a URL for the new revision.
func (s *Service) RenewOptionalPackageLinks(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID) error {
	if s == nil || s.hosted == nil {
		return nil
	}
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	limits, err := LimitsV1()
	if err != nil {
		return err
	}
	// No URL issued for a revision can expire earlier than its publication
	// time plus one lifetime. Start halfway through that window to leave time
	// for the normal push and check-in, without extending any URL's expiry.
	rows, err := tx.Query(ctx, `SELECT c.identifier FROM mdm_declaration_assignments ca
 JOIN mdm_declarations c ON c.id=ca.declaration_id
 WHERE ca.enrolment_id=$1 AND c.current_revision_id IS NOT NULL
   AND c.declaration_class='configuration' AND starts_with(c.identifier,$2)
   AND c.updated_at <= clock_timestamp()-make_interval(secs => $3)
 ORDER BY c.identifier`, enrolment, declarative.OptionalPackagePrefix, limits.HostedURLLifetime.Seconds()/2)
	if err != nil {
		return err
	}
	identifiers, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(identifiers) == 0 {
		return err
	}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT `+statusfacts.CurrentCapabilitiesExpression("e")+`
 FROM mdm_enrolments e WHERE e.id=$1`, enrolment).Scan(&raw); err != nil {
		return err
	}
	capabilities := declarative.ParseClientCapabilities(raw)
	if !capabilities.Known || !capabilities.Permits("configuration", "com.apple.configuration.package") || !capabilities.Permits("activation", "com.apple.activation.simple") {
		return nil
	}
	engine := declarative.NewPostgresEngine(s.pool, false).WithStatusSubscriptionsEnabled(true)
	for _, identifier := range identifiers {
		offer, err := canonicalid.Read(strings.TrimPrefix(identifier, declarative.OptionalPackagePrefix))
		if err != nil || identifier != declarative.OptionalPackagePrefix+offer.String() {
			continue
		}
		// The maintenance caller owns the target prefix. Read lifecycle
		// after taking the same item lock as the other offer writers.
		var item uuid.UUID
		err = tx.QueryRow(ctx, `SELECT i.id FROM mdm_package_catalogue_items i
 JOIN mdm_self_service_offers o ON o.item_id=i.id WHERE o.id=$1 FOR SHARE OF i`, offer).Scan(&item)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		publication, err := readOptionalPublication(ctx, tx, enrolment, offer, "")
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		_, err = s.loadOptionalHosted(ctx, tx, publication.ConfigurationAssignment, deliveryurl.Publication{Activation: publication.ActivationAssignment, Offer: offer})
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrObjectUnavailable) {
			continue // Refused or busy; leave the existing revision alone.
		}
		if err != nil {
			return err
		}
		if err := engine.RefreshOptionalPackageTx(ctx, tx, scope, enrolment, offer); err != nil {
			return err // Includes any failure after writing: roll back the revision and sync.
		}
	}
	return nil
}
