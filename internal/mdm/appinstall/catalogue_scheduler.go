package appinstall

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
)

// ScheduledCatalogueProducer is the enterprise producer for standing intent.
// Its hosted origin is bound in service composition, never by a work item.
type ScheduledCatalogueProducer struct {
	service *Service
	origin  string
}

func NewScheduledCatalogueProducer(service *Service, hostedOrigin string) (*ScheduledCatalogueProducer, error) {
	if service == nil || (hostedOrigin != "" && !ValidHostedOrigin(hostedOrigin)) {
		return nil, ErrInvalidDelivery
	}
	return &ScheduledCatalogueProducer{service: service, origin: hostedOrigin}, nil
}

// StandingCatalogueTarget binds one target and item to their acquired locks.
// Only LockStandingCatalogueTarget can create a usable value.
type StandingCatalogueTarget struct {
	tx        pgx.Tx
	scope     *mdmboundary.TargetMutationScope
	item      uuid.UUID
	enrolment uuid.UUID
}

// StandingCatalogueCoverage selects assignments of $1 that cover enrolment $2.
const StandingCatalogueCoverage = observation.StandingCatalogueCoverage

var ErrStandingCatalogueBudget = errors.New("standing catalogue target exceeds sweep budget")

// LockStandingCatalogueTarget freezes authority after the target prefix. Item
// writers lock the item. Membership writers lock the group before changing its
// revision. Include historical groups because their current coverage is part of
// the retry-period proof. The bound refuses, rather than truncates, authority.
func LockStandingCatalogueTarget(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, item, enrolment uuid.UUID, groupLimit int) (*StandingCatalogueTarget, error) {
	if scope.Require(tx, []uuid.UUID{enrolment}) != nil || item == uuid.Nil || enrolment == uuid.Nil || groupLimit < 1 {
		return nil, ErrInvalidDelivery
	}
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		return nil, err
	}
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); err != nil {
		return nil, err
	}
	var locked uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM mdm_package_catalogue_items WHERE id=$1 FOR SHARE`, item).Scan(&locked); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT g.id FROM device_groups g WHERE g.id IN (
 SELECT DISTINCT a.group_id FROM mdm_package_catalogue_assignments a
 WHERE a.item_id=$1 AND a.group_id IS NOT NULL ORDER BY a.group_id LIMIT $2
 ) ORDER BY g.id FOR SHARE OF g`, item, groupLimit+1)
	if err != nil {
		return nil, err
	}
	groups, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	if len(groups) > groupLimit {
		return nil, ErrStandingCatalogueBudget
	}
	if len(groups) != 0 {
		// Automatic correlation can update an existing row without the device
		// lock. Share-lock the row even when it isn't verified. A new row for
		// this channel needs the FK share on our already-locked device row.
		var endpoint *uuid.UUID
		err = tx.QueryRow(ctx, `SELECT agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id=$1 FOR SHARE`, channel).Scan(&endpoint)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		// An additional binding to this endpoint would require a foreign-key
		// share lock. Exclude it (and endpoint retirement) before re-reading
		// uniqueness. Existing high/verified rows already count as bindings.
		if endpoint != nil {
			if err := tx.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, *endpoint).Scan(&locked); err != nil {
				return nil, err
			}
		}
	}
	return &StandingCatalogueTarget{tx: tx, scope: scope, item: item, enrolment: enrolment}, nil
}

// CreateTx resolves the exact approved standing revision under the target's
// locks. expectedRevision is only an equality check on the scheduler decision.
// The caller records the numbered attempt and progress in this transaction.
func (p *ScheduledCatalogueProducer) CreateTx(ctx context.Context, tx pgx.Tx, target *StandingCatalogueTarget, expectedRevision uuid.UUID) (Delivery, error) {
	if p == nil || target == nil || target.tx != tx || target.scope.Require(tx, []uuid.UUID{target.enrolment}) != nil || expectedRevision == uuid.Nil {
		return Delivery{}, ErrInvalidDelivery
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT r.id, i.target_bundle_identifier, r.target_version,
 r.package_sha256, r.package_size, COALESCE(r.source_url,'')
 FROM mdm_package_catalogue_assignments a
 JOIN mdm_package_catalogue_items i ON i.id=a.item_id
 JOIN mdm_package_catalogue_revisions r ON r.item_id=i.id AND r.id=COALESCE(a.revision_id,i.active_revision_id)
 WHERE `+StandingCatalogueCoverage+` AND a.withdrawn_at IS NULL AND r.approved_at IS NOT NULL AND i.retired_at IS NULL AND i.delivery_route='command' AND r.retired_at IS NULL
 LIMIT 2`, target.item, target.enrolment)
	if err != nil {
		return Delivery{}, err
	}
	approvedRows, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (approvedPackage, error) {
		var a approvedPackage
		return a, r.Scan(&a.revision, &a.bundle, &a.version, &a.digest, &a.size, &a.url)
	})
	if err != nil {
		return Delivery{}, err
	}
	if len(approvedRows) != 1 || approvedRows[0].revision != expectedRevision {
		return Delivery{}, ErrForbidden
	}
	a := approvedRows[0]
	if a.url == "" {
		if p.origin == "" {
			return Delivery{}, ErrForbidden
		}
		a.hosted = p.origin + "/mdm/v1/package-catalogue/revisions/" + a.revision.String() + "/package"
	}
	return p.send(ctx, tx, target.scope, target.enrolment, a, uuid.Nil, commandorigin.Automatic("catalogue assignment"))
}

// CreateRequestedTx sends the package that a person asked for on one Mac, after
// its pre-install script passed there. The recorded ask is the authority, so it is
// read here: open, not sent before, with a pass that no other package used, for a
// revision that is still approved. A self-service ask also needs its live offer.
// The delivery takes the ask's id. The caller holds the target scope and the locked
// ask, and records its own rows and the use of the pass in this transaction.
func (p *ScheduledCatalogueProducer) CreateRequestedTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, request uuid.UUID) (Delivery, error) {
	if p == nil || request == uuid.Nil {
		return Delivery{}, ErrInvalidDelivery
	}
	var a approvedPackage
	var item, enrolment, generation uuid.UUID
	var oneOff bool
	var user, use uuid.NullUUID
	err := tx.QueryRow(ctx, `SELECT r.id, i.target_bundle_identifier, r.target_version, r.package_sha256, r.package_size, COALESCE(r.source_url,''),
 i.id, q.enrolment_id, q.authentication_generation, q.self_service_request_id IS NULL,
 COALESCE(q.requested_by_user_id,(SELECT actor_user_id FROM api_token_audit_events WHERE id=q.agent_use_id AND operation='use')),q.agent_use_id
 FROM mdm_package_catalogue_mac_requests q
 JOIN mdm_package_catalogue_items i ON i.id=q.item_id AND i.retired_at IS NULL AND i.delivery_route='command'
 JOIN mdm_package_catalogue_revisions r ON r.item_id=q.item_id AND r.id=q.revision_id AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
 JOIN mdm_enrolments e ON e.id=q.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=q.authentication_generation
 WHERE q.id=$1 AND q.kind='install' AND q.closed_at IS NULL
 AND EXISTS (SELECT 1 FROM mdm_package_catalogue_script_steps st WHERE st.mac_request_id=q.id AND st.stage='pre-install'
  AND st.closed_reason='passed' AND st.delivery_id IS NULL AND st.script_id=i.preinstall_script_id AND st.script_revision=i.preinstall_script_revision)
 AND NOT EXISTS (SELECT 1 FROM mdm_enterprise_application_deliveries sent WHERE sent.id=q.id)
 AND (q.self_service_request_id IS NULL OR EXISTS (SELECT 1 FROM mdm_self_service_requests ask
  JOIN mdm_self_service_offers o ON o.id=ask.offer_id AND o.withdrawn_at IS NULL
  WHERE ask.id=q.self_service_request_id AND ask.enrolment_id=q.enrolment_id AND ask.revision_id=q.revision_id
  AND CASE ask.approval WHEN 'required' THEN ask.decision='approved' ELSE ask.decision IS NULL END))`, request).
		Scan(&a.revision, &a.bundle, &a.version, &a.digest, &a.size, &a.url, &item, &enrolment, &generation, &oneOff, &user, &use)
	if errors.Is(err, pgx.ErrNoRows) {
		return Delivery{}, ErrForbidden
	}
	if err != nil {
		return Delivery{}, err
	}
	if a.url == "" {
		if p.origin == "" {
			return Delivery{}, ErrForbidden
		}
		a.hosted = p.origin + "/mdm/v1/package-catalogue/revisions/" + a.revision.String() + "/package"
		if oneOff {
			a.hosted = OneOffPackageURL(p.origin, a.revision, generation)
		}
	}
	var origin commandorigin.Origin
	if user.Valid || use.Valid {
		origin = commandorigin.Personal(user.UUID, use, authz.OperationsCreate)
	} else {
		origin = commandorigin.Automatic("self-service offer or legacy request")
	}
	result, err := p.send(ctx, tx, scope, enrolment, a, request, origin)
	if err != nil || !oneOff {
		return result, err
	}
	return result, linkOneOff(ctx, tx, result.ID, item, a.revision)
}

type approvedPackage struct {
	revision        uuid.UUID
	bundle, version string
	digest          []byte
	size            int64
	url             string // the vendor's, or "" for a package that this server hosts
	hosted          string // the identity of a hosted package
}

// send queues one approved package and records the scheduler as its sender. A
// nil id takes a new one.
func (p *ScheduledCatalogueProducer) send(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, a approvedPackage, id uuid.UUID, origin commandorigin.Origin) (Delivery, error) {
	var digest [32]byte
	if len(a.digest) != len(digest) {
		return Delivery{}, ErrInvalidDelivery
	}
	copy(digest[:], a.digest)
	input := Input{EnrolmentID: enrolment.String(), BundleIdentifier: a.bundle, ExpectedVersion: a.version,
		Package: Package{URL: a.url, SHA256: digest, Size: a.size}}
	if a.hosted != "" {
		input.HostedOrigin, input.Package.URL = p.origin, a.hosted
	}
	result, err := p.service.createTx(ctx, tx, scope, auth.Session{}, input, nil, catalogueAuthority{checked: true, scheduled: true, id: id, origin: origin})
	if err != nil {
		return Delivery{}, err
	}
	entry, err := audit.NewMDMCatalogueSchedulerDeliveryRequested(audit.MDMCatalogueSchedulerDelivery{
		Enrolment: enrolment, Delivery: uuid.MustParse(result.ID), CommandUUID: uuid.MustParse(result.CommandUUID),
		BundleIdentifier: a.bundle, ExpectedVersion: a.version, PackageSHA256: digest, At: result.RequestedAt,
	})
	if err != nil {
		return Delivery{}, err
	}
	if err := p.service.appender.Append(ctx, tx, entry); err != nil {
		return Delivery{}, err
	}
	return result, nil
}
