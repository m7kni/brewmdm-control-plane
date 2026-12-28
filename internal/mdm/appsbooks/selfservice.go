package appsbooks

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Licensed Self Service (#4321). A group assignment that makes an App Store app
// optional is also the offer a local user of a covered Mac can ask for. The
// request queues nothing itself. While it is open, the assignment it names
// counts as required on that Mac (requestedModeSQL), and the install producer
// makes the one install that fulfils it. An app that was offered by declaration
// keeps that declaration, which becomes Required in place: the Mac removes an app
// when its declaration goes, and a user may have installed the offer already.
//
// A request is bound to one assignment, enrolment, authentication generation
// and install. Only evidence of that install confirms it.

// Store request states, a subset of the managed catalogue v3 vocabulary.
const (
	StoreRequestAwaitingLicence      = "awaiting-licence"
	StoreRequestOnHold               = "on-hold"
	StoreRequestQueued               = "queued"
	StoreRequestAwaitingConfirmation = "awaiting-confirmation"
	StoreRequestConfirmed            = "confirmed"
	StoreRequestFailed               = "failed"
)

const (
	storeFailureReenrolled = "re-enrolled"     // the Mac authenticated again after the request
	storeFailureWithdrawn  = "offer-withdrawn" // the assignment no longer offers the app to this Mac
	storeFailureLost       = "delivery-lost"   // the command ended without an answer
	storeFailureReplaced   = "superseded"      // a later request took over
)

var (
	// ErrStoreOfferNotFound means no optional assignment offers the item.
	ErrStoreOfferNotFound = errors.New("licensed self-service offer was not found")
	// ErrStoreRequestConflict means the offer changed, delivery is held or not
	// needed, or another request is in progress.
	ErrStoreRequestConflict = errors.New("licensed self-service request conflicts with the current state")
)

// requestedModeSQL and requestedModeEndSQL wrap an enrolment expression and give
// the effective mode of group assignment a on that enrolment. Once the request's
// own install is retired the request has ended, so a Mac that leaves the group and
// comes back is not sent the app again. The function mdm_app_config_ddm_material
// repeats this rule.
const (
	requestedModeSQL = `CASE WHEN EXISTS (SELECT 1 FROM mdm_licensed_self_service_requests asked
  JOIN mdm_enrolments asker ON asker.id=asked.enrolment_id
  JOIN mdm_devices asking ON asking.device_channel_id=asker.device_channel_id AND asking.authentication_generation=asked.authentication_generation
  WHERE asked.closed_at IS NULL AND asked.group_assignment_id=a.id
   AND NOT EXISTS (SELECT 1 FROM mdm_licensed_self_service_fulfilments done JOIN mdm_apps_books_installs made ON made.id=done.install_id
    WHERE done.request_id=asked.id AND made.retired_at IS NOT NULL)
   AND asked.enrolment_id=`
	requestedModeEndSQL = `) THEN 'required' ELSE a.install_mode END`
)

// endUncoveredStoreRequestsSQL closes the requests that have no install and whose
// assignment no longer reaches their Mac. A Mac that comes back starts afresh.
const endUncoveredStoreRequestsSQL = `WITH ` + coveredInstallsCTE + `
UPDATE mdm_licensed_self_service_requests r SET closed_at=clock_timestamp()
WHERE r.unit_id=$1 AND r.closed_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_licensed_self_service_fulfilments f WHERE f.request_id=r.id)
 AND NOT EXISTS (SELECT 1 FROM sources s WHERE s.group_assignment_id=r.group_assignment_id AND s.enrolment_id=r.enrolment_id)`

// bindStoreRequestsSQL records the install made for each open request. A command
// from before the request never fulfils it. bindDeclaredStoreRequestSQL records the
// older declared install $2 that reviseDeclaredInstall has just sent again.
const (
	bindStoreRequestsSQL        = bindStoreRequestSQL + `i.created_at>=r.requested_at` + bindStoreRequestEndSQL
	bindDeclaredStoreRequestSQL = bindStoreRequestSQL + `i.id=$2` + bindStoreRequestEndSQL
	bindStoreRequestSQL         = `INSERT INTO mdm_licensed_self_service_fulfilments(request_id,install_id)
SELECT r.id,i.id FROM mdm_licensed_self_service_requests r
JOIN mdm_apps_books_group_assignments a ON a.id=r.group_assignment_id AND a.removed_at IS NULL
JOIN mdm_enrolments e ON e.id=r.enrolment_id
JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=r.authentication_generation
JOIN mdm_apps_books_installs i ON (i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id)=(r.unit_id,r.adam_id,r.pricing_param,r.enrolment_id)
 AND i.retired_at IS NULL AND i.install_mode='Required' AND `
	bindStoreRequestEndSQL = `
WHERE r.unit_id=$1 AND r.closed_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_licensed_self_service_fulfilments f WHERE f.request_id=r.id)
ON CONFLICT DO NOTHING`
)

// StoreItemID is the stable, opaque identifier of one licensed asset in one
// library.
func StoreItemID(unit uuid.UUID, asset Asset) uuid.UUID {
	return uuid.NewSHA1(unit, []byte("brewmdm.licensed-store-item.v1\x00"+asset.AdamID+"\x00"+asset.PricingParam))
}

// StoreRequest is one local user's request with its state decided at read time.
type StoreRequest struct {
	ID          uuid.UUID
	ItemID      uuid.UUID
	OfferID     uuid.UUID
	AppStoreID  string
	RequestedAt time.Time
	State       string
	StateAt     time.Time
	Reason      *string
}

// StoreOffer is one optional App Store app offered to a Mac.
type StoreOffer struct {
	ItemID           uuid.UUID
	OfferID          uuid.UUID
	Unit             uuid.UUID
	Asset            Asset
	DisplayName      string
	RequestAvailable bool
	Request          *StoreRequest
	// Bundle is the app's verified bundle identifier. InstallState
	// (observation.State*) and InstalledVersion are set by PlaceStoreOffersTx.
	Bundle           string
	InstallState     string
	InstalledVersion string
}

// storeOffersSQL lists the assets that only optional assignments offer to
// enrolment $1, or that an open request already made required there. A required
// assignment delivers the app itself, so it leaves nothing to ask for. The
// oldest optional assignment is the offer, which keeps it stable when a second
// group offers the same app. A Mac app needs a verified bundle identifier and
// catalogue evidence that its library can license it to a Mac.
const storeOffersSQL = `WITH ` + enrolmentSourcesCTE + `, authored AS (
 SELECT s.unit_id,s.adam_id,s.pricing_param,s.group_assignment_id,s.assigned_at,COALESCE(g.install_mode,s.install_mode) AS install_mode
 FROM sources s LEFT JOIN mdm_apps_books_group_assignments g ON g.id=s.group_assignment_id
), offered AS (
 SELECT unit_id,adam_id,pricing_param,(array_agg(group_assignment_id ORDER BY assigned_at,group_assignment_id))[1] AS offer
 FROM authored GROUP BY unit_id,adam_id,pricing_param HAVING bool_and(install_mode='optional')
)
SELECT o.unit_id,o.adam_id,o.pricing_param,o.offer,COALESCE(NULLIF(b.store_name,''),b.bundle_identifier),b.bundle_identifier,
 NOT EXISTS (` + livePatcherTitleClaimsSQL + `
  AND claim.enrolment_id=$1 AND lower(item.target_bundle_identifier)=lower(b.bundle_identifier))
 AND (COALESCE(p.enabled,false) OR EXISTS (SELECT 1 FROM mdm_apps_books_assignments l
  WHERE (l.unit_id,l.adam_id,l.pricing_param,l.serial_number)=(o.unit_id,o.adam_id,o.pricing_param,$2) AND l.assigned AND NOT l.uncertain))
FROM offered o JOIN mdm_apps_books_asset_bundles b ON b.adam_id=o.adam_id
LEFT JOIN mdm_apps_books_licence_plans p ON (p.unit_id,p.adam_id,p.pricing_param)=(o.unit_id,o.adam_id,o.pricing_param)
WHERE o.adam_id ~ '^[1-9][0-9]{0,18}$' AND EXISTS (SELECT 1 FROM mdm_apps_books_catalogue_asset_observations seen
 JOIN mdm_apps_books_catalogue_rows r ON r.snapshot_id=seen.snapshot_id
 WHERE seen.unit_id=o.unit_id AND r.adam_id=o.adam_id AND r.pricing_param=o.pricing_param
  AND r.product_type='App' AND r.device_assignable IS TRUE AND 'macOS'=ANY(r.supported_platforms))
ORDER BY o.unit_id,o.adam_id,o.pricing_param`

// StoreOffersTx lists what enrolment may ask for, with the latest request that
// local user localUID made from device. It reads in the caller's snapshot.
func StoreOffersTx(ctx context.Context, tx pgx.Tx, device, enrolment uuid.UUID, localUID uint64) ([]StoreOffer, error) {
	serial, platform, blocker, err := licenceSerial(ctx, tx, enrolment)
	if err != nil || blocker != "" || platform != "macOS" {
		return nil, err
	}
	rows, err := tx.Query(ctx, storeOffersSQL, enrolment, serial)
	if err != nil {
		return nil, err
	}
	offers, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (StoreOffer, error) {
		var out StoreOffer
		err := row.Scan(&out.Unit, &out.Asset.AdamID, &out.Asset.PricingParam, &out.OfferID, &out.DisplayName, &out.Bundle, &out.RequestAvailable)
		out.ItemID = StoreItemID(out.Unit, out.Asset)
		return out, err
	})
	if err != nil || len(offers) == 0 {
		return nil, err
	}
	installs, err := readInstallProjection(ctx, tx, `i.enrolment_id=$1 AND i.serial_number=$2 AND (i.unit_id,i.adam_id,i.pricing_param) IN (
 SELECT * FROM unnest($3::uuid[],$4::text[],$5::text[]))`, len(offers), append([]any{enrolment, serial}, storeKeys(offers)...)...)
	if err != nil {
		return nil, err
	}
	managed := map[uuid.UUID]bool{}
	for _, install := range installs {
		if install.Install.State == InstallManaged {
			managed[StoreItemID(install.Unit, Asset{AdamID: install.Adam, PricingParam: install.Pricing})] = true
		}
	}
	requests, err := readStoreRequests(ctx, tx, `r.device_id=$1 AND r.requester_local_uid=$2 AND r.id IN (
 SELECT DISTINCT ON (own.unit_id,own.adam_id,own.pricing_param) own.id FROM mdm_licensed_self_service_requests own
 WHERE own.device_id=$1 AND own.requester_local_uid=$2 AND (own.unit_id,own.adam_id,own.pricing_param) IN (SELECT * FROM unnest($3::uuid[],$4::text[],$5::text[]))
 ORDER BY own.unit_id,own.adam_id,own.pricing_param,own.requested_at DESC,own.id DESC)`,
		len(offers), append([]any{device, int64(localUID)}, storeKeys(offers)...)...) // #nosec G115 -- the caller bounds the UID to 32 bits.
	if err != nil {
		return nil, err
	}
	// One request at a time holds an app's delivery to a Mac. Another user's
	// makes the app unavailable to this one, without saying whose it is.
	others, err := readStoreRequests(ctx, tx, `r.enrolment_id=$1 AND r.requester_local_uid<>$2 AND r.closed_at IS NULL
 AND (r.unit_id,r.adam_id,r.pricing_param) IN (SELECT * FROM unnest($3::uuid[],$4::text[],$5::text[]))`,
		len(offers), append([]any{enrolment, int64(localUID)}, storeKeys(offers)...)...) // #nosec G115 -- the caller bounds the UID to 32 bits.
	if err != nil {
		return nil, err
	}
	taken := map[uuid.UUID]bool{}
	for _, request := range others {
		taken[request.ItemID] = request.inProgress()
	}
	for index := range offers {
		offer := &offers[index]
		// The Mac reports the app installed and managed, so nothing is needed.
		offer.RequestAvailable = offer.RequestAvailable && !managed[offer.ItemID] && !taken[offer.ItemID]
		if index := slices.IndexFunc(requests, func(r storeRequestFacts) bool { return r.ItemID == offer.ItemID }); index >= 0 {
			offer.Request = &requests[index].StoreRequest
		}
	}
	return offers, nil
}

// storeAnswerFreshSQL reports, for each App Store identifier in $2, whether an
// app list received at $3 may decide what enrolment $1 has of it: it is within
// $4 seconds, and the Mac took no current install of the app after it.
const storeAnswerFreshSQL = `SELECT asked.adam_id,$3::timestamptz>=GREATEST(clock_timestamp()-make_interval(secs=>$4::double precision),taken.at)
FROM unnest($2::text[]) AS asked(adam_id) LEFT JOIN (
 SELECT i.adam_id,max(GREATEST(i.declared_at,CASE WHEN q.state='acknowledged' THEN q.updated_at END)) AS at
 FROM mdm_apps_books_installs i LEFT JOIN mdm_enrolment_queue q ON q.id=i.queue_id AND q.enrolment_id=i.enrolment_id
 WHERE i.enrolment_id=$1 AND i.adam_id=ANY($2::text[]) AND i.retired_at IS NULL GROUP BY i.adam_id
) taken ON taken.adam_id=asked.adam_id`

// PlaceStoreOffersTx sets what the Mac has of each offer from its latest app
// list, received at the given time, or the zero time when it has given none.
// Nobody needs to ask for an app that is up to date, or whose version Apple does
// not place, so neither can be requested. It is for display: a submission does
// not depend on it.
func PlaceStoreOffersTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, offers []StoreOffer, list observation.InstalledList, at time.Time, limits observation.Limits) error {
	if len(offers) == 0 {
		return nil
	}
	adams := make([]string, len(offers))
	for index, offer := range offers {
		adams[index] = offer.Asset.AdamID
	}
	rows, err := tx.Query(ctx, storeAnswerFreshSQL, enrolment, adams, at, limits.InventoryFreshness.Seconds())
	if err != nil {
		return err
	}
	fresh := make(map[string]bool, len(offers))
	var adam string
	var decides bool
	if _, err := pgx.ForEachRow(rows, []any{&adam, &decides}, func() error {
		fresh[adam] = decides
		return nil
	}); err != nil {
		return err
	}
	for index := range offers {
		offer := &offers[index]
		offer.InstallState = observation.StateUnknown
		if fresh[offer.Asset.AdamID] {
			offer.InstallState, offer.InstalledVersion = list.ObserveStoreApp(offer.Bundle, limits.ObservedVersionBytes)
		}
		if offer.InstallState == observation.StateUpToDate || offer.InstallState == observation.StateInstalled {
			offer.RequestAvailable = false
		}
	}
	return nil
}

func storeKeys(offers []StoreOffer) []any {
	units, adams, pricings := make([]uuid.UUID, len(offers)), make([]string, len(offers)), make([]string, len(offers))
	for index, offer := range offers {
		units[index], adams[index], pricings[index] = offer.Unit, offer.Asset.AdamID, offer.Asset.PricingParam
	}
	return []any{units, adams, pricings}
}

// storeRequestFacts is what decides a request's state, besides its install.
type storeRequestFacts struct {
	StoreRequest
	unit        uuid.UUID
	asset       Asset
	displayName string
	device      uuid.UUID
	enrolment   uuid.UUID
	localUID    uint64
	closed      bool
	recent      bool // made less than storeRetryWait ago
	sameMac     bool // the Mac has not authenticated again since the request
	removed     bool // the bound assignment is gone
	offered     bool // the bound assignment is current and still covers the Mac
	install     *uuid.UUID
	retired     bool
	endedAt     *time.Time
	confirmedAt *time.Time
}

// storeRetryWait is how long a new request waits for the Mac's own answer before
// a failure that the Mac reported earlier for the same declaration counts again.
// Then the user can ask once more.
const storeRetryWait = "1 hour"

// inProgress reports whether the request still holds the app's one delivery. One
// that lost its Mac before it had an install does not, even while the producer
// has yet to end it.
func (r storeRequestFacts) inProgress() bool {
	if r.install == nil && !r.offered {
		return false
	}
	switch r.State {
	case StoreRequestAwaitingLicence, StoreRequestOnHold, StoreRequestQueued, StoreRequestAwaitingConfirmation:
		return true
	}
	return false
}

// decide sets the state. A confirmation is final. Otherwise only the bound
// install's own outcome counts, never another install of the same app. A request
// with no install yet is given the app's current one, which can only hold it.
// A Mac that leaves the group and comes back before the producer has seen it keeps
// its request, so a failure is shown only once the request has ended for good.
func (r *storeRequestFacts) decide(install *AssignmentInstall) {
	fail := func(reason string) {
		r.State, r.Reason = StoreRequestFailed, &reason
		if (reason == storeFailureWithdrawn || reason == storeFailureReplaced) && r.endedAt != nil && r.endedAt.After(r.StateAt) {
			r.StateAt = *r.endedAt
		}
	}
	r.StateAt, r.Reason = r.RequestedAt, nil
	switch {
	case r.confirmedAt != nil:
		r.State, r.StateAt = StoreRequestConfirmed, *r.confirmedAt
		return
	case !r.sameMac:
		fail(storeFailureReenrolled)
		return
	case r.closed && r.removed, r.install == nil && (r.closed || r.removed):
		fail(storeFailureWithdrawn)
		return
	case r.closed:
		fail(storeFailureReplaced)
		return
	case r.install == nil && (install == nil || install.State != InstallBlocked):
		r.State = StoreRequestQueued
		return
	case r.install != nil && (r.retired || install == nil):
		fail(storeFailureWithdrawn)
		return
	case install.State == InstallFailed && install.At.Before(r.RequestedAt) && r.recent:
		r.State = StoreRequestAwaitingConfirmation
		return
	}
	if install.At.After(r.RequestedAt) {
		r.StateAt = install.At
	}
	switch install.State {
	case InstallAwaitingBundle, InstallAwaitingDelivery, InstallQueued:
		r.State = StoreRequestQueued
	case InstallAwaitingLicence:
		r.State = StoreRequestAwaitingLicence
	case InstallBlocked:
		reason := "delivery-unavailable"
		if install.Reason != nil {
			reason = *install.Reason
		}
		r.State, r.Reason = StoreRequestOnHold, &reason
	case InstallAcknowledged, InstallDeclarationAssigned, InstallDeclarationReported, InstallManaged:
		r.State = StoreRequestAwaitingConfirmation
	case InstallFailed:
		if install.Reason != nil {
			fail(*install.Reason)
		} else {
			fail(InstallFailed)
		}
	case InstallLicenceFailed, InstallLicenceRejected:
		fail(install.State)
	default:
		fail(storeFailureLost)
	}
}

// latestStoreRequest reads the newest request where selects. where is one of
// this file's constant predicates over r.
func latestStoreRequest(ctx context.Context, tx pgx.Tx, where string, args ...any) (*storeRequestFacts, error) {
	found, err := readStoreRequests(ctx, tx, where, 1, args...)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

// readStoreRequests reads at most limit requests where selects, newest first,
// each with its state decided in the caller's snapshot.
func readStoreRequests(ctx context.Context, tx pgx.Tx, where string, limit int, args ...any) ([]storeRequestFacts, error) {
	return readStoreRequestsJoined(ctx, tx, "", where, limit, args...)
}

func readStoreRequestsJoined(ctx context.Context, tx pgx.Tx, extraJoin, where string, limit int, args ...any) ([]storeRequestFacts, error) {
	rows, err := tx.Query(ctx, `SELECT r.id,r.unit_id,r.adam_id,r.pricing_param,r.group_assignment_id,r.device_id,r.enrolment_id,r.requester_local_uid,r.requested_at,r.closed_at IS NOT NULL,
 r.requested_at>statement_timestamp()-interval '`+storeRetryWait+`',
 COALESCE(d.authentication_generation=r.authentication_generation AND e.enabled AND NOT e.checked_out,false),
 f.install_id,COALESCE(i.retired_at IS NOT NULL,false),f.confirmed_at,a.removed_at IS NOT NULL,
 COALESCE(r.closed_at,i.retired_at,a.removed_at),
 COALESCE(f.install_id,current.id),COALESCE(NULLIF(b.store_name,''),b.bundle_identifier,r.adam_id)
FROM mdm_licensed_self_service_requests r
JOIN mdm_apps_books_group_assignments a ON a.id=r.group_assignment_id
JOIN mdm_enrolments e ON e.id=r.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
LEFT JOIN mdm_licensed_self_service_fulfilments f ON f.request_id=r.id
LEFT JOIN mdm_apps_books_installs i ON i.id=f.install_id
LEFT JOIN mdm_apps_books_installs current ON (current.unit_id,current.adam_id,current.pricing_param,current.enrolment_id)=(r.unit_id,r.adam_id,r.pricing_param,r.enrolment_id)
 AND current.retired_at IS NULL
LEFT JOIN mdm_apps_books_asset_bundles b ON b.adam_id=r.adam_id`+extraJoin+`
WHERE `+where+` ORDER BY r.requested_at DESC,r.id DESC LIMIT `+strconv.Itoa(limit), args...)
	if err != nil {
		return nil, err
	}
	var live []uuid.UUID
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (storeRequestFacts, error) {
		var r storeRequestFacts
		var localUID int64
		var install *uuid.UUID
		err := row.Scan(&r.ID, &r.unit, &r.asset.AdamID, &r.asset.PricingParam, &r.OfferID, &r.device, &r.enrolment, &localUID, &r.RequestedAt, &r.closed, &r.recent,
			&r.sameMac, &r.install, &r.retired, &r.confirmedAt, &r.removed, &r.endedAt, &install, &r.displayName)
		if install != nil && !r.retired {
			live = append(live, *install)
		}
		r.localUID, r.AppStoreID, r.ItemID = uint64(localUID), r.asset.AdamID, StoreItemID(r.unit, r.asset) // #nosec G115 -- the column is positive.
		return r, err
	})
	if err != nil {
		return nil, err
	}
	// An asset has one live install on a Mac, so its key names it.
	type installKey struct {
		enrolment, item uuid.UUID
	}
	installs := map[installKey]*AssignmentInstall{}
	if len(live) != 0 {
		found, err := readInstallProjection(ctx, tx, `i.id=ANY($1::uuid[])`, len(live), live)
		if err != nil {
			return nil, err
		}
		for index := range found {
			install := &found[index]
			installs[installKey{install.Enrolment, StoreItemID(install.Unit, Asset{AdamID: install.Adam, PricingParam: install.Pricing})}] = &install.Install
		}
	}
	for index := range out {
		r := &out[index]
		var install *AssignmentInstall
		if !r.retired {
			install = installs[installKey{r.enrolment, r.ItemID}]
		}
		if r.install == nil {
			if err := tx.QueryRow(ctx, `WITH `+enrolmentSourcesCTE+` SELECT EXISTS (SELECT 1 FROM sources WHERE group_assignment_id=$2)`, r.enrolment, r.OfferID).Scan(&r.offered); err != nil {
				return nil, err
			}
		}
		r.decide(install)
	}
	return out, nil
}

// StoreRequestRecord is a request as the console shows it.
type StoreRequestRecord struct {
	StoreRequest
	DisplayName       string
	Device, Enrolment uuid.UUID
	LocalUID          uint64
}

// StoreRequestPlace continues a run of requests, newest first, after the request
// ID made at At. Device and Enrolment narrow the run to one Mac unless nil,
// and Search narrows by app name or Mac name.
type StoreRequestPlace struct {
	At                pgtype.Timestamptz
	ID                uuid.UUID
	Device, Enrolment pgtype.UUID
	Search            string
}

// ListStoreRequestsTx reads at most limit requests after place. The caller has
// authorised the reader.
func ListStoreRequestsTx(ctx context.Context, tx pgx.Tx, place StoreRequestPlace, limit int) ([]StoreRequestRecord, error) {
	where := `(r.requested_at,r.id)<($1,$2) AND ($3::uuid IS NULL OR r.device_id=$3) AND ($4::uuid IS NULL OR r.enrolment_id=$4)`
	args := []any{place.At, place.ID, place.Device, place.Enrolment}
	extraJoin := ""
	if place.Search != "" {
		extraJoin = inventory.EnrolmentNames("r.enrolment_id")
		where += ` AND (strpos(lower(COALESCE(NULLIF(b.store_name,''),b.bundle_identifier,r.adam_id)), lower($5)) > 0
 OR strpos(lower(COALESCE(names.device_name, '')), lower($5)) > 0
 OR strpos(lower(COALESCE(names.logical_name, '')), lower($5)) > 0
 OR r.device_id::text = lower($5)
 OR r.enrolment_id::text = lower($5))`
		args = append(args, place.Search)
	}
	found, err := readStoreRequestsJoined(ctx, tx, extraJoin, where, limit, args...)
	if err != nil {
		return nil, err
	}
	out := make([]StoreRequestRecord, len(found))
	for index, r := range found {
		out[index] = StoreRequestRecord{StoreRequest: r.StoreRequest, DisplayName: r.displayName, Device: r.device, Enrolment: r.enrolment, LocalUID: r.localUID}
	}
	return out, nil
}

// StoreRequestInput is one submission. Digest identifies the daemon's
// idempotency key and Fingerprint the body. Admit spends the caller's quota,
// and runs only for a submission that is not a replay.
type StoreRequestInput struct {
	Device, Enrolment uuid.UUID
	ItemID, OfferID   uuid.UUID
	LocalUID          uint64
	AuditSession      int64
	Digest            []byte
	Fingerprint       []byte
	Admit             func(ctx context.Context, tx pgx.Tx, now time.Time) error
	Appender          audit.Appender
}

// RequestStoreAppTx records a request, or returns the one it repeats with
// created false. The caller holds the enrolment's target lock and has resolved
// the device session under it. From there the lock order is that of an
// assignment edit: group roster, then library.
func RequestStoreAppTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, input StoreRequestInput) (StoreRequest, bool, error) {
	if err := scope.Require(tx, []uuid.UUID{input.Enrolment}); err != nil {
		return StoreRequest{}, false, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.licensed-self-service-receipt.v1:' || encode($1::bytea, 'hex'), 0))`, input.Digest); err != nil {
		return StoreRequest{}, false, err
	}
	replayed, err := latestStoreRequest(ctx, tx, `r.device_id=$2 AND r.requester_local_uid=$4 AND r.id=(
 SELECT request_id FROM mdm_licensed_self_service_receipts WHERE idempotency_digest=$1 AND request_fingerprint=$3)`,
		input.Digest, input.Device, input.Fingerprint, int64(input.LocalUID)) // #nosec G115 -- the caller bounds the UID to 32 bits.
	if err != nil {
		return StoreRequest{}, false, err
	}
	if replayed != nil {
		return replayed.StoreRequest, false, nil
	}
	var used bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_licensed_self_service_receipts WHERE idempotency_digest=$1)`, input.Digest).Scan(&used); err != nil {
		return StoreRequest{}, false, err
	}
	if used {
		return StoreRequest{}, false, ErrStoreRequestConflict
	}
	if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
		return StoreRequest{}, false, err
	}
	offer, err := storeOffer(ctx, tx, input)
	if err != nil {
		return StoreRequest{}, false, err
	}
	if _, err := lockUnit(ctx, tx, offer.Unit); err != nil {
		return StoreRequest{}, false, err
	}
	// Assignment edits and the producer hold the library lock. Read again now
	// that no edit can withdraw or replace the offer.
	if offer, err = storeOffer(ctx, tx, input); err != nil {
		return StoreRequest{}, false, err
	}
	open, err := latestStoreRequest(ctx, tx, `r.closed_at IS NULL AND (r.enrolment_id,r.unit_id,r.adam_id,r.pricing_param)=($1,$2,$3,$4)`,
		input.Enrolment, offer.Unit, offer.Asset.AdamID, offer.Asset.PricingParam)
	if err != nil {
		return StoreRequest{}, false, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return StoreRequest{}, false, err
	}
	repeated := open != nil && open.inProgress()
	if repeated && (open.localUID != input.LocalUID || open.OfferID != input.OfferID) || !repeated && !offer.RequestAvailable {
		return StoreRequest{}, false, ErrStoreRequestConflict
	}
	if err := input.Admit(ctx, tx, now); err != nil {
		return StoreRequest{}, false, err
	}
	var id uuid.UUID
	if repeated {
		id = open.ID
	} else if id, err = insertStoreRequest(ctx, tx, input, offer, open, now); err != nil {
		return StoreRequest{}, false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_licensed_self_service_receipts(idempotency_digest,request_fingerprint,request_id,device_id,recorded_at) VALUES($1,$2,$3,$4,$5)`,
		input.Digest, input.Fingerprint, id, input.Device, now); err != nil {
		return StoreRequest{}, false, err
	}
	request, err := latestStoreRequest(ctx, tx, `r.id=$1`, id)
	if err != nil {
		return StoreRequest{}, false, err
	}
	if request == nil {
		return StoreRequest{}, false, ErrUnavailable
	}
	return request.StoreRequest, !repeated, nil
}

// storeOffer is the current offer of the item the user selected. A changed
// offer is a conflict and is never replaced with the new one.
func storeOffer(ctx context.Context, tx pgx.Tx, input StoreRequestInput) (StoreOffer, error) {
	offers, err := StoreOffersTx(ctx, tx, input.Device, input.Enrolment, input.LocalUID)
	if err != nil {
		return StoreOffer{}, err
	}
	for _, offer := range offers {
		if offer.ItemID != input.ItemID {
			continue
		}
		if offer.OfferID != input.OfferID {
			return StoreOffer{}, ErrStoreRequestConflict
		}
		return offer, nil
	}
	return StoreOffer{}, ErrStoreOfferNotFound
}

// insertStoreRequest closes an ended request and retires an install that went by
// command, so the producer makes a new one for this request. Retiring undoes
// nothing on that route. A live declaration stays, and the producer sends it again.
func insertStoreRequest(ctx context.Context, tx pgx.Tx, input StoreRequestInput, offer StoreOffer, ended *storeRequestFacts, now time.Time) (uuid.UUID, error) {
	if ended != nil {
		if _, err := tx.Exec(ctx, `UPDATE mdm_licensed_self_service_requests SET closed_at=$2 WHERE id=$1`, ended.ID, now); err != nil {
			return uuid.Nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_apps_books_installs i SET retired_at=clock_timestamp()
 WHERE (i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id)=($1,$2,$3,$4) AND i.retired_at IS NULL AND NOT `+stillDeclaredSQL, offer.Unit, offer.Asset.AdamID, offer.Asset.PricingParam, input.Enrolment); err != nil {
		return uuid.Nil, err
	}
	id := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_licensed_self_service_requests(id,unit_id,adam_id,pricing_param,group_assignment_id,device_id,enrolment_id,authentication_generation,
 requester_local_uid,requester_audit_session_id,requested_at)
 SELECT $1,$2,$3,$4,$5,$6,e.id,d.authentication_generation,$8,$9,$10
 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id WHERE e.id=$7`,
		id, offer.Unit, offer.Asset.AdamID, offer.Asset.PricingParam, offer.OfferID, input.Device, input.Enrolment,
		int64(input.LocalUID), input.AuditSession, now); err != nil { // #nosec G115 -- the caller bounds the UID to 32 bits.
		return uuid.Nil, err
	}
	entry, err := audit.NewMDMLicensedSelfServiceRequest(audit.MDMLicensedSelfServiceRequest{Device: input.Device, Request: id, Unit: offer.Unit,
		AdamID: offer.Asset.AdamID, PricingParam: offer.Asset.PricingParam, Assignment: offer.OfferID, LocalUID: input.LocalUID, At: now})
	if err != nil {
		return uuid.Nil, err
	}
	return id, input.Appender.Append(ctx, tx, entry)
}

// unconfirmedStoreRequestsSQL is every open request that this pass can confirm:
// the Mac's current report shows the app managed under the declaration of the
// request's own install. Only these count towards the limit, so Macs that are
// offline or report a failure never keep the pass from the others. The pass
// decides again under the target lock.
const unconfirmedStoreRequestsSQL = `SELECT r.id,r.enrolment_id,f.install_id FROM mdm_licensed_self_service_fulfilments f
JOIN mdm_licensed_self_service_requests r ON r.id=f.request_id
JOIN mdm_apps_books_installs i ON i.id=f.install_id
JOIN mdm_declarations declared ON declared.id=i.declaration_id
JOIN mdm_enrolments e ON e.id=r.enrolment_id
JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=r.authentication_generation
JOIN mdm_enrolment_device_facts p ON p.enrolment_id=e.id AND p.authentication_generation=d.authentication_generation
WHERE r.unit_id=$1 AND r.closed_at IS NULL AND f.confirmed_at IS NULL AND i.retired_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels gone WHERE gone.device_channel_id=e.device_channel_id)
 AND jsonb_path_exists(p.device_facts,'$.items[*] ? (@.statusItem == "app.managed.list" && (@.state == "reported" || @.state == "partial")).value[*] ? (@."declaration-identifier" == $declaration && @.state == "managed")',
  jsonb_build_object('declaration',declared.identifier))
ORDER BY i.declared_at,r.id LIMIT $2`

// confirmDeclaredStoreRequests confirms a request once the Mac reports the app
// managed under the declaration of that request's own install. The command
// route is confirmed with the inventory answer (observation.ConfirmStoreRequestsTx).
func confirmDeclaredStoreRequests(ctx context.Context, pool *pgxpool.Pool, unitID uuid.UUID) error {
	rows, err := pool.Query(ctx, unconfirmedStoreRequestsSQL, unitID, installRowsPerPass)
	if err != nil {
		return err
	}
	type declared struct{ Request, Enrolment, Install uuid.UUID }
	targets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[declared])
	if err != nil {
		return err
	}
	var failure error
	for _, target := range targets {
		err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{target.Enrolment}})
			if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
				return nil
			}
			if err != nil {
				return err
			}
			found, err := readInstallProjection(ctx, tx, `i.id=$1`, 1, target.Install)
			if err != nil || len(found) != 1 || found[0].Install.State != InstallManaged {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE mdm_licensed_self_service_fulfilments f SET confirmed_at=clock_timestamp(),evidence_source='declaration',evidence_id=i.declaration_id
 FROM mdm_licensed_self_service_requests r, mdm_apps_books_installs i, mdm_enrolments e, mdm_devices d
 WHERE f.request_id=$1 AND f.install_id=$2 AND f.confirmed_at IS NULL AND r.id=f.request_id AND r.closed_at IS NULL
  AND i.id=f.install_id AND i.retired_at IS NULL AND i.declaration_id IS NOT NULL
  AND e.id=r.enrolment_id AND d.device_channel_id=e.device_channel_id AND d.authentication_generation=r.authentication_generation`, target.Request, target.Install)
			return err
		})
		if err != nil {
			failure = err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return failure
}
