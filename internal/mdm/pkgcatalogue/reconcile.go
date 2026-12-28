package pkgcatalogue

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrDeliveryUnavailable means this deployment has no device-facing catalogue
// package origin, so reconciliation cannot queue a delivery. Status reads
// still work.
var ErrDeliveryUnavailable = errors.New("package catalogue delivery is not enabled")

// EnableDelivery lets synthetic compositions exercise the producer with a
// package locator. It does not enable signed hosting. The served composition
// uses EnableVendorDelivery.
func (s *Service) EnableDelivery(apps *appinstall.Service, packageOrigin string, requester *inventory.Service) error {
	parsed, err := url.Parse(packageOrigin)
	if s == nil || apps == nil || err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.String() != packageOrigin {
		return ErrDeliveryUnavailable
	}
	s.apps, s.packageOrigin, s.inventory = apps, packageOrigin, requester
	return nil
}

func (s *Service) deliveryEnabled() bool { return s != nil && s.apps != nil }

// packageURL is the revision's own download identity: its versioned vendor
// URL, else its hosted locator, which names the revision and is never fetched: a
// Mac is sent signed URLs of the delivery instead (hosted.go). A delivery keeps
// the URL, size and digest it was issued with; promotion never changes them.
func (s *Service) packageURL(desired *desiredRevision) string {
	if desired.sourceURL != "" {
		return desired.sourceURL
	}
	return s.packageOrigin + "/mdm/v1/package-catalogue/revisions/" + desired.id.String() + "/package"
}

// DesiredRevision is the revision an enrolment's assignments resolve to.
type DesiredRevision struct {
	RevisionID     string `json:"revisionId"`
	RevisionNumber int64  `json:"revisionNumber"`
	TargetVersion  string `json:"targetVersion"`
}

// TargetStatus is one assigned enrolment's state. Desired, the latest attempt
// (its queued, acknowledged and verified delivery facts) and the observed
// version are separate facts; State is decided from them by the one rule
// reconciliation also uses.
type TargetStatus struct {
	EnrolmentID      string                `json:"enrolmentId"`
	AssignmentIDs    []string              `json:"assignmentIds"`
	Desired          *DesiredRevision      `json:"desired"`
	State            string                `json:"state"`
	VerifiedBy       *string               `json:"verifiedBy"`
	IneligibleReason *string               `json:"ineligibleReason"`
	Prerequisite     *PrerequisiteWait     `json:"prerequisite,omitempty"`
	ReleaseReadyAt   *time.Time            `json:"releaseReadyAt,omitempty"`
	DeadlineAt       *time.Time            `json:"deadlineAt,omitempty"`
	Overdue          bool                  `json:"overdue,omitempty"`
	Observation      Observation           `json:"observation"`
	LatestAttempt    *Attempt              `json:"latestAttempt"`
	DesiredAttempts  int                   `json:"desiredAttempts"`
	Retryable        bool                  `json:"retryable"`
	AppReporting     *AppReportingEvidence `json:"appReporting,omitempty"`
	Scripts          []ScriptStep          `json:"scripts,omitempty"`
}

// AssignmentStatus is one page of an item's assigned enrolments, by
// enrolment ID. NextAfter continues the page.
type AssignmentStatus struct {
	ItemID    string         `json:"itemId"`
	Delivery  string         `json:"delivery"`
	Targets   []TargetStatus `json:"targets"`
	NextAfter *string        `json:"nextAfter"`
}

// ReconcileResult is the status of the page reconcile evaluated, after it
// queued what the rule asked for.
type ReconcileResult struct {
	AssignmentStatus
	Queued             int `json:"queued"`
	InventoryRequested int `json:"inventoryRequested"`
	// Failures names the enrolments whose own reconciliation failed. The page
	// carries on past them and every other count is still returned.
	Failures []ReconcileFailure `json:"failures"`
}

// ReconcileFailureCode is the closed code for an enrolment whose
// reconciliation failed for a reason of its own; nothing was queued for it.
const ReconcileFailureCode = "reconcile-failed"

// ReconcileFailure is one enrolment the page could not reconcile.
type ReconcileFailure struct {
	EnrolmentID string `json:"enrolmentId"`
	Code        string `json:"code"`
}

// enrolmentFailure marks an error that belongs to one enrolment's own
// reconciliation (its lock, evaluation or queueing), as opposed to the
// caller's authority or the item, which end the whole page.
type enrolmentFailure struct{ err error }

func (e enrolmentFailure) Error() string { return e.err.Error() }
func (e enrolmentFailure) Unwrap() error { return e.err }

// effectiveAssignmentSQL removes retired fixed intents from live decisions,
// without rewriting the intent stored as history. Followers can wait for promotion.
const effectiveAssignmentSQL = observation.EffectiveAssignmentSQL

const coveredEffectiveSQL = `WITH live AS (
 SELECT a.id, a.enrolment_id, a.group_id FROM mdm_package_catalogue_assignments a WHERE a.item_id=$1 AND ` + effectiveAssignmentSQL + `
)` + coveredTail

// coveredSQL yields (assignment_id, enrolment_id) for every live assignment of
// item $1: a direct enrolment, an agentless group member, or the device
// enrolment of a group member's one verified correlation.
const coveredSQL = `WITH live AS (
  SELECT id, enrolment_id, group_id FROM mdm_package_catalogue_assignments WHERE item_id = $1 AND withdrawn_at IS NULL
)` + coveredTail

// coveredHistorySQL is coveredSQL over every assignment of the item, withdrawn
// ones included, for the requirement period's continuity. A withdrawn group
// assignment counts when the group's current revision holds the enrolment.
const coveredHistorySQL = `WITH live AS (
  SELECT id, enrolment_id, group_id FROM mdm_package_catalogue_assignments WHERE item_id = $1
)` + coveredTail

const coveredTail = `, covered AS (
  SELECT live.id AS assignment_id, live.enrolment_id FROM live WHERE live.enrolment_id IS NOT NULL
  UNION
  SELECT live.id, member.enrolment_id FROM live
  JOIN device_groups grp ON grp.id = live.group_id
  JOIN device_group_enrolment_memberships member ON member.group_id = grp.id AND member.revision = grp.current_revision
  UNION
  SELECT live.id, enrolment.id FROM live
  JOIN device_groups grp ON grp.id = live.group_id
  JOIN device_group_memberships member ON member.group_id = grp.id AND member.revision = grp.current_revision
  JOIN managed_endpoints endpoint ON endpoint.id = member.endpoint_id AND endpoint.status = 'active'
  JOIN mdm_agent_device_correlations correlation ON correlation.agent_device_id = endpoint.id AND correlation.status = 'verified'
  JOIN mdm_enrolments enrolment ON enrolment.device_channel_id = correlation.device_channel_id
   AND enrolment.user_channel_id IS NULL AND enrolment.enabled AND NOT enrolment.checked_out
  WHERE (SELECT count(*) FROM mdm_agent_device_correlations other WHERE other.agent_device_id = endpoint.id AND other.status IN ('verified', 'high')) = 1
)`

type assignedEnrolment struct {
	enrolment   uuid.UUID
	assignments []uuid.UUID
}

func coveredPage(ctx context.Context, tx pgx.Tx, item, after uuid.UUID, limit int) ([]assignedEnrolment, bool, error) {
	rows, err := tx.Query(ctx, coveredSQL+` SELECT enrolment_id, array_agg(assignment_id ORDER BY assignment_id) FROM covered
 WHERE enrolment_id > $2 GROUP BY enrolment_id ORDER BY enrolment_id LIMIT $3`, item, after, limit+1)
	if err != nil {
		return nil, false, err
	}
	page, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (assignedEnrolment, error) {
		var out assignedEnrolment
		return out, row.Scan(&out.enrolment, &out.assignments)
	})
	if err != nil {
		return nil, false, err
	}
	if len(page) > limit {
		return page[:limit], true, nil
	}
	return page, false, nil
}

func coveredPageScoped(ctx context.Context, tx pgx.Tx, sc catalogueScope, item, after uuid.UUID, limit int) ([]assignedEnrolment, bool, error) {
	rows, err := tx.Query(ctx, `WITH `+visibleEnrolmentsCTE("$4", "$5", "$6")+`, live AS (
  SELECT id, enrolment_id, group_id FROM mdm_package_catalogue_assignments WHERE item_id = $1 AND withdrawn_at IS NULL
)`+coveredTail+` SELECT covered.enrolment_id, array_agg(covered.assignment_id ORDER BY covered.assignment_id)
 FROM covered
 JOIN visible_enrolments ve ON ve.enrolment_id = covered.enrolment_id
 WHERE covered.enrolment_id > $2
 GROUP BY covered.enrolment_id ORDER BY covered.enrolment_id LIMIT $3`,
		item, after, limit+1, sc.actor.Principal.UserID, sc.qualified, sc.tokenGroupsArg())
	if err != nil {
		return nil, false, err
	}
	page, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (assignedEnrolment, error) {
		var out assignedEnrolment
		return out, row.Scan(&out.enrolment, &out.assignments)
	})
	if err != nil {
		return nil, false, err
	}
	if len(page) > limit {
		return page[:limit], true, nil
	}
	return page, false, nil
}

func coveringAssignments(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID) ([]uuid.UUID, error) {
	return readCoverage(ctx, tx, coveredEffectiveSQL, item, enrolment)
}

func readCoverage(ctx context.Context, tx pgx.Tx, coverageSQL string, item, enrolment uuid.UUID) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := tx.QueryRow(ctx, coverageSQL+` SELECT COALESCE(array_agg(assignment_id ORDER BY assignment_id), '{}') FROM covered WHERE enrolment_id = $2`, item, enrolment).Scan(&ids)
	return ids, err
}

// standingAssignments is coveringAssignments read from the Mac's side, so a large
// group is not expanded.
func standingAssignments(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := tx.QueryRow(ctx, `SELECT COALESCE(array_agg(a.id ORDER BY a.id),'{}') FROM mdm_package_catalogue_assignments a WHERE `+
		observation.StandingCatalogueCoverage+` AND `+effectiveAssignmentSQL, item, enrolment).Scan(&ids)
	return ids, err
}

type catalogueItem struct {
	id           uuid.UUID
	bundle       string
	versionField string
	retired      bool
	route        string
}

// releasesTx reads the builds that a Mac's app list can stand for. Only an item
// identified by its build needs them.
func (item catalogueItem) releasesTx(ctx context.Context, tx pgx.Tx) ([]observation.Release, error) {
	if item.versionField != flatpkg.BundleVersionField {
		return nil, nil
	}
	return observation.ReleasesTx(ctx, tx, item.bundle, "")
}

// macReleasesTx is releasesTx for one Mac, with what its packages had proved by then.
func (item catalogueItem) macReleasesTx(ctx context.Context, tx pgx.Tx, target string, enrolment uuid.UUID, by time.Time) ([]observation.Release, error) {
	if item.versionField != flatpkg.BundleVersionField {
		return nil, nil
	}
	return observation.MacReleasesTx(ctx, tx, item.bundle, target, enrolment, by)
}

func loadCatalogueItem(ctx context.Context, tx pgx.Tx, itemID uuid.UUID, share bool) (catalogueItem, error) {
	query := `SELECT id, target_bundle_identifier, target_version_field, retired_at IS NOT NULL, delivery_route
 FROM mdm_package_catalogue_items WHERE id = $1 AND delivery_route <> 'definitions'`
	if share {
		query += ` FOR SHARE`
	}
	var out catalogueItem
	err := tx.QueryRow(ctx, query, itemID).Scan(&out.id, &out.bundle, &out.versionField, &out.retired, &out.route)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalogueItem{}, ErrNotFound
	}
	return out, err
}

// The revision that an assignment asks for: its own, or the title's active one.
const (
	desiredRevisionFromSQL = `
 FROM mdm_package_catalogue_assignments a
 JOIN mdm_package_catalogue_items i ON i.id = a.item_id
 JOIN mdm_package_catalogue_revisions r ON r.item_id = a.item_id AND r.id = COALESCE(a.revision_id, i.active_revision_id)`
	desiredRevisionLiveSQL = `a.withdrawn_at IS NULL AND r.approved_at IS NOT NULL AND i.retired_at IS NULL AND r.retired_at IS NULL`
)

// resolveDesired reads the revision each covering assignment names: its
// fixed revision, or the item's active revision when it follows approved
// releases (none while nothing is active). Two different revisions conflict.
func resolveDesired(ctx context.Context, tx pgx.Tx, item uuid.UUID, assignments []uuid.UUID) (*desiredRevision, bool, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT r.id, r.revision_number, r.target_version, r.package_sha256, r.package_size, COALESCE(r.source_url, '')`+desiredRevisionFromSQL+` WHERE a.item_id = $1 AND a.id = ANY($2::uuid[]) AND `+desiredRevisionLiveSQL+` ORDER BY r.id`, item, assignments)
	if err != nil {
		return nil, false, err
	}
	revisions, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (desiredRevision, error) {
		var out desiredRevision
		var digest []byte
		if err := row.Scan(&out.id, &out.number, &out.targetVersion, &digest, &out.size, &out.sourceURL); err != nil {
			return desiredRevision{}, err
		}
		if len(digest) != len(out.sha256) {
			return desiredRevision{}, ErrObjectUnavailable
		}
		copy(out.sha256[:], digest)
		return out, nil
	})
	switch {
	case err != nil:
		return nil, false, err
	case len(revisions) > 1:
		return nil, true, nil
	case len(revisions) == 0:
		return nil, false, nil
	}
	return &revisions[0], false, nil
}

// eligibility reports why an enrolment cannot take a catalogue delivery ("" when
// it can) and the device's current authentication generation when known.
func eligibility(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (string, uuid.UUID, error) {
	return observation.CatalogueEligibility(ctx, tx, enrolment)
}

// Both the assignment and self-service paths must choose the same answer.
// Order the completed requests before checking the clock. Otherwise a clock
// correction can make an earlier absence look like the latest inventory.
const latestInventoryAnswer = `(
 SELECT result.raw_payload, result.received_at, q.sent_at
 FROM mdm_enrolment_queue q
 JOIN mdm_command_results result ON result.queue_id=q.id AND result.enrolment_id=q.enrolment_id
 JOIN mdm_commands command ON command.id=result.command_id
 WHERE q.enrolment_id=$1 AND command.request_type='InstalledApplicationList' AND result.status='Acknowledged'
 ORDER BY q.queue_position DESC LIMIT 1
) answer WHERE answer.received_at <= statement_timestamp()`

// observe reads the latest acknowledged InstalledApplicationList answer the
// current enrolment holds. A later MDM Authenticate removes earlier answers
// with their queue entries, so an older authentication never counts.
func observe(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, item catalogueItem, limits Limits) (Observation, error) {
	return observeAssignment(ctx, tx, enrolment, item, limits, false)
}

func observeAssignment(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, item catalogueItem, limits Limits, scheduled bool) (Observation, error) {
	if !scheduled {
		answer, err := readInventoryAnswer(ctx, tx, enrolment)
		if err != nil {
			return Observation{}, err
		}
		return answer.observe(ctx, tx, enrolment, item, limits)
	}
	var raw []byte
	var answer inventoryAnswer
	var queue uuid.UUID
	err := tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(proof.raw_payload)<=$2 THEN proof.raw_payload END,
 proof.received_at, proof.queue_id, q.sent_at`+observation.CurrentStandingInventory+`
 WHERE proof.enrolment_id=$1 ORDER BY proof.received_at DESC, proof.queue_id DESC LIMIT 1`,
		enrolment, limits.SweepInventoryBytes).Scan(&raw, &answer.at, &queue, &answer.askedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Observation{State: "unknown"}, nil
	}
	if err != nil {
		return Observation{}, err
	}
	if raw == nil {
		at := answer.at.UTC()
		return Observation{State: "unknown", ObservedAt: &at, inventoryQueue: queue, askedAt: answer.askedAt}, nil
	}
	answer.list = observation.ReadInstalledList(raw)
	out, err := answer.observe(ctx, tx, enrolment, item, limits)
	if err != nil {
		return Observation{}, err
	}
	out.complete, out.inventoryQueue = true, queue
	return out, nil
}

// inventoryAnswer is one decoded app list of a Mac, for a caller that asks it
// about several items. The zero value is a Mac that has given none.
type inventoryAnswer struct {
	list    observation.InstalledList
	at      time.Time
	askedAt *time.Time
}

func readInventoryAnswer(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (inventoryAnswer, error) {
	var raw []byte
	var answer inventoryAnswer
	err := tx.QueryRow(ctx, `SELECT raw_payload, received_at, sent_at FROM `+latestInventoryAnswer, enrolment).Scan(&raw, &answer.at, &answer.askedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return inventoryAnswer{}, nil
	}
	if err != nil {
		return inventoryAnswer{}, err
	}
	answer.list = observation.ReadInstalledList(raw)
	return answer, nil
}

// observe reads one item of the answer.
func (answer inventoryAnswer) observe(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, item catalogueItem, limits Limits) (Observation, error) {
	if answer.at.IsZero() {
		return Observation{State: "unknown"}, nil
	}
	at := answer.at.UTC()
	out := Observation{ObservedAt: &at, askedAt: answer.askedAt}
	known, err := item.macReleasesTx(ctx, tx, "", enrolment, at)
	if err != nil {
		return Observation{}, err
	}
	var version string
	out.State, version, out.ambiguous = answer.list.Observe(item.bundle, item.versionField, limits.ObservedVersionBytes, known...)
	if out.State == "reported" {
		out.Version, out.builds = &version, observation.SharedBuilds(version, known)
	}
	return out, nil
}

// latestAttemptSQL is the latest attempt for item $1 on enrolment $2 since
// authentication generation $3.
const latestAttemptSQL = `SELECT a.id, a.attempt, a.reason, a.revision_id, a.queued_at, a.delivery_id, a.queued_after_update_deadline, a.update_deadline_at,
 history.sent_at, history.terminal
 FROM mdm_package_catalogue_delivery_attempts a
 LEFT JOIN LATERAL (
  SELECT q.sent_at, GREATEST(q.updated_at, q.parked_at, r.received_at) AS terminal FROM mdm_enterprise_application_deliveries d
  JOIN mdm_commands c ON c.command_uuid = d.command_uuid
  JOIN mdm_enrolment_queue q ON q.command_id = c.id AND q.enrolment_id = d.enrolment_id
  LEFT JOIN mdm_command_results r ON r.queue_id = q.id AND r.command_id = q.command_id AND r.enrolment_id = q.enrolment_id
  WHERE d.id = a.delivery_id LIMIT 1
 ) history ON true
 WHERE a.item_id = $1 AND a.enrolment_id = $2 AND a.authentication_generation = $3 ORDER BY a.queued_at DESC, a.id DESC LIMIT 1`

// attemptsFor reads the latest attempt for the item on this enrolment (any
// revision) and how many attempts the desired revision already has, counting
// only attempts issued to the device's current authentication generation: an
// attempt for an earlier generation neither satisfies nor blocks the current
// one. With no known generation there is no current attempt.
func attemptsFor(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment, generation uuid.UUID, desired *desiredRevision, limits Limits) (*Attempt, int, error) {
	return assignmentAttempts(ctx, tx, item, enrolment, generation, desired, limits, false)
}

func assignmentAttempts(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment, generation uuid.UUID, desired *desiredRevision, limits Limits, scheduled bool) (*Attempt, int, error) {
	if generation == uuid.Nil {
		return nil, 0, nil
	}
	var latest Attempt
	var delivery uuid.UUID
	var dispatched, terminal pgtype.Timestamptz
	var deadlineAdmission bool
	err := tx.QueryRow(ctx, latestAttemptSQL, item.id, enrolment, generation).Scan(latest.scan(&delivery, &deadlineAdmission, &dispatched, &terminal)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	statuses, err := appinstall.ReadDeliveryStatusesTx(ctx, tx, []uuid.UUID{delivery})
	if err != nil {
		return nil, 0, err
	}
	status, ok := statuses[delivery]
	if !ok {
		return nil, 0, ErrObjectUnavailable
	}
	latest.settle(status, dispatched, terminal, deadlineAdmission)
	if !scheduled {
		if err := readAttemptFailures(ctx, tx, map[uuid.UUID]*Attempt{delivery: &latest}); err != nil {
			return nil, 0, err
		}
	}
	count := 0
	if desired != nil {
		if count, err = periodAttempts(ctx, tx, item, enrolment, generation, desired, limits, scheduled); err != nil {
			return nil, 0, err
		}
	}
	return &latest, count, nil
}

// scan is the destination of each column of latestAttemptSQL.
func (attempt *Attempt) scan(delivery *uuid.UUID, deadlineAdmission *bool, dispatched, terminal *pgtype.Timestamptz) []any {
	return []any{&attempt.id, &attempt.Number, &attempt.Reason, &attempt.revision, &attempt.QueuedAt, delivery, deadlineAdmission, &attempt.deadline, dispatched, terminal}
}

// settle fills what the attempt's delivery and queue entry say about it.
func (attempt *Attempt) settle(status appinstall.DeliveryStatus, dispatched, terminal pgtype.Timestamptz, deadlineAdmission bool) {
	attempt.RevisionID, attempt.QueuedAt, attempt.Delivery = attempt.revision.String(), attempt.QueuedAt.UTC(), status
	// NotNow can put the install back on the queue, but it was still sent.
	if dispatched.Valid {
		at := dispatched.Time.UTC()
		attempt.DispatchedAt = &at
		switch {
		case deadlineAdmission || attempt.deadline != nil && !attempt.DispatchedAt.Before(*attempt.deadline):
			attempt.DispatchReason = DispatchDeadlineReached
		case attempt.deadline != nil:
			attempt.DispatchReason = DispatchAppClosed
		}
	}
	var ended *time.Time
	if terminal.Valid {
		at := terminal.Time.UTC()
		ended = &at
	}
	attempt.Outcome, attempt.endedAt = attemptOutcome(status, ended)
}

// readAttemptFailures projects known failures, by delivery, without showing raw
// device text.
func readAttemptFailures(ctx context.Context, tx pgx.Tx, attempts map[uuid.UUID]*Attempt) error {
	refused := []uuid.UUID{}
	for delivery, attempt := range attempts {
		var reason string
		switch attempt.Outcome {
		case "refused":
			reason = "The server recorded a failed command without a device error."
			refused = append(refused, delivery)
		case "lost":
			reason = "The command is no longer in the queue."
			if attempt.Delivery.Queued.Command == "parked" {
				reason = "The queue stopped trying to deliver this command."
			}
		case "not-verified":
			reason = "Inventory did not verify the expected app and version after acknowledgement."
		default:
			continue
		}
		attempt.FailureReason = &reason
	}
	if len(refused) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT d.id, r.status, r.raw_payload FROM mdm_enterprise_application_deliveries d
 JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 JOIN mdm_command_results r ON r.queue_id=q.id AND r.command_id=q.command_id AND r.enrolment_id=q.enrolment_id
 WHERE d.id=ANY($1::uuid[]) AND r.status IN ('Error','CommandFormatError')`, refused)
	if err != nil {
		return err
	}
	var delivery uuid.UUID
	var status string
	var raw []byte
	_, err = pgx.ForEachRow(rows, []any{&delivery, &status, &raw}, func() error {
		failure := command.HistoryFailure(status, raw)
		reason := failure.Reason
		if failure.Code != nil {
			reason += " Device error code " + *failure.Code + "."
		}
		attempts[delivery].FailureReason = &reason
		return nil
	})
	return err
}

// requirementPeriodStart is when the current requirement period began: the
// creation of the newest assignment in the enrolment's current unbroken run of
// coverage. Assignments whose lives overlap are one run, withdrawn ones
// included, so withdrawing a redundant newer assignment never moves the
// boundary back to an older one. A gap (a withdrawal, then a later assignment)
// ends a run. Withdrawn group assignments count while the group's current
// revision holds the enrolment; membership history is not kept.
func requirementPeriodStart(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID, scheduled bool) (time.Time, error) {
	query := coveredHistorySQL + ` SELECT a.created_at, a.withdrawn_at FROM covered
 JOIN mdm_package_catalogue_assignments a ON a.id = covered.assignment_id WHERE covered.enrolment_id = $2
 ORDER BY a.created_at, a.id`
	if scheduled {
		query = `SELECT a.created_at, a.withdrawn_at FROM mdm_package_catalogue_assignments a WHERE ` + appinstall.StandingCatalogueCoverage + ` ORDER BY a.created_at, a.id`
	}
	rows, err := tx.Query(ctx, query, item, enrolment)
	if err != nil {
		return time.Time{}, err
	}
	type life struct {
		created   time.Time
		withdrawn *time.Time
	}
	lives, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (life, error) {
		var out life
		return out, row.Scan(&out.created, &out.withdrawn)
	})
	if err != nil {
		return time.Time{}, err
	}
	var start time.Time
	var end *time.Time
	for index, next := range lives {
		continuous := index > 0 && (end == nil || next.created.Before(*end))
		switch {
		case !continuous:
			start, end = next.created, next.withdrawn
		case end != nil && (next.withdrawn == nil || next.withdrawn.After(*end)):
			start, end = next.created, next.withdrawn
		default:
			start = next.created
		}
	}
	if len(lives) == 0 {
		return time.Time{}, nil
	}
	return start, nil
}

// periodAttempts counts the desired revision's attempts in the current
// requirement period (design: standing assignments). A period starts when the
// enrolment's coverage last began anew (see requirementPeriodStart: a
// withdrawal and a later assignment is a new run) and again after a delivery
// that satisfied the assignment, so drift after satisfaction gets a fresh
// budget. Satisfied means the delivery verified and a settled inventory answer
// since it was queued reported the desired version in the item's own field: the
// enterprise verifier accepts either field, so its word alone never resets the
// bound. An operator reset starts the budget just after the named failed
// attempt. Attempt numbers and delivery history are never rewritten.
func periodAttempts(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment, generation uuid.UUID, desired *desiredRevision, limits Limits, scheduled bool) (int, error) {
	since, err := requirementPeriodStart(ctx, tx, item.id, enrolment, scheduled)
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, `SELECT a.delivery_id, a.queued_at FROM mdm_package_catalogue_delivery_attempts a
 WHERE a.item_id = $1 AND a.enrolment_id = $2 AND a.authentication_generation = $3 AND a.revision_id = $4
 AND a.queued_at >= $5
 AND a.attempt > COALESCE((SELECT MAX(r.attempt) FROM mdm_package_catalogue_delivery_attempts r
  WHERE r.item_id=$1 AND r.enrolment_id=$2 AND r.authentication_generation=$3 AND r.revision_id=$4 AND r.retry_reset), 0)
 ORDER BY a.queued_at, a.id`, item.id, enrolment, generation, desired.id, since)
	if err != nil {
		return 0, err
	}
	type periodAttempt struct {
		delivery uuid.UUID
		queuedAt time.Time
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (periodAttempt, error) {
		var out periodAttempt
		return out, row.Scan(&out.delivery, &out.queuedAt)
	})
	if err != nil || len(found) == 0 {
		return 0, err
	}
	ids := make([]uuid.UUID, len(found))
	for index, attempt := range found {
		ids[index] = attempt.delivery
	}
	statuses, err := appinstall.ReadDeliveryStatusesTx(ctx, tx, ids)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, attempt := range found {
		status, ok := statuses[attempt.delivery]
		if !ok {
			return 0, ErrObjectUnavailable
		}
		count++
		if outcome, _ := attemptOutcome(status, nil); outcome != "verified" {
			continue
		}
		satisfied, err := satisfiedSince(ctx, tx, item, enrolment, desired, attempt.queuedAt, true, limits, scheduled)
		if err != nil {
			return 0, err
		}
		if satisfied {
			count = 0
		}
	}
	return count, nil
}

// satisfiedSince reports whether a settled InstalledApplicationList answer
// received at or after since reported the desired version in the item's field.
// It reads the whole history from since, oldest first and stopping at the first
// match, so the boundary never depends on how many later answers there are.
// verified says that a delivery of the desired version was verified, which decides
// between builds that share a short version.
func satisfiedSince(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment uuid.UUID, desired *desiredRevision, since time.Time, verified bool, limits Limits, scheduled bool) (bool, error) {
	known, err := item.releasesTx(ctx, tx)
	if err != nil {
		return false, err
	}
	if verified {
		known = observation.Proven(known, desired.targetVersion)
	}
	var rows pgx.Rows
	if scheduled {
		rows, err = tx.Query(ctx, `SELECT CASE WHEN fits THEN raw_payload END, fits FROM (
 SELECT proof.raw_payload, SUM(octet_length(proof.raw_payload)::bigint)
 OVER (ORDER BY proof.received_at, proof.queue_id ROWS UNBOUNDED PRECEDING)<=$3 AS fits`+observation.CurrentStandingInventory+`
 WHERE proof.enrolment_id=$1 AND proof.received_at >= $2 AND proof.raw_payload IS NOT NULL
 ORDER BY proof.received_at, proof.queue_id LIMIT $4
 ) history`, enrolment, since, limits.SweepInventoryBytes, limits.SweepHistoryRows+1)
	} else {
		rows, err = tx.Query(ctx, `SELECT result.raw_payload, true FROM mdm_command_results result
 JOIN mdm_commands command ON command.id=result.command_id
 WHERE result.enrolment_id=$1 AND command.request_type='InstalledApplicationList' AND result.status='Acknowledged' AND result.received_at >= $2
 ORDER BY result.received_at, result.queue_id`, enrolment, since)
	}
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for visited := 0; rows.Next(); visited++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		var raw []byte
		var fits bool
		if err := rows.Scan(&raw, &fits); err != nil {
			return false, err
		}
		if scheduled && (!fits || visited >= limits.SweepHistoryRows) {
			return false, appinstall.ErrStandingCatalogueBudget
		}
		state, version := observation.ObserveApplication(raw, item.bundle, item.versionField, limits.ObservedVersionBytes, known...)
		if state == "reported" && observation.CompareVersions(version, desired.targetVersion, limits) == 0 {
			return true, nil
		}
	}
	return false, rows.Err()
}

// otherDeliveryInProgress excludes standing catalogue attempts, which the
// command paths reconcile separately from one-off and cohort deliveries.
func otherDeliveryInProgress(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string) (bool, error) {
	return enterpriseDeliveryInProgress(ctx, tx, enrolment, bundle, false)
}

// enterpriseDeliveryInProgress checks whether an enterprise delivery of this
// bundle is still in progress on the enrolment. A declaration has no standing
// attempts of its own and must include them, even after assignment withdrawal.
func enterpriseDeliveryInProgress(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, includeCatalogueAttempts bool) (bool, error) {
	// Terminal deliveries are not filtered in SQL (progress is read from the
	// queue and verification facts), so the history is paged, newest first,
	// until a delivery in progress is found or none remain.
	const page = 50
	var afterAt *time.Time
	var afterID uuid.UUID
	for {
		rows, err := tx.Query(ctx, `SELECT d.id, d.requested_at FROM mdm_enterprise_application_deliveries d WHERE d.enrolment_id = $1 AND d.bundle_identifier = $2
 AND ($3::boolean OR NOT EXISTS (SELECT 1 FROM mdm_package_catalogue_delivery_attempts a WHERE a.delivery_id = d.id))
 AND ($4::timestamptz IS NULL OR (d.requested_at, d.id) < ($4, $5))
 ORDER BY d.requested_at DESC, d.id DESC LIMIT $6`, enrolment, bundle, includeCatalogueAttempts, afterAt, afterID, page)
		if err != nil {
			return false, err
		}
		type row struct {
			id uuid.UUID
			at time.Time
		}
		found, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
			var out row
			return out, r.Scan(&out.id, &out.at)
		})
		if err != nil || len(found) == 0 {
			return false, err
		}
		ids := make([]uuid.UUID, len(found))
		for index, entry := range found {
			ids[index] = entry.id
		}
		statuses, err := appinstall.ReadDeliveryStatusesTx(ctx, tx, ids)
		if err != nil {
			return false, err
		}
		for _, id := range ids {
			if status, ok := statuses[id]; ok {
				if outcome, _ := attemptOutcome(status, nil); outcome == "in-progress" {
					return true, nil
				}
			}
		}
		if len(found) < page {
			return false, nil
		}
		last := found[len(found)-1]
		afterAt, afterID = &last.at, last.id
	}
}

type evaluation struct {
	status                                     TargetStatus
	decision                                   decision
	desired                                    *desiredRevision
	generation                                 uuid.UUID
	policy                                     resolvedUpdatePolicy
	startClock, finishClock, deadlineAdmission bool
	scripts                                    scriptGate
}

func (e evaluation) wantsInventory() bool {
	return e.status.IneligibleReason == nil && (e.status.State == StateAwaitingInventory || e.status.State == StateNotVerified || e.scripts.inventory ||
		(e.status.Prerequisite != nil && e.status.Prerequisite.Reason == PrerequisiteAppInventoryUnavailable))
}

func (s *Service) evaluate(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment uuid.UUID, assignments []uuid.UUID, now time.Time, limits Limits) (evaluation, error) {
	return s.evaluateAssignments(ctx, tx, item, enrolment, assignments, now, limits, false)
}

// decideAssignments says what the assignments want of an app on this Mac, before its
// prerequisites, timing and scripts. A prerequisite may therefore ask it about the app
// that it needs without going round in circles.
func decideAssignments(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment uuid.UUID, assignments []uuid.UUID, now time.Time, limits Limits, scheduled bool) (evaluation, decisionInput, error) {
	out := evaluation{status: TargetStatus{EnrolmentID: enrolment.String(), AssignmentIDs: []string{}, Observation: Observation{State: "unknown"}}}
	for _, id := range assignments {
		out.status.AssignmentIDs = append(out.status.AssignmentIDs, id.String())
	}
	desired, conflict, err := resolveDesired(ctx, tx, item.id, assignments)
	if err != nil {
		return evaluation{}, decisionInput{}, err
	}
	if desired != nil {
		out.policy, conflict, err = assignmentUpdatePolicy(ctx, tx, item.id, desired.id, assignments)
		if err != nil {
			return evaluation{}, decisionInput{}, err
		}
		if conflict || out.policy.anchor == uuid.Nil {
			desired = nil
		}
	}
	out.desired = desired
	if desired != nil {
		out.status.Desired = &DesiredRevision{RevisionID: desired.id.String(), RevisionNumber: desired.number, TargetVersion: desired.targetVersion}
	}
	reason, generation, err := eligibility(ctx, tx, enrolment)
	if err != nil {
		return evaluation{}, decisionInput{}, err
	}
	out.generation = generation
	if reason == "" && out.policy.nondefault() {
		switch err := requireNativeUpdateOwner(item.bundle); {
		case errors.Is(err, ErrUpdateOwner):
			reason = IneligibleUpdateOwner
		case err != nil:
			return evaluation{}, decisionInput{}, err
		}
	}
	if reason == "" {
		owned, err := nativeDeliveryHeld(ctx, tx, enrolment, item.bundle)
		if err != nil {
			return evaluation{}, decisionInput{}, err
		}
		if owned {
			reason = IneligibleUpdateOwner
		}
	}
	if reason != "" {
		out.status.IneligibleReason = &reason
	}
	currentInventory := scheduled || out.policy.nondefault()
	if reason != IneligibleEnrolmentAbsent {
		if out.status.Observation, err = observeAssignment(ctx, tx, enrolment, item, limits, currentInventory); err != nil {
			return evaluation{}, decisionInput{}, err
		}
	}
	latest, count, err := assignmentAttempts(ctx, tx, item, enrolment, generation, desired, limits, currentInventory)
	if err != nil {
		return evaluation{}, decisionInput{}, err
	}
	out.status.LatestAttempt, out.status.DesiredAttempts = latest, count
	input := decisionInput{conflict: conflict, desired: desired, ineligible: reason, observation: out.status.Observation,
		latest: latest, desiredAttempts: count, now: now, limits: limits, policy: out.policy}
	out.decision = decide(input)
	return out, input, nil
}

func (s *Service) evaluateAssignments(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment uuid.UUID, assignments []uuid.UUID, now time.Time, limits Limits, scheduled bool) (evaluation, error) {
	out, input, err := decideAssignments(ctx, tx, item, enrolment, assignments, now, limits, scheduled)
	if err != nil {
		return evaluation{}, err
	}
	latest, desired, currentInventory := input.latest, input.desired, scheduled || out.policy.nondefault()
	settled := out.decision.settled
	if !scheduled && currentInventory && latest != nil {
		if err := readAttemptFailures(ctx, tx, map[uuid.UUID]*Attempt{uuid.MustParse(latest.Delivery.ID): latest}); err != nil {
			return evaluation{}, err
		}
	}
	out.status.Retryable = out.decision.canResetBudget(input)
	if !scheduled && out.status.Retryable && latest.Outcome == "verified" {
		reason := "Inventory still shows the app missing or older in the assignment's selected version field."
		latest.FailureReason = &reason
	}
	// Prerequisites gate new attempts, not the status of an in-flight or
	// already satisfied installation. Lack of app inventory can itself be
	// the prerequisite block, before the dependent app is evaluated.
	// Finish a delivery's inventory follow-up before testing prerequisites again.
	if out.decision.inventoryAfter.IsZero() &&
		(out.decision.action != "" || out.decision.state == StateAwaitingInventory || out.decision.state == StateNotVerified) {
		prerequisites, err := assignmentPrerequisites(ctx, tx, desired, assignments, limits)
		if err != nil {
			return evaluation{}, err
		}
		wait, err := prerequisites.waiting(ctx, tx, enrolment, now, limits)
		if err != nil {
			return evaluation{}, err
		}
		if wait != nil {
			out.status.Prerequisite = wait
			out.decision = decision{state: StateWaitingPrerequisite}
		}
	}
	if out.decision.action != "" {
		busy, err := otherDeliveryInProgress(ctx, tx, enrolment, item.bundle)
		if err != nil {
			return evaluation{}, err
		}
		if busy {
			out.decision = decision{state: StateOtherDelivery}
		}
	}
	if err := applyUpdateTiming(ctx, tx, item.id, enrolment, now, settled, &out); err != nil {
		return evaluation{}, err
	}
	if err := s.evaluateScripts(ctx, tx, item.id, enrolment, now, limits, scheduled, &out); err != nil {
		return evaluation{}, err
	}
	out.status.State = out.decision.state
	if out.decision.verifiedBy != "" {
		by := out.decision.verifiedBy
		out.status.VerifiedBy = &by
	}
	return out, nil
}

func (s *Service) deliveryState() string {
	if s.deliveryEnabled() {
		return "available"
	}
	return "unavailable"
}

func parseAfter(after string) (uuid.UUID, error) {
	if after == "" {
		return uuid.Nil, nil
	}
	id, err := canonicalid.Read(after)
	if err != nil {
		return uuid.Nil, ErrInvalid
	}
	return id, nil
}

// ReadAssignmentStatus evaluates one page of the item's assigned enrolments
// in one snapshot. It can fill missing package metadata but queues nothing.
// It needs fleet.read.
func (s *Service) ReadAssignmentStatus(ctx context.Context, session auth.Session, itemID uuid.UUID, after string) (AssignmentStatus, error) {
	who, err := packageActor(session)
	if err != nil {
		return AssignmentStatus{}, err
	}
	cursor, err := parseAfter(after)
	if err != nil || itemID == uuid.Nil {
		return AssignmentStatus{}, ErrInvalid
	}
	limits, err := LimitsV1()
	if err != nil {
		return AssignmentStatus{}, err
	}
	out := AssignmentStatus{ItemID: itemID.String(), Delivery: s.deliveryState(), Targets: []TargetStatus{}}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, sc, err := who.resolveScope(ctx, tx, session, opCatalogueStatus, authz.FleetRead, auth.LockNone)
		if err != nil {
			return err
		}
		if sc.restricted {
			visible, err := itemVisibleToScope(ctx, tx, sc, itemID)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
		}
		item, err := loadCatalogueItem(ctx, tx, itemID, false)
		if err != nil {
			return err
		}
		if err := s.prepareBuilds(ctx, tx, item); err != nil {
			return err
		}
		var page []assignedEnrolment
		var more bool
		if sc.restricted {
			page, more, err = coveredPageScoped(ctx, tx, sc, itemID, cursor, limits.ReconcileEnrolments)
		} else {
			page, more, err = coveredPage(ctx, tx, itemID, cursor, limits.ReconcileEnrolments)
		}
		if err != nil {
			return err
		}
		for _, entry := range page {
			evaluated, err := s.evaluate(ctx, tx, item, entry.enrolment, entry.assignments, now, limits)
			if err != nil {
				return err
			}
			s.holdForHostedDelivery(&evaluated)
			evaluated.status.AppReporting, err = s.readAppReporting(ctx, tx, item, entry.enrolment, now, limits)
			if err != nil {
				return err
			}
			out.Targets = append(out.Targets, evaluated.status)
		}
		if more {
			next := page[len(page)-1].enrolment.String()
			out.NextAfter = &next
		}
		return nil
	})
	if err != nil {
		return AssignmentStatus{}, err
	}
	return out, nil
}

// errQueueRefused rolls back an enrolment's reconciliation when the
// enterprise producer refuses at queue time; the enrolment is reported.
var errQueueRefused = errors.New("package catalogue delivery refused at queue time")

// Reconcile evaluates one page of the item's assigned enrolments and, for
// each the rule says needs it, queues exactly one delivery through the
// enterprise application producer in that enrolment's own transaction. The
// target scope is locked first, so two reconciliations of one enrolment
// serialise, and an attempt is numbered per item, enrolment and revision
// under a unique key: a replay finds the attempt and queues nothing. It needs
// a routine operations.create session or an admitted agent grant; each
// delivery carries the producer's one audit fact for that actor.
func (s *Service) Reconcile(ctx context.Context, session auth.Session, itemID uuid.UUID, after string) (ReconcileResult, error) {
	who, err := browserActor(session)
	if err != nil {
		return ReconcileResult{}, err
	}
	cursor, err := parseAfter(after)
	if err != nil || itemID == uuid.Nil {
		return ReconcileResult{}, ErrInvalid
	}
	limits, err := LimitsV1()
	if err != nil {
		return ReconcileResult{}, err
	}
	out := ReconcileResult{AssignmentStatus: AssignmentStatus{ItemID: itemID.String(), Delivery: s.deliveryState(), Targets: []TargetStatus{}}, Failures: []ReconcileFailure{}}
	var page []assignedEnrolment
	var more bool
	if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := who.requireFresh(ctx, tx); err != nil {
			return err
		}
		// Authority first, so an unauthorised caller learns nothing of the deployment.
		if !s.deliveryEnabled() {
			return ErrDeliveryUnavailable
		}
		item, err := loadCatalogueItem(ctx, tx, itemID, false)
		if err != nil {
			return err
		}
		if item.retired {
			return ErrConflict
		}
		if err := s.prepareBuilds(ctx, tx, item); err != nil {
			return err
		}
		// One use records one resource: the item it reconciled.
		if err := auth.RecordAgentResource(ctx, tx, itemID.String()); err != nil {
			return err
		}
		page, more, err = coveredPage(ctx, tx, itemID, cursor, limits.ReconcileEnrolments)
		return err
	}); err != nil {
		return ReconcileResult{}, err
	}
	for _, entry := range page {
		status, queued, requestedInventory, err := s.reconcileOne(ctx, who, session, itemID, entry.enrolment, limits)
		var failure enrolmentFailure
		if errors.As(err, &failure) && ctx.Err() == nil {
			// Earlier enrolments' deliveries are committed; this one's own
			// failure is reported and the page carries on.
			obs.Logger(ctx).WarnContext(ctx, "package catalogue reconcile failed for one enrolment", "item_id", itemID, "enrolment_id", entry.enrolment, obs.FailureAttribute(failure.err))
			out.Failures = append(out.Failures, ReconcileFailure{EnrolmentID: entry.enrolment.String(), Code: ReconcileFailureCode})
			continue
		}
		if err != nil {
			return out, err
		}
		if queued {
			out.Queued++
		}
		if requestedInventory {
			out.InventoryRequested++
		}
		out.Targets = append(out.Targets, status)
	}
	if more {
		next := page[len(page)-1].enrolment.String()
		out.NextAfter = &next
	}
	return out, nil
}

func (s *Service) reconcileOne(ctx context.Context, who actor, session auth.Session, itemID, enrolment uuid.UUID, limits Limits) (TargetStatus, bool, bool, error) {
	var status TargetStatus
	queued, requestedInventory := false, false
	run := func(queue bool) error {
		return storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			// Target locks come first, before any authority or catalogue lock.
			scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
			if errors.Is(err, pgx.ErrNoRows) {
				scope = nil
			} else if err != nil {
				return enrolmentFailure{err}
			}
			now, err := who.requireFresh(ctx, tx)
			if err != nil {
				return err
			}
			item, err := loadCatalogueItem(ctx, tx, itemID, true)
			if err != nil {
				return err
			}
			if queue && scope != nil && !item.retired && item.route == RouteCommand {
				// An opt-in group can gain this target concurrently. Take the
				// standing group locks before reading coverage, not only if
				// an unlocked read already finds the policy covers this Mac.
				var usesUpdatePolicy bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_package_catalogue_assignments
 WHERE item_id=$1 AND withdrawn_at IS NULL AND (mode='update-only' OR release_delay_days>0 OR deadline_days>0))`, itemID).Scan(&usesUpdatePolicy); err != nil {
					return enrolmentFailure{err}
				}
				if usesUpdatePolicy {
					if _, err := appinstall.LockStandingCatalogueTarget(ctx, tx, scope, itemID, enrolment, limits.SweepHistoryRows); err != nil {
						return enrolmentFailure{err}
					}
					now, err = storepkg.DatabaseNow(ctx, tx)
					if err != nil {
						return enrolmentFailure{err}
					}
				}
			}
			assignments, err := coveringAssignments(ctx, tx, itemID, enrolment)
			if err != nil {
				return err
			}
			if queue && scope != nil {
				if err := lockScriptSteps(ctx, tx, itemID, enrolment); err != nil {
					return enrolmentFailure{err}
				}
			}
			evaluated, err := s.evaluate(ctx, tx, item, enrolment, assignments, now, limits)
			if err != nil {
				return enrolmentFailure{err}
			}
			s.holdForHostedDelivery(&evaluated)
			status = evaluated.status
			if queue && scope != nil {
				if err := endScriptStep(ctx, tx, evaluated.scripts.ended); err != nil {
					return enrolmentFailure{err}
				}
			}
			if !queue || scope == nil || evaluated.desired == nil || item.retired || item.route != RouteCommand {
				return nil
			}
			startScript := func() error {
				if err := startScriptStep(ctx, tx, itemID, enrolment, now, evaluated); err != nil {
					return enrolmentFailure{err}
				}
				again, err := s.evaluate(ctx, tx, item, enrolment, assignments, now, limits)
				if err != nil {
					return enrolmentFailure{err}
				}
				status = again.status
				return nil
			}
			if evaluated.scripts.start == StagePostInstall {
				if err := startScript(); err != nil {
					return err
				}
			}
			var citation *uuid.UUID
			if evaluated.policy.nondefault() && (evaluated.decision.action != "" || evaluated.startClock || evaluated.finishClock) {
				proof := evaluated.status.Observation
				fresh, err := currentUpdateInventory(ctx, tx, enrolment, item.bundle, now, proof)
				if err != nil {
					return enrolmentFailure{err}
				}
				if !fresh {
					status.State, status.VerifiedBy, status.Prerequisite = StateAwaitingInventory, nil, nil
					requestedInventory, err = s.requestInventoryTx(ctx, tx, scope, session, enrolment)
					if err != nil {
						return enrolmentFailure{err}
					}
					return nil
				}
				if err := persistUpdateTiming(ctx, tx, itemID, enrolment, now, &evaluated); err != nil {
					return enrolmentFailure{err}
				}
				citation = &proof.inventoryQueue
				if evaluated.scripts.start != StagePostInstall {
					status = evaluated.status
				}
			}
			if evaluated.decision.action == "" {
				if evaluated.decision.state == StateRetryExhausted {
					if err := recordCatalogueRetryExhausted(ctx, tx, enrolment, evaluated.status.LatestAttempt); err != nil {
						return enrolmentFailure{err}
					}
				}
				if err := recordScriptRetryExhausted(ctx, tx, enrolment, evaluated.scripts.spent); err != nil {
					return enrolmentFailure{err}
				}
				if evaluated.wantsInventory() && !now.Before(evaluated.decision.inventoryAfter) {
					requestedInventory, err = s.requestInventoryTx(ctx, tx, scope, session, enrolment)
					if err != nil {
						return enrolmentFailure{err}
					}
				}
				return nil
			}
			if evaluated.scripts.start == StagePreInstall {
				return startScript()
			}
			desired := evaluated.desired
			delivery, err := s.apps.CreateAssignedCatalogueTx(ctx, tx, scope, session, appinstall.Input{
				EnrolmentID:      enrolment.String(),
				Package:          appinstall.Package{URL: s.packageURL(desired), SHA256: desired.sha256, Size: desired.size},
				BundleIdentifier: item.bundle,
				ExpectedVersion:  desired.targetVersion,
				HostedOrigin:     s.hostedOrigin(desired),
			})
			if errors.Is(err, appinstall.ErrForbidden) || errors.Is(err, appinstall.ErrNotFound) {
				return errQueueRefused
			}
			if err != nil {
				return enrolmentFailure{err}
			}
			// Attempt numbers run across authentication generations, so the
			// number stays unique for the item, enrolment and revision; the
			// attempt bound counts only the current generation's attempts.
			var number int
			if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(attempt), 0) + 1 FROM mdm_package_catalogue_delivery_attempts WHERE item_id = $1 AND enrolment_id = $2 AND revision_id = $3`, itemID, enrolment, desired.id).Scan(&number); err != nil {
				return enrolmentFailure{err}
			}
			reason := evaluated.decision.action
			if number > 1 {
				reason = "retry"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_delivery_attempts(id, item_id, revision_id, enrolment_id, authentication_generation, attempt, reason, delivery_id, queued_by_user_id, queued_by_session_id, agent_use_id, queued_at, inventory_queue_id, queued_after_update_deadline, update_only, update_deadline_at, runs_postinstall)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`, uuid.New(), itemID, desired.id, enrolment, evaluated.generation, number, reason, uuid.MustParse(delivery.ID), who.user, who.sessionRef(), agentUse(session), now, citation, evaluated.deadlineAdmission, evaluated.policy.mode == ModeUpdateOnly, evaluated.attemptDeadline(), evaluated.scripts.after); err != nil {
				if mapped := mapUnique(err); errors.Is(mapped, ErrConflict) {
					return mapped
				}
				return enrolmentFailure{err}
			}
			if err := usePreinstallPass(ctx, tx, evaluated.scripts.pass, uuid.MustParse(delivery.ID)); err != nil {
				return enrolmentFailure{err}
			}
			again, err := s.evaluate(ctx, tx, item, enrolment, assignments, now, limits)
			if err != nil {
				return enrolmentFailure{err}
			}
			status, queued = again.status, true
			return nil
		})
	}
	err := run(true)
	switch {
	case errors.Is(err, errQueueRefused):
		if err := run(false); err != nil {
			return TargetStatus{}, false, false, err
		}
		reason := IneligibleQueueRefused
		status.State, status.IneligibleReason = StateIneligible, &reason
	case errors.Is(err, ErrConflict):
		// A concurrent reconciliation queued this attempt first; report it.
		if err := run(false); err != nil {
			return TargetStatus{}, false, false, err
		}
	case err != nil:
		return TargetStatus{}, false, false, err
	}
	return status, queued, requestedInventory, nil
}

// agentUse is the credential use that queued a delivery, nil for a browser.
func agentUse(session auth.Session) any {
	if session.AgentGrant == nil {
		return nil
	}
	return session.AgentGrant.UseID
}

func (s *Service) requestInventoryTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, session auth.Session, enrolment uuid.UUID) (bool, error) {
	if s.inventory == nil {
		return false, nil
	}
	queued, err := s.inventory.RequestInstalledApplicationsForActorTx(ctx, tx, scope, session, enrolment)
	if errors.Is(err, inventory.ErrForbidden) || errors.Is(err, inventory.ErrNotFound) {
		return false, nil
	}
	return queued, err
}

func recordCatalogueRetryExhausted(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, attempt *Attempt) error {
	if attempt == nil || attempt.id == uuid.Nil {
		return nil
	}
	return recordRetryExhausted(ctx, tx, enrolment, attempt.id)
}

// recordScriptRetryExhausted tells the same subscribers that a script used up its
// attempts. The step is the event, so it is told once.
func recordScriptRetryExhausted(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, step *scriptStep) error {
	if step == nil {
		return nil
	}
	return recordRetryExhausted(ctx, tx, enrolment, step.id)
}

func recordRetryExhausted(ctx context.Context, tx pgx.Tx, enrolment, event uuid.UUID) error {
	var deviceID *string
	if err := tx.QueryRow(ctx, `SELECT c.agent_device_id::text FROM mdm_enrolments e
 JOIN mdm_agent_device_correlations c ON c.device_channel_id=e.device_channel_id AND c.status='verified'
 WHERE e.id=$1
   AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other WHERE other.agent_device_id=c.agent_device_id AND other.id<>c.id AND other.status IN ('verified','high'))
 LIMIT 1`, enrolment).Scan(&deviceID); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	enrolmentRef := &notification.Ref{Kind: notification.SubjectEnrolment, ID: enrolment.String()}
	subject, related := enrolmentRef, (*notification.Ref)(nil)
	if deviceID != nil {
		subject, related = &notification.Ref{Kind: notification.SubjectDevice, ID: *deviceID}, enrolmentRef
	}
	return notification.RecordSubjectInTx(ctx, tx, notification.CatalogueRetryExhausted, event.String(), subject, related)
}
