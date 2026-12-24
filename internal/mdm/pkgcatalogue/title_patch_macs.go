package pkgcatalogue

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-protocol/go/appobservation"
)

// titlePatchReader reads the facts of every Mac in the report with a fixed
// number of statements for each title, whatever the number of Macs. Each
// statement asks about many Macs what reconciliation asks about one: it is the
// same SQL text, with the enrolment taken from a list.
type titlePatchReader struct {
	now         time.Time
	limits      Limits
	titles      []titlePatchCohort
	eligibility map[uuid.UUID]observation.Eligibility
	inventory   map[titlePatchKey]Observation
}

type titlePatchCohort struct {
	item    catalogueItem
	targets []titlePatchCohortTarget
}

type titlePatchKey struct{ item, enrolment uuid.UUID }

// forEachEnrolment asks a question about enrolment $2 of each row of
// subject(id, epoch).
func forEachEnrolment(sql string) string {
	return strings.ReplaceAll(sql, "$2", "subject.id")
}

// readMacs reads what does not depend on one title: who may take a delivery,
// and the current app list of each of those Macs. A list is decoded once and
// asked about every title that the Mac is a target of.
func (reader *titlePatchReader) readMacs(ctx context.Context, tx pgx.Tx) error {
	items := map[uuid.UUID][]catalogueItem{}
	for _, title := range reader.titles {
		for _, target := range title.targets {
			items[target.id] = append(items[target.id], title.item)
		}
	}
	enrolments := make([]uuid.UUID, 0, len(items))
	for id := range items {
		enrolments = append(enrolments, id)
	}
	slices.SortFunc(enrolments, func(left, right uuid.UUID) int { return strings.Compare(left.String(), right.String()) })
	var err error
	if reader.eligibility, err = observation.CatalogueEligibilityMany(ctx, tx, enrolments); err != nil {
		return err
	}
	eligible := slices.DeleteFunc(enrolments, func(id uuid.UUID) bool { return reader.eligibility[id].Reason != "" })
	reader.inventory = make(map[titlePatchKey]Observation, len(eligible))
	known, proven := map[uuid.UUID][]observation.Release{}, map[uuid.UUID]map[uuid.UUID]string{}
	for _, title := range reader.titles {
		releases, err := title.item.releasesTx(ctx, tx)
		if err != nil {
			return err
		}
		known[title.item.id] = releases
		if proven[title.item.id], err = observation.ProvenBuildsTx(ctx, tx, title.item.bundle, releases, eligible, reader.now); err != nil {
			return err
		}
	}
	// Only complete receipts tied to the current authentication generation
	// can prove absence. The mutable command-result projection cannot.
	rows, err := tx.Query(ctx, `SELECT subject.id, latest.payload, latest.received_at, latest.sent_at FROM unnest($1::uuid[]) AS subject(id)
 CROSS JOIN LATERAL (SELECT CASE WHEN octet_length(proof.raw_payload)<=$2 THEN proof.raw_payload END AS payload, proof.received_at, q.sent_at`+observation.CurrentStandingInventory+`
 WHERE proof.enrolment_id=subject.id ORDER BY proof.received_at DESC, proof.queue_id DESC LIMIT 1) latest`, eligible, reader.limits.SweepInventoryBytes)
	if err != nil {
		return err
	}
	var id uuid.UUID
	var raw []byte
	var at time.Time
	var askedAt *time.Time
	_, err = pgx.ForEachRow(rows, []any{&id, &raw, &at, &askedAt}, func() error {
		observed := at.UTC()
		var list observation.InstalledList
		if raw != nil {
			list = observation.ReadInstalledList(raw)
		}
		for _, item := range items[id] {
			out := Observation{State: "unknown", ObservedAt: &observed, askedAt: askedAt}
			if raw != nil {
				var version string
				releases := observation.Proven(known[item.id], proven[item.id][id])
				out.State, version, out.ambiguous = list.Observe(item.bundle, item.versionField, reader.limits.ObservedVersionBytes, releases...)
				if out.State == "reported" {
					out.Version = &version
					out.builds = observation.SharedBuilds(version, releases)
				}
			}
			reader.inventory[titlePatchKey{item.id, id}] = out
		}
		return nil
	})
	return err
}

// readTargets reads one title's Macs, in the order of their enrolments.
func (reader *titlePatchReader) readTargets(ctx context.Context, tx pgx.Tx, title titlePatchCohort) ([]TitlePatchTarget, error) {
	var native, claimed []uuid.UUID
	for _, target := range title.targets {
		switch {
		case target.patcher != nil:
			claimed = append(claimed, target.id)
		case reader.eligibility[target.id].Reason == "":
			native = append(native, target.id)
		}
	}
	desired, err := readDesiredRevisions(ctx, tx, title.item.id)
	if err != nil {
		return nil, err
	}
	held, err := readEnrolmentsWhere(ctx, tx, native, title.item.bundle, forEachEnrolment(managedAppOwnedBundleSQL+` OR `+patcherBundleHeldSQL))
	if err != nil {
		return nil, err
	}
	attempts, err := reader.readAttempts(ctx, tx, title.item.id, native)
	if err != nil {
		return nil, err
	}
	// An alias can carry a different provider's assignment. Do not count
	// the claim itself as competing ownership or infer progress across it.
	competing, err := readEnrolmentsWhere(ctx, tx, claimed, title.item.bundle, forEachEnrolment(managedAppOwnedBundleSQL+` OR EXISTS (`+observation.LivePatcherTitleClaimsSQL+`
 AND claim.enrolment_id=$2 AND lower(item.target_bundle_identifier)=lower($1) AND item.id<>$3)
 OR EXISTS (SELECT 1 FROM mdm_package_catalogue_assignments a JOIN mdm_package_catalogue_items i ON i.id=a.item_id
 WHERE lower(i.target_bundle_identifier)=lower($1) AND i.id<>$3 AND `+effectiveAssignmentSQL+` AND `+observation.StandingCatalogueEnrolmentCoverage+`)`), title.item.id)
	if err != nil {
		return nil, err
	}
	var result []TitlePatchTarget
	var active []*TitlePatchTarget
	for _, target := range title.targets {
		out := TitlePatchTarget{EnrolmentID: target.id.String(), AssignmentState: "resolved", InventoryState: "unknown", Patcher: target.patcher}
		reason := reader.eligibility[target.id].Reason
		if target.patcher != nil {
			if competing[target.id] && target.patcher.ClaimState == "withdrawn" {
				continue
			}
			out.AssignmentPolicy = "patcher"
		} else {
			switch {
			case target.fixed && target.follow:
				out.AssignmentPolicy = "fixed-and-follow-approved"
			case target.fixed:
				out.AssignmentPolicy = "fixed"
			default:
				out.AssignmentPolicy = "follow-approved"
			}
			desired.fill(target.assignments, &out)
		}
		if reason != "" {
			out.IneligibleReason = reason
			result = append(result, out)
			continue
		}
		if target.patcher == nil {
			if held[target.id] {
				out.AssignmentState, out.IneligibleReason = StateConflict, IneligibleUpdateOwner
			}
			// This is the latest attempt, even if it belongs to the previously
			// desired revision. A report needs no retry budget.
			if latest := attempts[target.id]; latest != nil && !latest.QueuedAt.After(reader.now) {
				out.Attempt = latest
			}
		} else if len(target.assignments) != 0 || competing[target.id] {
			out.AssignmentState, out.IneligibleReason = StateConflict, IneligibleUpdateOwner
		}
		reader.fillInventory(title.item.id, target.id, &out)
		result = append(result, out)
	}
	for index := range result {
		if out := &result[index]; out.Patcher != nil && out.IneligibleReason == "" && out.Patcher.ClaimState == "active" && out.Patcher.TargetVersion != nil {
			active = append(active, out)
		}
	}
	return result, reader.readPatcherProgress(ctx, tx, title.item, active)
}

func (reader *titlePatchReader) fillInventory(item, enrolment uuid.UUID, out *TitlePatchTarget) {
	inventory, known := reader.inventory[titlePatchKey{item, enrolment}]
	if !known || inventory.ObservedAt.After(reader.now) {
		return
	}
	out.ObservedAt, out.InstalledVersion = inventory.ObservedAt, inventory.Version
	switch {
	case inventory.ObservedAt.Before(reader.now.Add(-reader.limits.InventoryFreshness)):
		out.InventoryState = "stale"
	case inventory.ambiguous:
		out.InventoryState = StateIncomparable
	default:
		out.InventoryState = inventory.State
	}
	if out.InventoryState == "reported" && out.Attempt != nil && out.Desired != nil && out.Attempt.RevisionID == out.Desired.RevisionID &&
		!inventory.olderVersionInventoryAfter(out.Attempt).IsZero() {
		order := inventory.compare(out.Desired.TargetVersion, reader.limits, observation.CompareAssignmentVersions)
		if order == -1 || order == observation.MayBeOlder {
			// Keep the reported version visible while its patch position is unknown.
			out.InventoryState = "unknown"
		}
	}
}

// readEnrolmentsWhere returns the given enrolments for which the question,
// written with forEachEnrolment, is true.
func readEnrolmentsWhere(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID, bundle, question string, item ...any) (map[uuid.UUID]bool, error) {
	result := map[uuid.UUID]bool{}
	if len(enrolments) == 0 {
		return result, nil
	}
	arguments := append([]any{bundle, enrolments}, item...)
	rows, err := tx.Query(ctx, `SELECT subject.id FROM unnest($2::uuid[]) AS subject(id) WHERE (`+question+`)`, arguments...)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	for _, id := range ids {
		result[id] = true
	}
	return result, err
}

// desiredRevisions is the revision that each live assignment of a title asks for.
type desiredRevisions map[uuid.UUID]DesiredRevision

func readDesiredRevisions(ctx context.Context, tx pgx.Tx, item uuid.UUID) (desiredRevisions, error) {
	rows, err := tx.Query(ctx, `SELECT a.id, r.id, r.revision_number, r.target_version`+desiredRevisionFromSQL+` WHERE a.item_id = $1 AND `+desiredRevisionLiveSQL, item)
	if err != nil {
		return nil, err
	}
	result := desiredRevisions{}
	var assignment, revision uuid.UUID
	var desired DesiredRevision
	_, err = pgx.ForEachRow(rows, []any{&assignment, &revision, &desired.RevisionNumber, &desired.TargetVersion}, func() error {
		desired.RevisionID = revision.String()
		result[assignment] = desired
		return nil
	})
	return result, err
}

func (desired desiredRevisions) fill(assignments []uuid.UUID, out *TitlePatchTarget) {
	for _, assignment := range assignments {
		revision, known := desired[assignment]
		switch {
		case !known:
		case out.Desired == nil:
			out.Desired = &revision
		case out.Desired.RevisionID != revision.RevisionID:
			out.Desired, out.AssignmentState = nil, StateConflict
			return
		}
	}
	if out.Desired == nil {
		out.AssignmentState = StateNoRevision
	}
}

func (reader *titlePatchReader) readAttempts(ctx context.Context, tx pgx.Tx, item uuid.UUID, enrolments []uuid.UUID) (map[uuid.UUID]*Attempt, error) {
	result := map[uuid.UUID]*Attempt{}
	if len(enrolments) == 0 {
		return result, nil
	}
	generations := make([]uuid.UUID, 0, len(enrolments))
	for _, id := range enrolments {
		generations = append(generations, reader.eligibility[id].Generation)
	}
	rows, err := tx.Query(ctx, `SELECT subject.id, latest.* FROM unnest($2::uuid[], $3::uuid[]) AS subject(id, generation)
 CROSS JOIN LATERAL (`+strings.ReplaceAll(forEachEnrolment(latestAttemptSQL), "$3", "subject.generation")+`) latest`, item, enrolments, generations)
	if err != nil {
		return nil, err
	}
	type delivered struct {
		attempt              *Attempt
		dispatched, terminal pgtype.Timestamptz
		deadlineAdmission    bool
	}
	found := map[uuid.UUID]delivered{}
	deliveries := []uuid.UUID{}
	for rows.Next() {
		var enrolment, delivery uuid.UUID
		next := delivered{attempt: &Attempt{}}
		if err := rows.Scan(append([]any{&enrolment}, next.attempt.scan(&delivery, &next.deadlineAdmission, &next.dispatched, &next.terminal)...)...); err != nil {
			rows.Close()
			return nil, err
		}
		result[enrolment], found[delivery] = next.attempt, next
		deliveries = append(deliveries, delivery)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	statuses, err := appinstall.ReadDeliveryStatusesTx(ctx, tx, deliveries)
	if err != nil {
		return nil, err
	}
	attempts := make(map[uuid.UUID]*Attempt, len(found))
	for delivery, next := range found {
		status, known := statuses[delivery]
		if !known {
			return nil, ErrObjectUnavailable
		}
		next.attempt.settle(status, next.dispatched, next.terminal, next.deadlineAdmission)
		attempts[delivery] = next.attempt
	}
	return result, readAttemptFailures(ctx, tx, attempts)
}

// readPatcherProgress finds each Mac's first acknowledgement of its claim's own
// title preferences, and the stage that a fresh, still valid report names.
func (reader *titlePatchReader) readPatcherProgress(ctx context.Context, tx pgx.Tx, item catalogueItem, targets []*TitlePatchTarget) error {
	if len(targets) == 0 {
		return nil
	}
	byEnrolment := make(map[uuid.UUID]*TitlePatchTarget, len(targets))
	enrolments, epochs := make([]uuid.UUID, 0, len(targets)), make([]uuid.UUID, 0, len(targets))
	for _, target := range targets {
		id := uuid.MustParse(target.EnrolmentID)
		byEnrolment[id] = target
		enrolments, epochs = append(enrolments, id), append(epochs, target.Patcher.epoch)
	}
	rows, err := tx.Query(ctx, `SELECT c.enrolment_id, min(result.received_at) FROM unnest($1::uuid[],$2::uuid[]) AS subject(id,epoch)
 JOIN third_party_patcher_enrolment_title_claims c ON c.enrolment_id=subject.id AND c.epoch=subject.epoch
 JOIN third_party_patcher_profile_publications p ON p.publication=c.publication
 JOIN mdm_profile_assignments a ON a.enrolment_id=c.enrolment_id AND a.owner='patcher'
 JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id
 JOIN mdm_profile_route_actions x ON x.id=o.action_id AND x.action='install' AND x.created_at>=c.claimed_at
 JOIN mdm_profiles profile ON profile.id=o.profile_id AND profile.raw_sha256=sha256(p.title_preferences_profile)
 JOIN mdm_command_results result ON result.queue_id=o.queue_id AND result.enrolment_id=c.enrolment_id AND result.status='Acknowledged'
 WHERE result.received_at<=$3 GROUP BY c.enrolment_id`, enrolments, epochs, reader.now)
	if err != nil {
		return err
	}
	var enrolment uuid.UUID
	var applied time.Time
	if _, err := pgx.ForEachRow(rows, []any{&enrolment, &applied}, func() error {
		at := applied
		byEnrolment[enrolment].Patcher.AppliedAt = &at
		return nil
	}); err != nil {
		return err
	}
	// Few Macs work on a title at one time, so the binding of each report is
	// checked with the reader that accepts reports.
	stages := []string{string(appobservation.PatcherProgressStageV1Detected), string(appobservation.PatcherProgressStageV1Staged),
		string(appobservation.PatcherProgressStageV1Deferred), string(appobservation.PatcherProgressStageV1Attempted), string(appobservation.PatcherProgressStageV1Failed)}
	rows, err = tx.Query(ctx, `SELECT enrolment_id FROM mdm_app_reporting WHERE enrolment_id=ANY($1::uuid[]) AND item_id=$2 AND fact=ANY($3::text[])
 AND NOT ambiguous AND sampled_at<=$4 AND observed_at>=$5 ORDER BY enrolment_id`, enrolments, item.id, stages, reader.now, reader.now.Add(-patcherReportAge))
	if err != nil {
		return err
	}
	working, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	for _, id := range working {
		if err := readTitlePatcherProgress(ctx, tx, item, id, byEnrolment[id].Patcher, reader.now); err != nil {
			return err
		}
	}
	claims := make([]thirdpartypatcher.TitleClaim, len(enrolments))
	for i := range enrolments {
		claims[i] = thirdpartypatcher.TitleClaim{Enrolment: enrolments[i], Epoch: epochs[i]}
	}
	changes, err := thirdpartypatcher.PublisherChanges(ctx, tx, claims, reader.now)
	if err != nil {
		return err
	}
	for claim, change := range changes {
		byEnrolment[claim.Enrolment].Patcher.PublisherChange = &change
	}
	return nil
}
