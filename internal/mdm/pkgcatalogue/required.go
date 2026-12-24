package pkgcatalogue

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
)

// RequiredSoftware is one catalogue item a live assignment requires on an
// enrolment, with the same status the assignment read reports for it.
type RequiredSoftware struct {
	ItemID           uuid.UUID
	DisplayName      string
	BundleIdentifier string
	// Observed is true when a settled answer of the current authentication
	// generation, made since the last attempt ended, reports the desired
	// version or a newer one. Unlike StateVerified it does not lapse with the
	// inventory freshness window: an install once observed stays observed until
	// a later answer says otherwise.
	Observed bool
	Status   TargetStatus
}

const requiredItemsSQL = `WITH live AS (
  SELECT a.id, a.enrolment_id, a.group_id FROM mdm_package_catalogue_assignments a WHERE ` + effectiveAssignmentSQL + `
)` + coveredTail + ` SELECT item.id, item.display_name, item.target_bundle_identifier, item.target_version_field, array_agg(covered.assignment_id ORDER BY covered.assignment_id)
 FROM covered
 JOIN mdm_package_catalogue_assignments assignment ON assignment.id = covered.assignment_id
 JOIN mdm_package_catalogue_items item ON item.id = assignment.item_id
 WHERE covered.enrolment_id = $1
 GROUP BY item.id HAVING bool_or(assignment.mode = 'required')
 ORDER BY min(assignment.created_at) FILTER (WHERE assignment.mode = 'required'), item.id LIMIT $2`

// RequiredSoftwareTx evaluates the items live assignments require on one
// enrolment, earliest assigned first and at most limit of them; the boolean
// says more exist. It reads only, in the caller's snapshot, and the caller owns
// authority.
func (s *Service) RequiredSoftwareTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, now time.Time, limit int) ([]RequiredSoftware, bool, error) {
	if s == nil || tx == nil || enrolment == uuid.Nil || limit < 1 {
		return nil, false, ErrInvalid
	}
	limits, err := LimitsV1()
	if err != nil {
		return nil, false, err
	}
	type requirement struct {
		item        catalogueItem
		name        string
		assignments []uuid.UUID
	}
	rows, err := tx.Query(ctx, requiredItemsSQL, enrolment, limit+1)
	if err != nil {
		return nil, false, err
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (requirement, error) {
		var out requirement
		return out, row.Scan(&out.item.id, &out.name, &out.item.bundle, &out.item.versionField, &out.assignments)
	})
	if err != nil {
		return nil, false, err
	}
	more := len(found) > limit
	if more {
		found = found[:limit]
	}
	required := make([]RequiredSoftware, 0, len(found))
	for _, entry := range found {
		evaluated, err := s.evaluate(ctx, tx, entry.item, enrolment, entry.assignments, now, limits)
		if err != nil {
			return nil, false, err
		}
		s.holdForHostedDelivery(&evaluated)
		required = append(required, RequiredSoftware{
			ItemID: entry.item.id, DisplayName: entry.name, BundleIdentifier: entry.item.bundle,
			Observed: observedDesired(evaluated, limits), Status: evaluated.status,
		})
	}
	return required, more, nil
}

// observedDesired reports whether the evaluated item's desired version, or a
// newer one, was observed. Inside the freshness window the shared rule says so;
// past it the last answer still does, provided it was made since the last
// attempt ended.
func observedDesired(evaluated evaluation, limits Limits) bool {
	switch evaluated.status.State {
	case StateVerified, StateNewerInstalled:
		return true
	case StateAwaitingInventory, StateNotVerified, StateWaitingPrerequisite:
		// A settled witness can outlast the next attempt's gates. Both its
		// version and any post-install script still need to be confirmed.
		if evaluated.scripts.unfinished || !evaluated.decision.inventoryAfter.IsZero() {
			return false
		}
	default:
		return false
	}
	seen := evaluated.status.Observation
	if evaluated.desired == nil || seen.State != "reported" || seen.Version == nil || seen.ObservedAt == nil {
		return false
	}
	if latest := evaluated.status.LatestAttempt; latest != nil &&
		(latest.revision != evaluated.desired.id || latest.endedAt == nil || seen.ObservedAt.Before(*latest.endedAt)) {
		return false
	}
	compared := seen.compare(evaluated.desired.targetVersion, limits, observation.CompareVersions)
	return compared == 0 || compared == 1
}
