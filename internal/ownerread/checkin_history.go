package ownerread

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// FleetCheckInHours is the number of UTC hour buckets in the fleet history,
// including the partial hour at the list's evaluation time.
const FleetCheckInHours = 7 * 24

// FleetCheckInWindow anchors the hours for every row on the page. Publication
// markers are global baselines, not evidence of delivery to a device. At most
// the latest publication in each hour is shown; nil means no policy read.
type FleetCheckInWindow struct {
	StartsAt           time.Time    `json:"startsAt"`
	PolicyPublications *[]time.Time `json:"policyPublications,omitempty"`
}

// FleetPostureChange is the start of a recorded verdict or rule state, if it
// falls within the window. It is not a fresh policy evaluation.
type FleetPostureChange struct {
	Check     string    `json:"check"`
	State     string    `json:"state"`
	ChangedAt time.Time `json:"changedAt"`
}

// FleetDiskSample reports an observed byte count, not a disk health verdict.
type FleetDiskSample struct {
	FreeBytes   int64     `json:"freeBytes"`
	CollectedAt time.Time `json:"collectedAt"`
}

func attachCheckInHistory(ctx context.Context, tx pgx.Tx, page *DevicePage, transactionAt time.Time, user uuid.UUID, policy fieldAccess) error {
	end := page.LivenessEvaluation.EvaluatedAt
	start := end.UTC().Truncate(time.Hour).Add(-(FleetCheckInHours - 1) * time.Hour)
	// An old signed cursor keeps its original axis, but cannot extend exposure
	// beyond seven days measured at the time of this read.
	lower := transactionAt.Add(-FleetCheckInHours * time.Hour)
	if start.After(lower) {
		lower = start
	}
	page.CheckInWindow = &FleetCheckInWindow{StartsAt: start}
	var batch pgx.Batch
	if policy.fleet {
		queuePolicyPublicationHours(&batch, page.CheckInWindow, lower, end)
	}

	ids := make([]uuid.UUID, 0, len(page.Items))
	correlated := make([]uuid.UUID, 0, len(page.Items))
	hours := make(map[uuid.UUID][]byte, len(page.Items))
	byDevice := make(map[uuid.UUID]int, len(page.Items))
	for i, item := range page.Items {
		if item.AuthorityStatus != "active" {
			continue
		}
		id, err := canonicalid.Read(item.ID)
		if err != nil {
			return ErrUnavailable
		}
		ids = append(ids, id)
		hours[id] = []byte(strings.Repeat(".", FleetCheckInHours))
		byDevice[id] = i
		// The fleet projection has already checked for exactly one current
		// device-channel enrolment. MDM polls do not count as agent check-ins.
		if item.MDMEnrolment != nil && item.MDMEnrolment.Status == "enrolled" {
			correlated = append(correlated, id)
		}
	}
	if len(ids) == 0 {
		if batch.Len() == 0 {
			return nil
		}
		return tx.SendBatch(ctx, &batch).Close()
	}
	// Use server-recorded acceptance times, not device clocks or preliminary
	// session touches. A fact collected before the window is not scanned even
	// if it arrived late. The liveness projection covers its first and latest
	// authoritative activity, not the initial enrolment timestamp.
	batch.Queue(`
		SELECT DISTINCT evidence.device_id, date_trunc('hour', evidence.at, 'UTC')
		FROM (
		    SELECT fact.device_id, fact.accepted_at
		    FROM device_fact_observations AS fact
		    WHERE fact.device_id = ANY($1::uuid[]) AND fact.collected_at >= $2
		    UNION ALL
		    SELECT inventory.device_id, inventory.accepted_at
		    FROM homebrew_inventory_observations AS inventory
		    WHERE inventory.device_id = ANY($1::uuid[]) AND inventory.accepted_at BETWEEN $2 AND $3
		    UNION ALL
		    SELECT endpoint.id, seen.at
		    FROM managed_endpoints AS endpoint
		    CROSS JOIN LATERAL (VALUES (endpoint.first_authoritative_activity_at), (endpoint.last_seen_at)) AS seen(at)
		    WHERE endpoint.id = ANY($1::uuid[]) AND endpoint.first_authoritative_activity_at IS NOT NULL
		) AS evidence(device_id, at)
		WHERE evidence.at >= $2 AND evidence.at <= $3`, ids, lower, end).Query(func(rows pgx.Rows) error {
		buckets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct {
			ID uuid.UUID
			At time.Time
		}])
		if err != nil {
			return fmt.Errorf("scan fleet check-in hours: %w", err)
		}
		for _, bucket := range buckets {
			index := bucket.At.Sub(start) / time.Hour
			if index < 0 || index >= FleetCheckInHours || hours[bucket.ID] == nil {
				return ErrUnavailable
			}
			hours[bucket.ID][index] = '+'
		}
		for id, i := range byDevice {
			page.Items[i].CheckInHours = string(hours[id])
		}
		return nil
	})
	queueFleetDiskSamples(&batch, page.Items, ids, byDevice, lower, end)
	if policy.available() {
		queueScopedPolicyPublicationHours(&batch, page.Items, ids, byDevice, lower, end, user, policy)
	}
	if len(correlated) > 0 {
		queueFleetPostureChanges(&batch, page.Items, correlated, byDevice, lower, end)
	}
	if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
		return fmt.Errorf("read fleet history: %w", err)
	}
	return nil
}

func queueFleetDiskSamples(batch *pgx.Batch, items []Device, ids []uuid.UUID, byDevice map[uuid.UUID]int, lower, end time.Time) {
	batch.Queue(`
		SELECT endpoint.id, sample.collected_at, (sample.facts #>> '{hardware,storageFreeBytes}')::bigint
		FROM managed_endpoints AS endpoint
		JOIN LATERAL (
		    SELECT fact.collected_at, fact.facts
		    FROM device_fact_observations AS fact
		    WHERE fact.device_id = endpoint.id AND fact.collected_at BETWEEN $2 AND $3
		      AND fact.accepted_at BETWEEN $2 AND $3
		      AND jsonb_typeof(fact.facts #> '{hardware,storageFreeBytes}') = 'number'
		    ORDER BY fact.collected_at DESC LIMIT 1
		) AS sample ON true
		WHERE endpoint.id = ANY($1::uuid[]) AND endpoint.platform IS DISTINCT FROM 'linux'`, ids, lower, end).Query(func(rows pgx.Rows) error {
		for rows.Next() {
			var id uuid.UUID
			var sample FleetDiskSample
			if err := rows.Scan(&id, &sample.CollectedAt, &sample.FreeBytes); err != nil {
				return fmt.Errorf("scan fleet disk sample: %w", err)
			}
			sample.CollectedAt = sample.CollectedAt.UTC()
			items[byDevice[id]].Disk = &sample
		}
		return rows.Err()
	})
}

func queueScopedPolicyPublicationHours(batch *pgx.Batch, items []Device, ids []uuid.UUID, byDevice map[uuid.UUID]int, lower, end time.Time, user uuid.UUID, policy fieldAccess) {
	batch.Queue(`
		WITH targeted AS (
		    SELECT endpoint_id, activated_at FROM policy_scoped_activations
		    WHERE selector_kind = 'device' AND endpoint_id = ANY($1::uuid[]) AND activated_at BETWEEN $2 AND $3
		    UNION ALL
		    SELECT membership.endpoint_id, activation.activated_at
		    FROM device_group_memberships AS membership
		    JOIN policy_scoped_activations AS activation
		      ON activation.group_id = membership.group_id AND activation.group_revision = membership.revision
		    WHERE membership.endpoint_id = ANY($1::uuid[]) AND activation.selector_kind = 'group'
		      AND activation.activated_at BETWEEN $2 AND $3
		)
		SELECT endpoint_id, max(activated_at) AS published_at FROM targeted
		WHERE $4::boolean OR endpoint_id IN (SELECT m.endpoint_id FROM public.access_rows($5::uuid,$6::uuid[],false,NULL::uuid[]) s
		 JOIN device_groups g ON g.id=s.group_id JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision)
		GROUP BY endpoint_id, date_trunc('hour', activated_at, 'UTC')
		ORDER BY endpoint_id, published_at`, ids, lower, end, policy.fleet, user, policy.ids).Query(func(rows pgx.Rows) error {
		for rows.Next() {
			var id uuid.UUID
			var at time.Time
			if err := rows.Scan(&id, &at); err != nil {
				return fmt.Errorf("scan scoped fleet policy publication: %w", err)
			}
			item := &items[byDevice[id]]
			item.ScopedPolicyPublications = append(item.ScopedPolicyPublications, at.UTC())
		}
		return rows.Err()
	})
}

func queueFleetPostureChanges(batch *pgx.Batch, items []Device, ids []uuid.UUID, byDevice map[uuid.UUID]int, lower, end time.Time) {
	batch.Queue(`
		WITH channels AS (
		    SELECT correlation.agent_device_id, enrolment.id AS enrolment_id
		    FROM mdm_agent_device_correlations AS correlation
		    JOIN mdm_enrolments AS enrolment ON enrolment.device_channel_id = correlation.device_channel_id
		    WHERE correlation.agent_device_id = ANY($1::uuid[]) AND correlation.status='verified'
		      AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.enrolment_type = 'device'
		)
		SELECT device_id, check_id, state, changed_at
		FROM (
		    SELECT channels.agent_device_id AS device_id, 'verdict' AS check_id, verdict.state, verdict.changed_at
		    FROM channels JOIN posture_verdict_states AS verdict USING (enrolment_id)
		    UNION ALL
		    SELECT channels.agent_device_id, rule.rule_id, rule.state, rule.changed_at
		    FROM channels JOIN posture_rule_result_states AS rule USING (enrolment_id)
		    WHERE rule.rule_id IN ('storage-encryption', 'os-current', 'agent-reporting', 'homebrew-policy-conformance', 'homebrew-current')
		) AS changes
		WHERE changed_at >= $2 AND changed_at <= $3
		ORDER BY device_id, changed_at, check_id`, ids, lower, end).Query(func(rows pgx.Rows) error {
		for rows.Next() {
			var id uuid.UUID
			var change FleetPostureChange
			if err := rows.Scan(&id, &change.Check, &change.State, &change.ChangedAt); err != nil {
				return fmt.Errorf("scan fleet posture change: %w", err)
			}
			change.ChangedAt = change.ChangedAt.UTC()
			index, ok := byDevice[id]
			if !ok {
				return ErrUnavailable
			}
			items[index].PostureChanges = append(items[index].PostureChanges, change)
		}
		return rows.Err()
	})
}

func queuePolicyPublicationHours(batch *pgx.Batch, window *FleetCheckInWindow, lower, end time.Time) {
	batch.Queue(`
		SELECT max(baseline.activated_at) AS published_at
		FROM policy_baselines AS baseline
		WHERE baseline.activated_at >= $1 AND baseline.activated_at <= $2
		  AND NOT EXISTS (SELECT 1 FROM policy_scoped_activations WHERE baseline_revision = baseline.revision)
		GROUP BY date_trunc('hour', baseline.activated_at, 'UTC')
		ORDER BY published_at`, lower, end).Query(func(rows pgx.Rows) error {
		publications, err := pgx.AppendRows([]time.Time{}, rows, func(row pgx.CollectableRow) (time.Time, error) {
			var at time.Time
			err := row.Scan(&at)
			return at.UTC(), err
		})
		window.PolicyPublications = &publications
		return err
	})
}
