package ownerread

import (
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Match the fleet enrolment list: active device channels only, and only a
// verified correlation can collapse an MDM row into an
// agent endpoint. User channels, pending enrolments and retirement history
// are not additional devices.
const dashboardActiveMDM = `
active_mdm AS (
    SELECT enrolment.id, enrolment.device_channel_id, enrolment.last_seen_at, correlation.agent_device_id
    FROM mdm_enrolments AS enrolment
    LEFT JOIN mdm_agent_device_correlations AS correlation
      ON correlation.device_channel_id = enrolment.device_channel_id AND correlation.status='verified'
    WHERE enrolment.user_channel_id IS NULL AND enrolment.enabled AND NOT enrolment.checked_out
      AND NOT EXISTS (
          SELECT 1 FROM mdm_retirement_enrolments AS retired
          WHERE retired.enrolment_id = enrolment.id AND NOT EXISTS (
              SELECT 1 FROM mdm_device_channel_reinstatements AS reinstated
              WHERE reinstated.retirement_id = retired.retirement_id
          )
      )
)`

func queueDashboardLiveness(batch *pgx.Batch, result *Dashboard) {
	var tile DashboardLiveness
	var observed pgtype.Timestamptz
	var current, stale DashboardManagementCounts
	// Use agent liveness for dual devices, as the Devices liveness filter does.
	// An active MDM-only enrolment has checked in via TokenUpdate; a later MDM
	// connection can advance that contact. A push acceptance is not contact.
	batch.Queue(`WITH ` + dashboardActiveMDM + `,
agent_links AS (SELECT DISTINCT agent_device_id FROM active_mdm WHERE agent_device_id IS NOT NULL),
activity AS (
    SELECT CASE WHEN endpoint.retired_at IS NOT NULL THEN 'retired'
                WHEN endpoint.status <> 'active' THEN 'excluded'
                WHEN endpoint.first_authoritative_activity_at IS NULL THEN 'never-seen'
                ELSE 'observed' END AS state,
           CASE WHEN endpoint.first_authoritative_activity_at IS NOT NULL THEN endpoint.last_seen_at END AS seen,
           CASE WHEN links.agent_device_id IS NULL THEN 'agent' ELSE 'dual' END AS management,
           coalesce(endpoint.platform='linux',false) AS linux
    FROM managed_endpoints AS endpoint
    LEFT JOIN agent_links AS links ON links.agent_device_id = endpoint.id
    UNION ALL
    SELECT 'observed', GREATEST(mdm.last_seen_at, contact.last_connect_at), 'mdm', false
    FROM active_mdm AS mdm
    LEFT JOIN mdm_enrolment_connects AS contact ON contact.enrolment_id = mdm.id
    WHERE mdm.agent_device_id IS NULL
), classified AS (
    SELECT CASE WHEN state <> 'observed' THEN state
                WHEN seen < statement_timestamp() - policy.stale_after THEN 'stale'
                ELSE 'current' END AS state, seen, management, linux
    FROM activity CROSS JOIN endpoint_liveness_runtime_policy AS policy
)
SELECT count(*) FILTER (WHERE state = 'current' AND management = 'agent'),
       count(*) FILTER (WHERE state = 'current' AND management = 'mdm'),
       count(*) FILTER (WHERE state = 'current' AND management = 'dual'),
       count(*) FILTER (WHERE state = 'stale' AND management = 'agent'),
       count(*) FILTER (WHERE state = 'stale' AND management = 'mdm'),
       count(*) FILTER (WHERE state = 'stale' AND management = 'dual'),
       count(*) FILTER (WHERE state = 'never-seen'),
       count(*) FILTER (WHERE state = 'retired'),
       max(seen) FILTER (WHERE state <> 'excluded'),
       coalesce(bool_and(linux) FILTER (WHERE state NOT IN ('retired', 'excluded')), false)
           AND NOT EXISTS (SELECT 1 FROM active_mdm)
FROM classified`).QueryRow(func(row pgx.Row) error {
		err := row.Scan(&current.AgentOnly, &current.MDMOnly, &current.DualChannel,
			&stale.AgentOnly, &stale.MDMOnly, &stale.DualChannel, &tile.NeverSeen, &tile.Retired, &observed, &tile.LinuxOnly)
		tile.Current = current.AgentOnly + current.MDMOnly + current.DualChannel
		tile.Stale = stale.AgentOnly + stale.MDMOnly + stale.DualChannel
		tile.ObservedAt = dashboardObservedAt(observed)
		tile.CurrentByManagement, tile.StaleByManagement = &current, &stale
		result.Liveness = &tile
		return err
	})
}

func queueDashboardPolicyDeviation(batch *pgx.Batch, limit int64, result *Dashboard) {
	var tile DashboardPolicyDeviation
	var observed pgtype.Timestamptz
	var counts DashboardManagementCounts
	// This is the latest recorded posture sweep, not a second evaluator. Only
	// a result for the current authentication generation supports a claim.
	// Group by the typed device identity before combining with agent compliance:
	// an MDM failure and a Homebrew failure on the same device count once.
	batch.Queue(`WITH `+dashboardActiveMDM+`,
mdm_results AS (
    SELECT mdm.agent_device_id, CASE WHEN mdm.agent_device_id IS NULL THEN mdm.id END AS enrolment_id,
           COALESCE(max(device.model_family), 'MDM device') AS name,
           bool_or(verdict.state = 'non-compliant') IS TRUE AS failed,
           bool_or(verdict.state = 'stale') IS TRUE AS stale,
           bool_or(verdict.state IS NULL OR verdict.state IN ('unknown', 'evaluation-error')) AS unknown,
           max(verdict.evaluated_at) FILTER (WHERE verdict.state = 'non-compliant') AS failed_at,
           max(verdict.evaluated_at) AS observed_at
    FROM active_mdm AS mdm
    JOIN mdm_devices AS device ON device.device_channel_id = mdm.device_channel_id
    LEFT JOIN posture_verdict_states AS verdict ON verdict.enrolment_id = mdm.id
         AND verdict.authentication_generation = device.authentication_generation AND verdict.evaluated_at IS NOT NULL
    GROUP BY 1, 2
), device_results AS (
    SELECT CASE WHEN mdm.agent_device_id IS NULL THEN 'agent' ELSE 'dual' END AS management,
           endpoint.id, endpoint.name, 'agent' AS source,
           agent.status IS NOT DISTINCT FROM 'non-compliant' AS homebrew,
           mdm.failed_at IS NOT NULL AS mdm,
           GREATEST(CASE WHEN agent.status = 'non-compliant' THEN agent.updated_at END, mdm.failed_at) AS failed_at,
           GREATEST(agent.updated_at, mdm.observed_at) AS observed_at,
           mdm.stale AND NOT mdm.failed AS stale,
           mdm.unknown AND NOT (mdm.stale OR mdm.failed) AS unknown
    FROM managed_endpoints AS endpoint
    LEFT JOIN device_homebrew_compliance_state AS agent ON agent.device_id = endpoint.id
    LEFT JOIN mdm_results AS mdm ON mdm.agent_device_id = endpoint.id
    WHERE endpoint.status = 'active'
    UNION ALL
    SELECT 'mdm', enrolment_id, name, 'enrolment', false, failed_at IS NOT NULL,
           failed_at, observed_at, stale AND NOT failed, unknown AND NOT (stale OR failed)
    FROM mdm_results WHERE enrolment_id IS NOT NULL
), review AS (
    SELECT id, name, source, homebrew, mdm, failed_at
    FROM device_results WHERE failed_at IS NOT NULL
    ORDER BY failed_at DESC, source, id LIMIT $1
)
SELECT count(*) FILTER (WHERE failed_at IS NOT NULL AND management = 'agent'),
       count(*) FILTER (WHERE failed_at IS NOT NULL AND management = 'mdm'),
       count(*) FILTER (WHERE failed_at IS NOT NULL AND management = 'dual'),
       count(*) FILTER (WHERE stale), count(*) FILTER (WHERE unknown),
       COALESCE(max(failed_at), max(observed_at)),
       (SELECT jsonb_agg(jsonb_build_object('id', id, 'name', name, 'source', source,
                   'homebrew', homebrew, 'mdm', mdm, 'observedAt', failed_at) ORDER BY failed_at DESC, source, id) FROM review)
FROM device_results`, limit).QueryRow(func(row pgx.Row) error {
		err := row.Scan(&counts.AgentOnly, &counts.MDMOnly, &counts.DualChannel,
			&tile.StalePosture, &tile.UnknownPosture, &observed, &tile.Devices)
		for i := range tile.Devices {
			tile.Devices[i].ObservedAt = tile.Devices[i].ObservedAt.UTC()
		}
		tile.Count = counts.AgentOnly + counts.MDMOnly + counts.DualChannel
		tile.ObservedAt = dashboardObservedAt(observed)
		tile.ByManagement = &counts
		result.PolicyDeviation = &tile
		return err
	})
}
