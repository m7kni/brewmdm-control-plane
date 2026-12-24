package advisory

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Expand all installed versions from a single scan. The projection's
// foreign key already proves the observation exists. Only the package
// reader needs to join it to obtain the acceptance timestamp.
const homebrewVersions = `
FROM device_homebrew_inventory_current_packages p
CROSS JOIN LATERAL (
    SELECT item->>'version' AS installed_version
    FROM jsonb_array_elements(CASE WHEN p.kind = 'formula' AND jsonb_typeof(p.facts->'installed') = 'array'
        THEN p.facts->'installed' ELSE '[]'::jsonb END) AS item
    UNION ALL
    SELECT p.facts->>'installedVersion' WHERE p.kind = 'cask'
) versions`

const observedHomebrewPackages = `
SELECT p.device_id, p.observation_id, p.kind, p.tap_key, p.token,
       versions.installed_version, observation.accepted_at` + homebrewVersions + `
JOIN homebrew_inventory_observations observation USING (device_id, observation_id)
WHERE versions.installed_version <> ''`

// Both observation paths use the same subjects, exact package coordinates and
// finding identity. Inputs are the assessments and findings from one refresh,
// either about to be inserted or read by the daily capture of the current fleet.
// Use open episode evidence from before that answer, not transitions the answer
// itself produced, when an installed package falls out of reviewed coverage.
// An unchanged agent report advances the receipt, not the package projection.
// The history observation timestamps the projection even when it became empty.
// Pair once in both directions. A missing installation matters only for
// mapped assessments. The final subject join excludes inactive endpoints.
const findingObservation = `, active_macs AS (
    SELECT e.id FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id)
    WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND d.platform = 'macos'
), mac_apps AS (
    SELECT enrolment_id, command_id, bundle_key, version_key, observed_at
    FROM advisory_current_mdm_apps WHERE platform = 'macos'
), mac_empty_lists AS (
    SELECT f.enrolment_id, f.observed_at
    FROM mdm_inventory_facts f JOIN active_macs m ON m.id = f.enrolment_id
    JOIN mdm_enrolment_queue q USING (enrolment_id, command_id)
    JOIN mdm_command_results r ON (r.queue_id, r.enrolment_id, r.command_id) = (q.id, q.enrolment_id, q.command_id)
    JOIN mdm_commands c ON c.id = f.command_id AND c.request_type = f.request_type
    WHERE f.request_type = 'InstalledApplicationList' AND f.path = 'InstalledApplicationList/_observedCount'
      AND f.value = '0'::jsonb AND q.state = 'acknowledged' AND r.status = 'Acknowledged'
), mac_lists AS (
    SELECT enrolment_id, max(observed_at) AS observed_at FROM (
        SELECT enrolment_id, observed_at FROM mac_apps
        UNION ALL SELECT enrolment_id, observed_at FROM mac_empty_lists
    ) lists GROUP BY enrolment_id
), subjects AS (
    SELECT e.id AS device_id, false AS mac, projection.accepted_at AS observed_at
    FROM managed_endpoints e LEFT JOIN device_homebrew_inventory_heads h ON h.device_id = e.id
    LEFT JOIN homebrew_inventory_observations projection
      ON (projection.device_id, projection.observation_id) = (h.device_id, h.history_observation_id)
    WHERE e.status = 'active'
    UNION ALL
    SELECT m.id, true, l.observed_at FROM active_macs m LEFT JOIN mac_lists l ON l.enrolment_id = m.id
), installed AS (
    SELECT p.device_id, p.observation_id, p.kind, p.tap_key, p.token, versions.installed_version` + homebrewVersions + `
    WHERE versions.installed_version <> ''
    UNION ALL
    SELECT enrolment_id, command_id, 'mdm-app', '', bundle_key, version_key FROM mac_apps
), paired AS (
    SELECT device_id, observation_id, kind, tap_key, token, installed_version,
           i.device_id IS NOT NULL AS present, a.assessment_state
    FROM installed i FULL JOIN assessments a USING (device_id, observation_id, kind, tap_key, token, installed_version)
), reported AS (
    SELECT DISTINCT f.device_id, f.kind, f.tap_key, f.token, f.advisory_id
    FROM findings f JOIN paired a USING (device_id, observation_id, kind, tap_key, token, installed_version)
    WHERE a.present AND a.assessment_state IN ('findings', 'provider-unavailable')
), last_change AS (
    SELECT DISTINCT ON (t.device_id, t.kind, t.tap_key, t.token, t.advisory_id)
        t.device_id, t.kind, t.tap_key, t.token, t.advisory_id, t.transition_kind
    FROM advisory_finding_transitions t CROSS JOIN cutoff
    WHERE t.refresh_id <> cutoff.refresh_id AND t.occurred_at <= cutoff.at
    ORDER BY t.device_id, t.kind, t.tap_key, t.token, t.advisory_id, t.transition_sequence DESC
), gaps AS (
    SELECT DISTINCT p.device_id, p.kind = 'mdm-app' AS mac FROM paired p
    WHERE (NOT p.present AND p.assessment_state <> 'unmapped')
       OR p.assessment_state IS NULL OR p.assessment_state IN ('provider-unavailable', 'disabled')
       OR (p.assessment_state = 'findings' AND NOT EXISTS (
           SELECT 1 FROM findings f
           WHERE (f.device_id, f.observation_id, f.kind, f.tap_key, f.token, f.installed_version) =
                 (p.device_id, p.observation_id, p.kind, p.tap_key, p.token, p.installed_version)))
       OR (p.present AND p.assessment_state = 'unmapped' AND EXISTS (
           SELECT 1 FROM last_change t
           WHERE (t.device_id, t.kind, t.tap_key, t.token) = (p.device_id, p.kind, p.tap_key, p.token)
             AND t.transition_kind = 'detected'
             AND NOT EXISTS (SELECT 1 FROM reported f WHERE (f.device_id, f.kind, f.tap_key, f.token, f.advisory_id) =
                                                             (t.device_id, t.kind, t.tap_key, t.token, t.advisory_id))))
), subject_evidence AS (
    SELECT s.device_id, s.mac, s.observed_at IS NOT NULL AND s.observed_at <= cutoff.at AS observed,
        s.observed_at IS NOT NULL AND s.observed_at <= cutoff.at AND g.device_id IS NULL AS assessed
    FROM subjects s CROSS JOIN cutoff LEFT JOIN gaps g USING (device_id, mac)
), totals AS (
    SELECT count(*) FILTER (WHERE NOT mac) AS agent_subjects,
        count(*) FILTER (WHERE NOT mac AND observed) AS agent_observed,
        count(*) FILTER (WHERE NOT mac AND assessed) AS agent_assessed,
        count(*) FILTER (WHERE mac) AS mac_subjects,
        count(*) FILTER (WHERE mac AND observed) AS mac_observed,
        count(*) FILTER (WHERE mac AND assessed) AS mac_assessed
    FROM subject_evidence
), sample AS (
    SELECT totals.*, counts.agent_reported, counts.mac_reported FROM totals CROSS JOIN (
        SELECT count(*) FILTER (WHERE NOT s.mac) AS agent_reported, count(*) FILTER (WHERE s.mac) AS mac_reported
        FROM reported r JOIN subject_evidence s ON s.device_id = r.device_id AND s.mac = (r.kind = 'mdm-app')
        WHERE s.observed
    ) counts
)`

func insertRefreshObservation(ctx context.Context, tx pgx.Tx, refreshID uuid.UUID, provider string, state ProviderState, inventoryAsOf *time.Time, completedAt *time.Time, a *assessmentBatch, f *findingBatch) ([]uuid.UUID, error) {
	var inventoryTime *time.Time
	if !inventoryAsOf.IsZero() {
		inventoryTime = inventoryAsOf
	}
	var emptyLists []uuid.UUID
	err := tx.QueryRow(ctx, `WITH cutoff AS MATERIALIZED (SELECT statement_timestamp() AS at, $1::uuid AS refresh_id),
assessments AS (
    SELECT * FROM unnest($5::uuid[], $6::uuid[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[])
        AS a(device_id, observation_id, kind, tap_key, token, installed_version, assessment_state)
), findings AS (
    SELECT * FROM unnest($12::uuid[], $13::uuid[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[])
        AS f(device_id, observation_id, kind, tap_key, token, installed_version, advisory_id)
)`+findingObservation+`, inserted AS (
    INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at, transition_retention_protected,
        agent_subjects, agent_observed, agent_assessed, agent_reported, agent_complete,
        mac_subjects, mac_observed, mac_assessed, mac_reported, mac_complete)
    SELECT $1, $2, $3, COALESCE($4::timestamptz, at), at, at, $3 = 'available',
        agent_subjects, agent_observed, agent_assessed, agent_reported, $3 = 'available' AND agent_assessed = agent_subjects,
        mac_subjects, mac_observed, mac_assessed, mac_reported, $3 = 'available' AND mac_assessed = mac_subjects
    FROM sample CROSS JOIN cutoff
    RETURNING inventory_as_of, completed_at
)
SELECT inventory_as_of, completed_at, ARRAY(SELECT enrolment_id FROM mac_empty_lists) FROM inserted`,
		refreshID, provider, state, inventoryTime,
		a.deviceIDs, a.observationIDs, a.kinds, a.taps, a.tokens, a.versions, a.states,
		f.deviceIDs, f.observationIDs, f.kinds, f.taps, f.tokens, f.versions, f.advisoryIDs).Scan(inventoryAsOf, completedAt, &emptyLists)
	return emptyLists, err
}

// DailyFindingEvidence separates an unknown total from a reported count. Both
// counts are absent when the capture observed no usable evidence.
type DailyFindingEvidence struct {
	Count         *int64
	ReportedCount *int64
	Completeness  string
}

// ObserveDailyFindings projects one same-day refresh onto the fleet at capture.
// It uses only assessments that match current inventory already observed at that
// refresh. A nil observation means no refresh has completed on this UTC day.
func ObserveDailyFindings(ctx context.Context, tx pgx.Tx, day, now time.Time) (*DailyFindingEvidence, error) {
	var result DailyFindingEvidence
	err := tx.QueryRow(ctx, `WITH latest AS (
    SELECT id, completed_at, provider_state FROM advisory_refreshes WHERE completed_at BETWEEN $1 AND $2
    ORDER BY completed_at DESC, id DESC LIMIT 1
), cutoff AS (SELECT completed_at AS at, id AS refresh_id FROM latest), assessments AS (
    SELECT a.* FROM advisory_package_assessments a JOIN latest ON latest.id = a.refresh_id
), findings AS (
    SELECT f.* FROM advisory_findings f JOIN latest ON latest.id = f.refresh_id
)`+findingObservation+`
SELECT CASE WHEN level = 'complete' THEN reported END,
       CASE WHEN level <> 'missing' THEN reported END, level
FROM (
    SELECT agent_reported + mac_reported AS reported,
        CASE WHEN provider_state <> 'available' THEN 'missing'
             WHEN agent_assessed = agent_subjects AND mac_assessed = mac_subjects THEN 'complete'
             WHEN agent_observed + mac_observed > 0 THEN 'partial'
             ELSE 'missing' END AS level
    FROM sample CROSS JOIN latest
) answer`, day, now).Scan(&result.Count, &result.ReportedCount, &result.Completeness)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &result, nil
}
