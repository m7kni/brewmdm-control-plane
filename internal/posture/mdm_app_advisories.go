package posture

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type installedSoftwareFacts struct {
	agent          *AgentFacts
	overdueMDMAsOf time.Time
}

func (facts installedSoftwareFacts) observe(policy Policy, now time.Time, bounds HomebrewBounds, subject *Subject) {
	observeHomebrew(policy, facts.agent, now, bounds, subject)
	at := facts.overdueMDMAsOf
	// Partial MDM coverage can establish a failing finding but never a pass.
	// Stale app evidence does not override current Homebrew evidence.
	if at.IsZero() || at.After(now) || at.Add(bounds.AdvisoryMaxAge).Before(now) {
		return
	}
	subject.Observations = slices.DeleteFunc(subject.Observations, func(o Observation) bool {
		return o.Fact == FactNoOverdueCriticalVulnerability
	})
	expiry := at.Add(bounds.AdvisoryMaxAge)
	subject.Observations = append(subject.Observations, Observation{
		Fact: FactNoOverdueCriticalVulnerability, Source: SourceAdvisoryFindings,
		ObservedAt: at, ExpiresAt: &expiry, Valid: true,
	})
}

func readOverdueMDMAppEvidence(ctx context.Context, tx pgx.Tx, ids []uuid.UUID, overdueBefore, now time.Time) (map[uuid.UUID]time.Time, error) {
	rows, err := tx.Query(ctx, `WITH latest AS (
		SELECT id,completed_at FROM advisory_refreshes ORDER BY completed_at DESC,id DESC LIMIT 1
	)
	SELECT i.enrolment_id, max(least(i.observed_at,latest.completed_at))
	FROM latest
	JOIN advisory_findings f ON f.refresh_id=latest.id AND f.kind='mdm-app' AND upper(f.severity)='CRITICAL'
	JOIN advisory_current_mdm_apps i ON (i.enrolment_id,i.command_id,i.bundle_key,i.version_key)=(f.device_id,f.observation_id,f.token,f.installed_version)
	LEFT JOIN LATERAL (
		SELECT transition_kind,occurred_at FROM advisory_finding_transitions t
		WHERE (t.device_id,t.kind,t.tap_key,t.token,t.advisory_id)=(f.device_id,f.kind,f.tap_key,f.token,f.advisory_id)
		ORDER BY transition_sequence DESC LIMIT 1
	) opened ON true
	WHERE i.enrolment_id=ANY($1::uuid[]) AND (opened.transition_kind IS DISTINCT FROM 'detected' OR opened.occurred_at < $2)
	AND NOT advisory_risk_accepted(f.device_id,f.kind,f.tap_key,f.token,f.advisory_id,$3)
	GROUP BY i.enrolment_id`, ids, overdueBefore, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]time.Time{}
	for rows.Next() {
		var id uuid.UUID
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at.UTC()
	}
	return out, rows.Err()
}
