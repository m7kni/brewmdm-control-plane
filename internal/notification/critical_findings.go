package notification

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CriticalFindingCountsAt counts new and previously open critical findings in
// the refresh transaction, using the event time for risk acceptances. One
// finding is one device, package and advisory, regardless of the number of
// installed versions. Save both counts with the event: MDM enrolment eligibility
// here is current and cannot be reconstructed for delayed delivery.
func CriticalFindingCountsAt(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, refreshID uuid.UUID, at time.Time) (newCount, openBeforeCount int64, err error) {
	err = db.QueryRow(ctx, criticalFindingCounts+`
		SELECT count(*) FILTER (WHERE newly_critical),count(*) FILTER (WHERE NOT newly_critical)
		FROM open_critical f
		WHERE NOT advisory_risk_accepted(f.device_id,f.kind,f.tap_key,f.token,f.advisory_id,$2)
		  AND CASE WHEN f.kind='mdm-app' THEN EXISTS (
			SELECT 1 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
			WHERE e.id=f.device_id AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
			  AND d.platform IN ('macos','ios')
		  ) ELSE EXISTS (
			SELECT 1 FROM managed_endpoints d WHERE d.id=f.device_id AND (d.status='active' OR d.revoked_at>$2)
		  ) END`, refreshID, at).Scan(&newCount, &openBeforeCount)
	return newCount, openBeforeCount, err
}

// MDM eligibility matches the enrolment and platform gates of
// advisory_current_mdm_apps, not the presence of a current app row.
// Current positives are evidence even when the provider's answer is incomplete.
// In their absence, an open transition keeps the last positive grade until a
// resolution. If those finding rows have aged out, use the stored detection
// grade. An unprotected previous refresh can have positives without transitions
// (for example during a mixed provider failure). Use those to avoid treating the
// same positive as new on the next refresh, not as proof of a retained episode.
const criticalFindingCounts = `WITH target AS (
	SELECT id, completed_at FROM advisory_refreshes WHERE id=$1
), reported AS (
	SELECT device_id,kind,tap_key,token,advisory_id,bool_or(upper(severity)='CRITICAL') AS critical
	FROM advisory_findings WHERE refresh_id=$1
	GROUP BY device_id,kind,tap_key,token,advisory_id
), previous_refresh AS (
	SELECT r.id,r.transition_retention_protected
	FROM advisory_refreshes r CROSS JOIN target
	WHERE (r.completed_at,r.id)<(target.completed_at,target.id)
	ORDER BY r.completed_at DESC,r.id DESC LIMIT 1
), prior_transition AS (
	SELECT DISTINCT ON (t.device_id,t.kind,t.tap_key,t.token,t.advisory_id)
		t.device_id,t.kind,t.tap_key,t.token,t.advisory_id,t.transition_kind,t.severity,r.completed_at AS transition_at,r.id AS transition_refresh
	FROM advisory_finding_transitions t JOIN advisory_refreshes r ON r.id=t.refresh_id CROSS JOIN target
	WHERE t.occurred_at<=$2 AND (r.completed_at,r.id)<(target.completed_at,target.id)
	ORDER BY t.device_id,t.kind,t.tap_key,t.token,t.advisory_id,t.transition_sequence DESC
), prior_critical AS (
	SELECT t.device_id,t.kind,t.tap_key,t.token,t.advisory_id,true AS tracked
	FROM prior_transition t CROSS JOIN target
	LEFT JOIN LATERAL (
		SELECT bool_or(upper(f.severity)='CRITICAL') AS critical
		FROM advisory_findings f JOIN advisory_refreshes r ON r.id=f.refresh_id
		WHERE (f.device_id,f.kind,f.tap_key,f.token,f.advisory_id)=(t.device_id,t.kind,t.tap_key,t.token,t.advisory_id)
		  AND (r.completed_at,r.id)>=(t.transition_at,t.transition_refresh)
		  AND (r.completed_at,r.id)<(target.completed_at,target.id)
		GROUP BY r.completed_at,r.id ORDER BY r.completed_at DESC,r.id DESC LIMIT 1
	) last_positive ON true
	WHERE t.transition_kind='detected' AND COALESCE(last_positive.critical,upper(t.severity)='CRITICAL')
	UNION ALL
	SELECT DISTINCT f.device_id,f.kind,f.tap_key,f.token,f.advisory_id,false
	FROM advisory_findings f JOIN previous_refresh p ON p.id=f.refresh_id AND NOT p.transition_retention_protected
	WHERE upper(f.severity)='CRITICAL' AND NOT EXISTS (
		SELECT 1 FROM prior_transition t
		WHERE (t.device_id,t.kind,t.tap_key,t.token,t.advisory_id)=(f.device_id,f.kind,f.tap_key,f.token,f.advisory_id)
		  AND (t.transition_kind='detected' OR t.transition_refresh=p.id)
	)
), open_critical AS (
	SELECT device_id,kind,tap_key,token,advisory_id,prior_critical.tracked IS NULL AS newly_critical
	FROM reported FULL JOIN prior_critical USING (device_id,kind,tap_key,token,advisory_id)
	WHERE reported.critical OR (reported.critical IS NULL AND prior_critical.tracked AND NOT EXISTS (
		SELECT 1 FROM advisory_finding_transitions t WHERE t.refresh_id=$1 AND t.transition_kind='resolved'
		  AND (t.device_id,t.kind,t.tap_key,t.token,t.advisory_id)=(prior_critical.device_id,prior_critical.kind,prior_critical.tap_key,prior_critical.token,prior_critical.advisory_id)
	))
)`
