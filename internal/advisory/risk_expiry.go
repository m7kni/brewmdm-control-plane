package advisory

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const riskExpiryInterval = time.Minute

// RunRiskExpiry checks retained evidence, without refreshing providers. The
// expiry instant itself governs reads and posture, even between worker ticks.
func (service *Service) RunRiskExpiry(ctx context.Context) {
	ticker := time.NewTicker(riskExpiryInterval)
	defer ticker.Stop()
	for {
		tickCtx, cancel := context.WithTimeout(ctx, riskExpiryInterval)
		err := service.publishRiskExpiries(tickCtx, time.Time{})
		cancel()
		if err != nil && ctx.Err() == nil {
			obs.Logger(ctx).WarnContext(ctx, "vulnerability risk expiry check failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (service *Service) publishRiskExpiries(ctx context.Context, at time.Time) error {
	if service == nil || service.pool == nil || service.publisher == nil {
		return ErrUnavailable
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if at.IsZero() {
			var err error
			at, err = store.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
		}
		// Save expiry and its notification in the same transaction. A retry or
		// another replica must not publish the same grant twice. A finding still
		// covered by another live grant has not returned to active. Enrolments
		// record no disable timestamp, so MDM app findings require an active
		// device-channel enrolment just as advisory_current_mdm_apps does.
		rows, err := tx.Query(ctx, `WITH due AS MATERIALIZED (
			SELECT * FROM advisory_risk_acceptances
			WHERE NOT expiry_processed AND expires_at <= $1
			ORDER BY expires_at, id LIMIT 100 FOR UPDATE SKIP LOCKED
		), checked AS (
			SELECT due.id, EXISTS (
				SELECT 1 FROM (
					SELECT DISTINCT ON (device_id, kind, tap_key, token) device_id, kind, tap_key, token, transition_kind
					FROM advisory_finding_transitions
					WHERE advisory_id = due.advisory_id AND occurred_at <= due.expires_at
					ORDER BY device_id, kind, tap_key, token, transition_sequence DESC
				) finding LEFT JOIN managed_endpoints endpoint
					ON finding.kind <> 'mdm-app' AND endpoint.id = finding.device_id
				WHERE finding.transition_kind = 'detected'
				AND ((finding.kind <> 'mdm-app' AND (endpoint.status = 'active' OR endpoint.revoked_at > due.expires_at))
					OR (finding.kind = 'mdm-app' AND EXISTS (
						SELECT 1 FROM mdm_enrolments enrolment
						WHERE enrolment.id = finding.device_id
							AND enrolment.enabled
							AND NOT enrolment.checked_out
							AND enrolment.user_channel_id IS NULL)))
				AND advisory_risk_scope_matches(due.package_kind, due.package_identity, due.group_id,
					finding.device_id, finding.kind, finding.tap_key, finding.token, due.expires_at)
				AND NOT advisory_risk_accepted(finding.device_id, finding.kind, finding.tap_key, finding.token,
					due.advisory_id, due.expires_at)
			) AS notify FROM due
		) UPDATE advisory_risk_acceptances grant_row SET expiry_processed = true, expiry_notified = checked.notify
		FROM checked WHERE grant_row.id = checked.id RETURNING grant_row.id, grant_row.expiry_notified`, at)
		if err != nil {
			return err
		}
		var notify []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			var announced bool
			if err := rows.Scan(&id, &announced); err != nil {
				rows.Close()
				return err
			}
			if announced {
				notify = append(notify, id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range notify {
			if err := service.publisher.PublishInTx(ctx, tx, notification.VulnerabilityRiskExpired, id.String()); err != nil {
				return err
			}
		}
		return nil
	})
}
