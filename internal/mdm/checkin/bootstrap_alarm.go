package checkin

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// BootstrapTokenGrace gives a secure-token user a bounded opportunity to log
// in and escrow after the server has observed a capable Mac. It is measured
// from the first continuous capable-and-missing observation, never the latest
// SecurityInfo response.
const BootstrapTokenGrace = 24 * time.Hour

// SweepBootstrapTokenAlarms maintains the durable watch and deduplicated
// alarm. It has no device-side effect and retains no token material. Every
// new durable alarm gets a closed audit source and existing notification
// bridge wake in the same transaction.
func SweepBootstrapTokenAlarms(ctx context.Context, pool *pgxpool.Pool, grace time.Duration) (int64, error) {
	if pool == nil || grace <= 0 {
		return 0, errors.New("bootstrap-token alarm dependencies are unavailable")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, `
WITH eligible AS (
    SELECT enrolment.id, MIN(fact.observed_at) AS missing_since
    FROM mdm_enrolments AS enrolment
    JOIN mdm_inventory_facts AS fact ON fact.enrolment_id = enrolment.id
    WHERE enrolment.enabled
      AND NOT enrolment.checked_out
      AND fact.path = 'SecurityInfo/SecurityInfo/BootstrapTokenRequiredForSoftwareUpdate'
      AND fact.value = 'true'::jsonb
      AND NOT EXISTS (
          SELECT 1 FROM mdm_device_escrow AS escrow
          WHERE escrow.device_channel_id = enrolment.device_channel_id AND escrow.token_kind = 'bootstrap'
      )
    GROUP BY enrolment.id
), watched AS (
    INSERT INTO mdm_bootstrap_token_watches (enrolment_id, missing_since)
    SELECT id, missing_since FROM eligible
    ON CONFLICT (enrolment_id) DO NOTHING
), cleared_alarms AS (
    DELETE FROM mdm_bootstrap_token_alarms AS alarm
    WHERE NOT EXISTS (SELECT 1 FROM eligible WHERE eligible.id = alarm.enrolment_id)
), cleared_watches AS (
    DELETE FROM mdm_bootstrap_token_watches AS watch
    WHERE NOT EXISTS (SELECT 1 FROM eligible WHERE eligible.id = watch.enrolment_id)
)
INSERT INTO mdm_bootstrap_token_alarms (enrolment_id, missing_since)
SELECT watch.enrolment_id, watch.missing_since
FROM mdm_bootstrap_token_watches AS watch
JOIN eligible ON eligible.id = watch.enrolment_id
WHERE watch.missing_since <= $1::timestamptz - ($2::bigint * interval '1 second')
ON CONFLICT (enrolment_id) DO NOTHING
RETURNING enrolment_id::text, missing_since`, now, int64(grace/time.Second))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type createdAlarm struct {
		enrolmentID  string
		missingSince time.Time
	}
	var alarms []createdAlarm
	for rows.Next() {
		var alarm createdAlarm
		if err := rows.Scan(&alarm.enrolmentID, &alarm.missingSince); err != nil {
			return 0, err
		}
		alarms = append(alarms, alarm)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	appender := audit.NewPostgresAppender()
	for _, alarm := range alarms {
		entry, err := audit.NewMDMBootstrapTokenMissing(audit.Server(), alarm.enrolmentID, alarm.missingSince.UTC(), now.UTC())
		if err != nil {
			return 0, err
		}
		if err := appender.Append(ctx, tx, entry); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return int64(len(alarms)), nil
}
