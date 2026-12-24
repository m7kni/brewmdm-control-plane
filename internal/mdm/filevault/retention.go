package filevault

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// ShredAfterEraseAcknowledgement is called only for an authenticated,
// in-flight, acknowledged EraseDevice result in that result's transaction.
func ShredAfterEraseAcknowledgement(ctx context.Context, tx pgx.Tx, device string, now time.Time) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+device); err != nil {
		return err
	}
	return shredAllPRKs(ctx, tx, device, "erase_acknowledged", now)
}

func shredAllPRKs(ctx context.Context, tx pgx.Tx, device, reason string, now time.Time) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_status WHERE device_channel_id=$1 FOR UPDATE)`, device).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_filevault_status SET current_escrow_id=NULL,first_revealed_at=NULL,state='escrow_unusable',updated_at=$2 WHERE device_channel_id=$1`, device, now); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `DELETE FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 RETURNING prk_generation`, device)
	if err != nil {
		return err
	}
	var generations []int64
	for rows.Next() {
		var n int64
		err = rows.Scan(&n)
		if err != nil {
			break
		}
		generations = append(generations, n)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	for _, n := range generations {
		_, err = tx.Exec(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.prk-shredded',$1,$2,$3::jsonb)`, fileVaultDeviceSubject(device), now, fmt.Sprintf(`{"schemaVersion":1,"prkGeneration":%d,"reason":%q}`, n, reason))
		if err != nil {
			return err
		}
	}
	return nil
}

// SweepRetiredPRKs never consults the FileVault feature switch. It marks
// unenrolment when first observed, then enforces the 90-day clock.
//
// Lock order, per device, and the rule that decides it: the device-channel
// lifecycle lock (mdmboundary.LockDeviceChannel) is taken first, the custody
// lock "filevault-prk:<channel>" second, row locks last. Every writer that
// takes both (check-in TokenUpdate re-activation, then command-result
// ingestion, rotation and resolution) already takes the channel lock before the
// custody lock, so one global order means the sweep cannot deadlock with them.
// The channel lock is what makes the active check below trustworthy: a
// re-activating TokenUpdate holds it until its enrolment row commits, so the
// sweep either runs wholly before the Mac returns or waits and then sees it
// enabled. The custody lock alone does not serialise with re-activation. The
// active check is re-read after both locks, never carried over from the
// candidate query. This never retires an epoch automatically: a returning Mac
// keeps its keys.
func SweepRetiredPRKs(ctx context.Context, pool *pgxpool.Pool, now time.Time, limit int) (int, error) {
	if limit <= 0 || limit > 256 {
		return 0, fmt.Errorf("invalid FileVault sweep bound")
	}
	rows, err := pool.Query(ctx, `SELECT s.device_channel_id FROM mdm_filevault_status s WHERE ((s.retained_after_unenrolment_since IS NULL OR (s.retained_after_unenrolment_since <= $2::timestamptz - interval '2160 hours' AND EXISTS(SELECT 1 FROM mdm_filevault_prk_escrow p WHERE p.device_channel_id=s.device_channel_id))) AND NOT EXISTS(SELECT 1 FROM mdm_enrolments e WHERE e.device_channel_id=s.device_channel_id AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL)) OR (s.retained_after_unenrolment_since IS NOT NULL AND EXISTS(SELECT 1 FROM mdm_enrolments e WHERE e.device_channel_id=s.device_channel_id AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL)) ORDER BY s.device_channel_id LIMIT $1`, limit, now)
	if err != nil {
		return 0, err
	}
	var devices []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		devices = append(devices, id)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return 0, err
	}
	total := 0
	var deferred error
	for _, device := range devices {
		shredded := 0
		tx, beginErr := pool.Begin(ctx)
		if beginErr != nil {
			return total, beginErr
		}
		err = mdmboundary.LockDeviceChannel(ctx, tx, device)
		if err == nil {
			_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+device)
		}
		if err == nil {
			var retained *time.Time
			err = tx.QueryRow(ctx, `SELECT retained_after_unenrolment_since FROM mdm_filevault_status WHERE device_channel_id=$1 FOR UPDATE`, device).Scan(&retained)
			if err == nil {
				var active bool
				err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled AND NOT checked_out AND user_channel_id IS NULL)`, device).Scan(&active)
				if err == nil && active && retained != nil {
					_, err = tx.Exec(ctx, `UPDATE mdm_filevault_status SET retained_after_unenrolment_since=NULL WHERE device_channel_id=$1`, device)
				}
				if err == nil && !active && retained == nil {
					_, err = tx.Exec(ctx, `UPDATE mdm_filevault_status SET retained_after_unenrolment_since=$2 WHERE device_channel_id=$1`, device, now)
				}
				if err == nil && !active && retained != nil && !now.Before(retained.Add(90*24*time.Hour)) {
					var before int
					err = tx.QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, device).Scan(&before)
					if err == nil {
						err = shredAllPRKs(ctx, tx, device, "retention_expired", now)
						if err == nil {
							shredded = before
						}
					}
				}
			}
		}
		if err == nil {
			err = tx.Commit(ctx)
		} else {
			_ = tx.Rollback(ctx)
		}
		if err != nil {
			if ctx.Err() != nil {
				return total, ctx.Err()
			}
			deferred = mdmboundary.ErrTargetDeferred
			continue
		}
		total += shredded
	}
	return total, deferred
}
