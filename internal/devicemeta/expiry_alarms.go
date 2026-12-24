package devicemeta

import (
	"context"
	"math"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// PurchasingExpirySweeper records upcoming device warranty and lease ending
// notification events once per device, kind and end date within the Owner's
// configured look-ahead window.
type PurchasingExpirySweeper struct {
	pool     *pgxpool.Pool
	settings runtimesettings.Source
}

// NewPurchasingExpirySweeper builds a purchasing expiry notification sweeper.
func NewPurchasingExpirySweeper(pool *pgxpool.Pool, settings runtimesettings.Source) *PurchasingExpirySweeper {
	return &PurchasingExpirySweeper{pool: pool, settings: settings}
}

// Run records notification events for active devices whose warranty or lease
// ends within the configured day window (inclusive of today in UTC) and have
// not yet recorded an alarm for that device, kind and end date.
func (sweeper *PurchasingExpirySweeper) Run(ctx context.Context) (int, error) {
	if sweeper == nil || sweeper.pool == nil || sweeper.settings == nil {
		return 0, ErrUnavailable
	}
	days, err := runtimesettings.PurchasingExpiryAlarmDays.Get(ctx, sweeper.settings)
	if err != nil || days < 1 || days > math.MaxInt32 {
		return 0, ErrUnavailable
	}
	windowDays := int32(days)
	recorded := 0
	err = storepkg.WithTx(ctx, sweeper.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		rows, err := tx.Query(ctx, `WITH upcoming AS (
    SELECT details.device_id, 'warranty'::text AS kind, details.warranty_end AS ends_on
    FROM device_details AS details
    JOIN managed_endpoints AS endpoint ON endpoint.id = details.device_id
    WHERE endpoint.status = 'active'
      AND details.warranty_end IS NOT NULL
      AND details.warranty_end - (clock_timestamp() AT TIME ZONE 'UTC')::date BETWEEN 0 AND $1::int
    UNION ALL
    SELECT details.device_id, 'lease'::text AS kind, details.lease_end AS ends_on
    FROM device_details AS details
    JOIN managed_endpoints AS endpoint ON endpoint.id = details.device_id
    WHERE endpoint.status = 'active'
      AND details.lease_end IS NOT NULL
      AND details.lease_end - (clock_timestamp() AT TIME ZONE 'UTC')::date BETWEEN 0 AND $1::int
)
INSERT INTO device_purchasing_expiry_alarms (device_id, kind, ends_on, recorded_at)
SELECT upcoming.device_id, upcoming.kind, upcoming.ends_on, $2
FROM upcoming
ORDER BY upcoming.device_id, upcoming.kind, upcoming.ends_on
ON CONFLICT (device_id, kind, ends_on) DO NOTHING
RETURNING device_id::text, kind`, windowDays, now)
		if err != nil {
			return ErrUnavailable
		}
		type alarmRow struct {
			DeviceID string
			Kind     string
		}
		alarms, err := pgx.CollectRows(rows, pgx.RowToStructByPos[alarmRow])
		if err != nil {
			return ErrUnavailable
		}
		for _, alarm := range alarms {
			var eventType notification.EventType
			switch alarm.Kind {
			case "warranty":
				eventType = notification.DeviceWarrantyEnding
			case "lease":
				eventType = notification.DeviceLeaseEnding
			default:
				return ErrUnavailable
			}
			if err := notification.RecordSubjectInTx(ctx, tx, eventType, uuid.NewString(), &notification.Ref{
				Kind: notification.SubjectDevice,
				ID:   alarm.DeviceID,
			}, nil); err != nil {
				return err
			}
		}
		recorded = len(alarms)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return recorded, nil
}
