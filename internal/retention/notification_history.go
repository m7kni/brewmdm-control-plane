package retention

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
)

// deleteNotificationHistory spends only the audit-events run's remaining
// batch, using its already-bound cutoff. Delete receipts before their sources.
func deleteNotificationHistory(ctx context.Context, queries *retentiondb.Queries, cutoff pgtype.Timestamptz, remaining int32) (int64, error) {
	var deleted int64
	for _, step := range []func(int32) (int64, error){
		func(limit int32) (int64, error) {
			return queries.DeleteExpiredNotificationDeliveries(ctx, retentiondb.DeleteExpiredNotificationDeliveriesParams{CutoffAt: cutoff, BatchSize: limit})
		},
		func(limit int32) (int64, error) {
			return queries.DeleteExpiredNotificationIntents(ctx, retentiondb.DeleteExpiredNotificationIntentsParams{CutoffAt: cutoff, BatchSize: limit})
		},
		func(limit int32) (int64, error) {
			return queries.DeleteExpiredNotificationRateDrops(ctx, retentiondb.DeleteExpiredNotificationRateDropsParams{CutoffAt: cutoff, BatchSize: limit})
		},
		func(limit int32) (int64, error) {
			return queries.DeleteExpiredNotificationRateWindows(ctx, retentiondb.DeleteExpiredNotificationRateWindowsParams{CutoffAt: cutoff, BatchSize: limit})
		},
		func(limit int32) (int64, error) {
			return queries.DeleteExpiredNotificationPausedDrops(ctx, retentiondb.DeleteExpiredNotificationPausedDropsParams{CutoffAt: cutoff, BatchSize: limit})
		},
		func(limit int32) (int64, error) {
			return queries.DeleteExpiredNotificationEventRecords(ctx, retentiondb.DeleteExpiredNotificationEventRecordsParams{CutoffAt: cutoff, BatchSize: limit})
		},
	} {
		if remaining <= 0 {
			break
		}
		count, err := step(remaining)
		if err != nil || count < 0 || count > int64(remaining) {
			return 0, fmt.Errorf("delete expired notification history: %w", ErrUnavailable)
		}
		deleted += count
		remaining -= int32(count) // #nosec G115 -- count is non-negative and no greater than the remaining int32 batch.
	}
	return deleted, nil
}
