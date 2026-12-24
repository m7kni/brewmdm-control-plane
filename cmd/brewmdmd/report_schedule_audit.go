package main

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
)

func reportScheduleAudit(appender audit.Appender) report.ScheduleChangeRecorder {
	return func(ctx context.Context, tx pgx.Tx, change report.ScheduleChange) error {
		types := make([]string, 0, len(change.Types))
		for _, kind := range change.Types {
			types = append(types, string(kind))
		}
		entry, err := audit.NewReportScheduleChanged(change.ActorUserID, change.ScheduleID, change.Action,
			change.OccurredAt, types, change.Added, change.Removed)
		if err != nil {
			return err
		}
		// Keep the request context so the appender links an admitted agent use.
		return appender.Append(ctx, tx, entry)
	}
}
