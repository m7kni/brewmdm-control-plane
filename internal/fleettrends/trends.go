// Package fleettrends reads the bounded, value-only daily fleet observations.
package fleettrends

import (
	"context"
	_ "embed"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

//go:embed fleet-trends-limits.v1.json
var limitsSource []byte

var historyDays = func() int {
	var limits struct {
		HistoryDays int `json:"historyDays"`
	}
	if err := json.Unmarshal(limitsSource, &limits); err != nil || limits.HistoryDays < 1 {
		panic("invalid fleet trend history bound")
	}
	return limits.HistoryDays
}()

// Observation holds one daily answer. A nil Count means the total is unknown,
// not zero. Coverage fields apply only to new advisory observations.
type Observation struct {
	Day           string    `json:"day"`
	Metric        string    `json:"metric"`
	Dimension     string    `json:"dimension"`
	Count         *int64    `json:"count"`
	ObservedAt    time.Time `json:"observedAt"`
	Completeness  *string   `json:"completeness,omitempty"`
	ReportedCount *int64    `json:"reportedCount,omitempty"`
}

// History includes the UTC calendar anchor even when no rows have been recorded.
type History struct {
	AsOf  string        `json:"asOf"`
	Items []Observation `json:"items"`
}

// ReadOptional attaches only the caller's authorised metrics. A history failure
// rolls back to a savepoint so it cannot invalidate the current projection.
// A nil result differs from a successful read with no daily observations.
func ReadOptional(ctx context.Context, tx pgx.Tx, metrics ...string) *History {
	result := History{Items: []Observation{}}
	err := pgx.BeginFunc(ctx, tx, func(read pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, read)
		if err != nil {
			return err
		}
		result.AsOf = now.UTC().Format(time.DateOnly)
		rows, err := read.Query(ctx, `SELECT to_char(day, 'YYYY-MM-DD'), metric, dimension, count, observed_at, completeness, reported_count
FROM daily_fleet_trends
WHERE day BETWEEN ($1::timestamptz AT TIME ZONE 'UTC')::date AND ($2::timestamptz AT TIME ZONE 'UTC')::date
  AND metric = ANY($3::text[])
ORDER BY day, metric, dimension`, now.UTC().AddDate(0, 0, 1-historyDays), now, metrics)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item Observation
			if err := rows.Scan(&item.Day, &item.Metric, &item.Dimension, &item.Count, &item.ObservedAt, &item.Completeness, &item.ReportedCount); err != nil {
				return err
			}
			item.ObservedAt = item.ObservedAt.UTC()
			result.Items = append(result.Items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil
	}
	return &result
}
