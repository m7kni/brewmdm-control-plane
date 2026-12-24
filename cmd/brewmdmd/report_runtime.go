package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type reportEmailAvailability struct{ enabled bool }

func (availability reportEmailAvailability) ReportEmailAvailability(context.Context) (bool, string) {
	if availability.enabled {
		return true, ""
	}
	return false, "No outbound email connection is active. Configure one in Settings > Features and restart the server."
}

func databaseReportTime(pool *pgxpool.Pool) func(*http.Request) (time.Time, error) {
	return func(request *http.Request) (time.Time, error) {
		if pool == nil || request == nil {
			return time.Time{}, errors.New("report time authority is unavailable")
		}
		return databaseTime(request.Context(), pool)
	}
}

func databaseTime(ctx context.Context, pool *pgxpool.Pool) (time.Time, error) {
	if ctx == nil || pool == nil {
		return time.Time{}, errors.New("report time authority is unavailable")
	}
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, errors.New("report time authority is unavailable")
	}
	return now.UTC(), nil
}
