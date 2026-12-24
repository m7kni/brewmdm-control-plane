package main

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// unreadableSettings is a store whose database never answers: every read is
// an error, never a stored value or the default.
func unreadableSettings(t *testing.T) *runtimesettings.Store {
	t.Helper()
	config, err := pgxpool.ParseConfig("postgres://unreadable@127.0.0.1:1/brewmdm?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return runtimesettings.NewStore(pool, runtimesettings.Shipped)
}

// A settings read that fails must never loosen what an Owner stored: the
// release holds, retention is the shortest the schema allows, and the ADE
// floor reports unavailable so enrolment refuses and the device retries.
func TestRuntimeSettingReadErrorsFailClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	settings := unreadableSettings(t)
	if adeAutomaticReleaseSource(settings)(ctx) {
		t.Error("automatic release released on a settings read error")
	}
	if adeAutomaticReleaseTxSource(settings)(ctx, nil) {
		t.Error("automatic release (transaction form) released on a settings read error")
	}
	if got := locationRetentionSource(settings)(ctx); got != time.Hour {
		t.Errorf("location retention on a read error = %s, want the one-hour minimum", got)
	}
	if got := locationRetentionTxSource(settings)(ctx, nil); got != time.Hour {
		t.Errorf("location retention (transaction form) on a read error = %s, want the one-hour minimum", got)
	}
	if got := certificateListCadenceSource(settings)(ctx); got != 24*time.Hour {
		t.Errorf("certificate list cadence on a read error = %s, want the shipped day", got)
	}
	if got := installedApplicationsCadenceSource(settings)(ctx); got != 24*time.Hour {
		t.Errorf("installed apps cadence on a read error = %s, want the shipped day", got)
	}
	if got := securityInfoCadenceSource(settings)(ctx); got != 24*time.Hour {
		t.Errorf("security info cadence on a read error = %s, want the shipped day", got)
	}
	if got := adeMinimumSource(settings)(ctx); got != "" {
		t.Errorf("ADE minimum on a read error = %q, want the empty unavailable value", got)
	}
}
