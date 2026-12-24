package checkin

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// The application role holds no DELETE privilege on the retirement tombstone
// table: only the definer function the reinstating Authenticate calls may
// remove a tombstone, and only one whose reinstatement is already recorded.
func TestApplicationRoleCannotDeleteARetirementTombstoneDirectly(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, _, id := activeADEBridge(ctx, t)
	retirement := adeRetirementService(t, graph)
	if _, err := retirement.Retire(ctx, adeOwnerRetirement(ctx, t, graph, id)); err != nil {
		t.Fatalf("Owner retirement of the active ADE enrolment: %v", err)
	}
	_, err := graph.f.h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_retired_device_channels WHERE device_channel_id=$1`, graph.f.channel)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("application role DELETE of a retirement tombstone: err=%v, want SQLSTATE 42501", err)
	}
	var tombstones int
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_retired_device_channels WHERE device_channel_id=$1`, graph.f.channel).Scan(&tombstones); err != nil || tombstones != 1 {
		t.Fatalf("retirement tombstone rows=%d err=%v, want the one retirement kept", tombstones, err)
	}
}
