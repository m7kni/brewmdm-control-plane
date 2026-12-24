package deviceread

import (
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"testing"
)

func TestRebindRefusalsReadOnePageAtATime(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	owner := resolutionSession(t, h, "owner")
	ctx := t.Context()
	config := h.ApplicationPool().Config()
	counter := &driftQueryCounter{}
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, limits.PageItems)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices (device_channel_id) SELECT 'waiting-'||n FROM generate_series(1,8) n`); err != nil {
		t.Fatal(err)
	}
	read := func(size uint64) int64 {
		t.Helper()
		limits.PageItems = size
		counter.count.Store(0)
		page, err := service.RebindRefusals(ctx, owner, "", limits)
		if err != nil || page.NextCursor == nil || len(page.Refusals) != 0 {
			t.Fatalf("quiet page: %+v %v", page, err)
		}
		return counter.count.Load()
	}
	if one, many := read(1), read(7); many > one {
		t.Fatalf("refusal queries grew with quiet channels: one=%d seven=%d", one, many)
	}
}
