package cohort

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestUpdatePreviewDoesNotReadEachDeviceSeparately(t *testing.T) {
	t.Parallel()
	_, h, owner, _, _ := publicationFixture(t)
	ctx := t.Context()
	tally := &statementTally{}
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = tally
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	read := func(want int) int {
		t.Helper()
		tally.take()
		view, err := service.UpdatePreview(ctx, owner)
		if err != nil || !view.Complete || len(view.Devices) != want {
			t.Fatalf("devices=%d complete=%t err=%v", len(view.Devices), view.Complete, err)
		}
		return tallyTotal(tally.take())
	}
	one := read(1)
	additionalRoleTarget(t, h, owner, "laptop")
	additionalRoleTarget(t, h, owner, "server")
	if many := read(3); many > one {
		t.Fatalf("UpdatePreview statements grew with the device count: one=%d three=%d", one, many)
	}
}
