package adeprofile_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesSendAProfileChangeOnce(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	id := uuid.New()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(id, nil)), http.StatusAccepted)

	ran := testdb.RaceTwoNodes(t.Context(), t, c.h, c.h.ApplicationPool(), "mdm_ade_profile_changes", func(ctx context.Context, _ int, pool *pgxpool.Pool) (bool, error) {
		runner, err := adeprofile.NewRunner(pool, audit.NewPostgresAppender(), c.connect, make(chan struct{}), slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			return false, err
		}
		return runner.RunOnce(ctx)
	})
	if ran[0] == ran[1] || len(c.apple.defined) != 1 {
		t.Fatalf("nodes that sent the change = %v, profiles defined = %d, want one of each", ran, len(c.apple.defined))
	}
	if change := c.change(id); change.Outcome != "completed" {
		t.Fatalf("change outcome = %s, want completed", change.Outcome)
	}
}
