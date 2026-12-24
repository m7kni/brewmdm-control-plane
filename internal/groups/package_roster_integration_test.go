package groups

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type rosterRead struct {
	pgx.Tx
	queries []pgx.Rows
}

func (r *rosterRead) Query(ctx context.Context, statement string, args ...any) (pgx.Rows, error) {
	rows, err := r.Tx.Query(ctx, statement, args...)
	if err == nil {
		r.queries = append(r.queries, rows)
	}
	return rows, err
}

func TestPackagePresenceRosterOnlyTransfersMatches(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newGroupHistory(t, 100)
	seedDynamicInventory(ctx, t, h.h, h.endpoints[0].String(), "8.10.1")
	seedDynamicInventory(ctx, t, h.h, h.endpoints[1].String(), "")
	// Multiple versions must still yield one member. Neither an empty
	// inventory nor an endpoint without a head belongs in this roster.
	if _, err := h.h.ApplicationPool().Exec(ctx, `UPDATE device_homebrew_inventory_current_packages SET facts='{"installed":[{"version":"8.10.1"},{"version":"8.10.2"}]}' WHERE device_id=$1`, h.endpoints[0]); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, h.h.ApplicationPool(), func(tx pgx.Tx) error {
		read := &rosterRead{Tx: tx}
		rule := predicateRule("installed_package", "present", "homebrew/core/curl")
		ids, ready, err := new(Service).matchingEndpointIDs(ctx, read, rule, time.Now(), verdictReadOptions{})
		if err != nil {
			return err
		}
		if !ready || len(ids) != 1 || ids[0] != h.endpoints[0] {
			t.Fatalf("got %d matches, ready=%t, want only the installed endpoint", len(ids), ready)
		}
		if len(read.queries) != 1 {
			t.Fatalf("got %d roster queries, want one", len(read.queries))
		}
		if n := read.queries[0].CommandTag().RowsAffected(); n != 1 {
			t.Fatalf("transferred %d rows for one match", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
