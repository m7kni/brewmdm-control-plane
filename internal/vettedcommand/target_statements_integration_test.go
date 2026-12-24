package vettedcommand

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
)

type queryCounter struct{ count atomic.Int64 }

func (counter *queryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}

func (*queryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// A saved check keeps one row for each default device and records no event,
// whatever their number, and writes the rows without a statement for each.
func TestSaveStatementsDoNotGrowWithDevices(t *testing.T) {
	t.Parallel()
	const fleet = 300
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	harness := startVettedSchema(t)
	owner, _, _, _ := seedVettedAuthority(ctx, t, harness)
	rows, err := harness.ApplicationPool().Query(ctx, `INSERT INTO managed_endpoints
		(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		SELECT gen_random_uuid(),'Fleet Mac '||number,'test','active',$1,clock_timestamp(),'macos','/opt/homebrew'
		FROM generate_series(1,$2::integer) AS number RETURNING id::text`, owner.UserID, fleet)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(ids)
	config := harness.ApplicationPool().Config()
	counter := &queryCounter{}
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service := NewService(pool, &vettedRunner{pool: harness, actor: owner.UserID})
	events := func() (count int) {
		t.Helper()
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	save := func(name string, targets []string) int64 {
		t.Helper()
		recorded := events()
		before, start := counter.count.Load(), time.Now()
		check, err := service.Save(ctx, owner, SaveInput{Name: name, Subcommand: command.CommandDoctor, TargetEndpointIDs: targets})
		count, took := counter.count.Load()-before, time.Since(start)
		if err != nil {
			t.Fatalf("Save(%s) = %v", name, err)
		}
		t.Logf("%s: %d devices, %d statements, %s", name, len(targets), count, took)
		var stored []string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT array_agg(endpoint_id::text ORDER BY endpoint_id)
			FROM vetted_command_default_targets WHERE vetted_command_id=$1`, check.ID).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(stored, targets) || events() != recorded {
			t.Fatalf("Save(%s) kept %d devices and %d new events, want the %d named and none", name, len(stored), events()-recorded, len(targets))
		}
		return count
	}
	save("warm-up", ids[:1])
	few := save("few", ids[:3])
	if all := save("all", ids); all != few {
		t.Errorf("a saved check took %d statements for %d devices, %d for three", all, fleet, few)
	}
}
