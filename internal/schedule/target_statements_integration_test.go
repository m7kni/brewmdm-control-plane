package schedule

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type queryCounter struct{ count atomic.Int64 }

func (counter *queryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}

func (*queryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// A schedule keeps one row for each of its devices and records one event,
// whatever their number, and writes the rows without a statement for each.
func TestScheduleCreateStatementsDoNotGrowWithDevices(t *testing.T) {
	t.Parallel()
	const fleet = 300
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	rows, err := harness.ApplicationPool().Query(ctx, `INSERT INTO managed_endpoints
		(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix)
		SELECT gen_random_uuid(),'Fleet Mac '||number,'test','active',$1,1,clock_timestamp(),'macos','/opt/homebrew'
		FROM generate_series(1,$2::integer) AS number RETURNING id::text`, session.UserID, fleet)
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
	members := groups.NewService(pool, groups.Limits{
		PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20,
		NameUTF8Bytes: 128, DescriptionUTF8Bytes: 1024, MaximumTargets: fleet,
	})
	service, err := NewService(pool, command.NewStore(pool), members, Limits{
		PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20,
		MaximumTargets: fleet, MaximumLeadSeconds: 24 * 60 * 60, MaximumWindowSeconds: 8 * 60 * 60,
	}, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	create := func(key string, targets []string) int64 {
		t.Helper()
		notBefore := time.Now().UTC().Add(time.Hour)
		before, start := counter.count.Load(), time.Now()
		created, err := service.Create(ctx, CreateInput{
			Session: session, Operation: protocol.HomebrewPolicyOperationV1Install,
			Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
			Selector:  TargetSelector{EndpointIDs: targets},
			NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: key,
		})
		count, took := counter.count.Load()-before, time.Since(start)
		if err != nil {
			t.Fatalf("Create(%s) = %v", key, err)
		}
		t.Logf("%s: %d devices, %d statements, %s", key, len(targets), count, took)
		var stored []string
		var events int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
			(SELECT array_agg(endpoint_id::text ORDER BY endpoint_id) FROM operation_schedule_targets WHERE schedule_id=$1),
			(SELECT count(*) FROM audit_events WHERE subject_id=$2)`, created.ID, created.ID).Scan(&stored, &events); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(stored, targets) || events != 1 {
			t.Fatalf("Create(%s) kept %d devices and %d events, want the %d named and one event", key, len(stored), events, len(targets))
		}
		assertScheduleAuditCount(ctx, t, harness, "operation.schedule.created", created.ID, 1)
		return count
	}
	create("warm-up", ids[:1])
	few := create("few", ids[:3])
	if all := create("all", ids); all != few {
		t.Errorf("a schedule took %d statements for %d devices, %d for three", all, fleet, few)
	}
}
