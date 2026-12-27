package command

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type queryCounter struct{ count atomic.Int64 }

func (counter *queryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}

func (*queryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func countingPool(ctx context.Context, t *testing.T, harness *testdb.Harness) (*pgxpool.Pool, *queryCounter) {
	t.Helper()
	counter := &queryCounter{}
	config := harness.ApplicationPool().Config()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool, counter
}

// A page of operations takes the same number of queries however many
// operations it holds, and every sort walks them in order.
func TestOperationListQueriesAreConstantAndOrdered(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
	seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
	pool, counter := countingPool(ctx, t, harness)
	service := NewStore(pool)
	var created []string
	queries := func() int64 {
		t.Helper()
		counter.count.Store(0)
		if _, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: operationReadTestPageItems}); err != nil {
			t.Fatal(err)
		}
		return counter.count.Load()
	}
	var one int64
	for _, key := range []string{"first", "second", "third"} {
		result, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, "query-count-"+key))
		if err != nil {
			t.Fatal(err)
		}
		created = append(created, result.Request.OperationID)
		if len(created) == 1 {
			one = queries()
		}
	}
	if three := queries(); three != one {
		t.Errorf("list queries = %d for three operations, %d for one", three, one)
	}
	for _, sort := range []OperationListSort{OperationListSortCreatedAt, OperationListSortPackageIdentity} {
		for _, direction := range []OperationSortDirection{OperationSortAscending, OperationSortDescending} {
			want := slices.Clone(created)
			if direction == OperationSortDescending {
				slices.Reverse(want)
			}
			var got []string
			cursor := ""
			for range len(created) + 1 {
				page, err := service.List(ctx, ListInput{OwnerUserID: ownerID, SessionID: sessionID, PageItems: 1, BeforeOperationID: cursor, Filter: ListFilter{Sort: sort, Direction: direction}})
				if err != nil {
					t.Fatalf("%s %s: %v", sort, direction, err)
				}
				for _, view := range page.Operations {
					if view.Counts.Queued != 1 {
						t.Fatalf("%s %s: counts = %#v", sort, direction, view.Counts)
					}
					got = append(got, view.Request.OperationID)
				}
				if page.NextOperationID == nil {
					break
				}
				cursor = *page.NextOperationID
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s %s order = %v, want %v", sort, direction, got, want)
			}
		}
	}
}

func TestOperatorCommandScopeAndHistory(t *testing.T) {
	ctx := t.Context()
	h := startOperationSchema(t)
	user, sid := seedOperationOwner(ctx, t, h)
	owner, _ := seedOperationOwner(ctx, t, h)
	macs := seedOperationFleet(ctx, t, h, owner, 2)
	session := auth.Session{UserID: user, ID: sid, Scope: auth.GeneralSession}
	s := NewStore(h.ApplicationPool())
	create := func(targets []string) string {
		t.Helper()
		inv, err := s.CreateCommand(ctx, session, CommandDoctor, nil, targets)
		if err != nil {
			t.Fatal(err)
		}
		return inv.ID
	}
	mixed := create(macs)
	hidden := create(macs[1:])
	if _, err := h.AdminPool().Exec(ctx, `UPDATE command_targets SET state='failed' WHERE endpoint_id=$1`, macs[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	testdb.DeviceAccessGroup(t, h, owner, user, macs[0])
	if _, err := s.CreateCommand(ctx, session, CommandDoctor, nil, macs); !errors.Is(err, ErrForbidden) {
		t.Fatalf("mixed scope command: %v", err)
	}
	if _, err := s.ListCommands(ctx, session, hidden, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invisible cursor: %v", err)
	}
	value, err := s.ListCommands(ctx, session, "", 1)
	page, ok := value.(commandListResponse)
	if err != nil || !ok || len(page.Items) != 1 || page.Items[0].ID != mixed || !slices.Equal(page.Items[0].TargetEndpointIDs, macs[:1]) || len(page.Items[0].Failures) != 0 || page.NextCursor != "" {
		t.Fatalf("scoped history: %+v %v", page, err)
	}
	if id := create(macs[:1]); id == "" {
		t.Fatal("ordinary Operator command not queued")
	}
}

// A page of command history takes the same number of queries whatever its size,
// and the cursor reaches every older invocation.
func TestCommandListQueriesAreConstantAndPaged(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
	seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
	session := auth.Session{UserID: ownerID, ID: sessionID, Scope: auth.GeneralSession}
	pool, counter := countingPool(ctx, t, harness)
	service := NewStore(pool)
	var created []string
	for range 3 {
		invocation, err := service.CreateCommand(ctx, session, CommandDoctor, nil, []string{endpoint.endpointID})
		if err != nil {
			t.Fatal(err)
		}
		created = append(created, invocation.ID)
	}
	list := func(before string, pageItems uint64) commandListResponse {
		t.Helper()
		value, err := service.ListCommands(ctx, session, before, pageItems)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var page commandListResponse
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatal(err)
		}
		return page
	}
	counter.count.Store(0)
	list("", 1)
	one := counter.count.Load()
	counter.count.Store(0)
	list("", 3)
	if three := counter.count.Load(); three != one {
		t.Errorf("list queries = %d for three invocations, %d for one", three, one)
	}
	var got []string
	before := ""
	for range len(created) + 1 {
		page := list(before, 2)
		for _, item := range page.Items {
			got = append(got, item.ID)
		}
		if before = page.NextCursor; before == "" {
			break
		}
	}
	slices.Reverse(created)
	if !slices.Equal(got, created) {
		t.Errorf("history = %v, want %v", got, created)
	}
	if _, err := service.ListCommands(ctx, session, sessionID, 2); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown cursor error = %v, want %v", err, ErrInvalid)
	}
}
