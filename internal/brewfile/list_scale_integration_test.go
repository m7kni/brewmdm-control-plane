package brewfile

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type listQueries struct{ count atomic.Int64 }

func (q *listQueries) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	q.count.Add(1)
	return ctx
}
func (*listQueries) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestBrewfileListQueryCount(t *testing.T) {
	ctx := t.Context()
	h := startBrewfileSchema(t)
	owner := seedBrewfileOwner(ctx, t, h, "owner")
	trace := new(listQueries)
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service := NewService(pool, activationStub{})
	read := func(n int) int64 {
		trace.count.Store(0)
		items, err := service.List(ctx, owner)
		if err != nil || len(items) != n {
			t.Fatalf("read %d/%d items: %v", len(items), n, err)
		}
		for _, item := range items {
			if item.Ownership != nil || item.CurrentPolicyRevision != 0 {
				t.Fatal("unexpected ownership or policy revision")
			}
		}
		calls := trace.count.Load()
		t.Logf("%d Brewfiles: %d statements", n, calls)
		return calls
	}
	seed := func(n int) {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO brewfiles(id,name,source,source_digest,created_by_user_id,created_at,updated_at)
 SELECT gen_random_uuid(),'Item '||n,'brew "git"',sha256('brew "git"'::bytea),$1,now(),now() FROM generate_series(1,$2::int) n`, owner.UserID, n); err != nil {
			t.Fatal(err)
		}
	}
	seed(1)
	one := read(1)
	seed(99)
	if many := read(100); many > one {
		t.Fatalf("list grew from %d to %d statements", one, many)
	}
}

func TestBrewfileListMatchesAppliedGroupEvidence(t *testing.T) {
	ctx := t.Context()
	h := startBrewfileSchema(t)
	owner := seedBrewfileOwner(ctx, t, h, "owner")
	group := seedBrewfileGroup(ctx, t, h, owner.UserID, "Team", nil)
	pool := h.ApplicationPool()
	service := NewService(pool, activationStub{})
	item, err := service.Create(ctx, owner, CreateInput{Name: "Tools", Source: "brew \"git\"\n", TargetGroup: &TargetGroup{GroupID: group, Revision: 1, Priority: 10}})
	if err != nil {
		t.Fatal(err)
	}
	var receipt string
	if err := pool.QueryRow(ctx, `INSERT INTO fleet_config_apply_receipts(id,idempotency_digest,request_digest,minted_by_user_id,session_id,instance_id,source_revision,plan_digest,bundle_digest,observed_state_digest,applied_at,receipt)
 SELECT gen_random_uuid(),sha256('idem'),sha256('request'),$1,$2,instance_id,repeat('a',40),sha256('plan'),sha256('bundle'),sha256('state'),now(),'{}'::bytea FROM brewmdm_instance_identity WHERE singleton RETURNING id`, owner.UserID, owner.ID).Scan(&receipt); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO fleet_config_resource_keys(resource_key,resource_class,resource_id,receipt_id) VALUES('team','group',$1,$3),('tools','brewfile',$2,$3)`, group, item.ID, receipt); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO fleet_config_resource_ownership(resource_key,receipt_id,state,version,desired) VALUES('tools',$1,'code-owned',1,
 '{"apiVersion":"config.brewmdm.io/v2","kind":"Brewfile","key":"tools","desiredState":"present","spec":{"name":"Tools","entries":[{"kind":"brew","value":"homebrew/core/git"}],"authoritative":false,"target":{"kind":"StaticGroup","key":"team","revision":1,"priority":10}}}'::bytea)`, receipt); err != nil {
		t.Fatal(err)
	}
	items, err := service.List(ctx, owner)
	if err != nil || len(items) != 1 {
		t.Fatalf("read %d rows: %v", len(items), err)
	}
	m := items[0].Ownership
	if m == nil || m.ResourceKey != "tools" || m.State != "code-owned" || m.Drift != "in-sync" || m.UserID != owner.UserID || m.ReceiptID != receipt {
		t.Fatalf("wrong applied ownership: %+v", m)
	}
}
