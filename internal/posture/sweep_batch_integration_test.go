package posture

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostureSweepBatchesInitialVerdicts(t *testing.T) {
	p := startPosture(t)
	ctx := t.Context()
	counter := &fleetQueryCounter{}
	config := p.h.ApplicationPool().Config()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service, err := NewService(pool, p.service.limits)
	if err != nil {
		t.Fatal(err)
	}
	var one int64
	var total int
	for _, added := range []int{1, 12} {
		for range added {
			p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("false")})
		}
		total += added
		counter.count.Store(0)
		alarms, err := service.Sweep(ctx)
		queries := counter.count.Load()
		if err != nil || alarms != 0 {
			t.Fatalf("initial sweep = %d, %v, want a silent baseline", alarms, err)
		}
		if got := p.count(`SELECT count(*) FROM posture_verdict_states WHERE state='non-compliant'
			AND decisive_state=state AND evaluated_at IS NOT NULL AND authentication_generation IS NOT NULL`); got != total {
			t.Fatalf("recorded %d non-compliant baselines with renewal evidence, want %d", got, total)
		}
		if got := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.device.non-compliant'`); got != 0 {
			t.Fatalf("unexpected baseline alarms = %d", got)
		}
		t.Logf("new verdicts=%d statements=%d", added, queries)
		if added == 1 {
			one = queries
		} else if queries > one {
			t.Fatalf("initial verdict statements grew within a single page: %d to %d", one, queries)
		}
	}
}

func TestPostureSweepBatchesChangedVerdicts(t *testing.T) {
	p := startPosture(t)
	ctx := t.Context()
	counter := &fleetQueryCounter{}
	config := p.h.ApplicationPool().Config()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service, err := NewService(pool, p.service.limits)
	if err != nil {
		t.Fatal(err)
	}
	var one int64
	for _, n := range []int{1, 12} {
		for range n {
			id := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("false")})
			p.exec(`INSERT INTO posture_verdict_states(enrolment_id,policy_id,state,decisive_state,changed_at) VALUES($1,'macos','compliant','compliant',clock_timestamp())`, id)
		}
		counter.count.Store(0)
		alarms, err := service.Sweep(ctx)
		calls := counter.count.Load()
		t.Logf("changed=%d statements=%d", n, calls)
		if err != nil || alarms != n {
			t.Fatalf("alarms %d, err %v", alarms, err)
		}
		if n == 1 {
			one = calls
		} else if calls > one {
			t.Errorf("statements grew from %d to %d", one, calls)
		}
	}
	if got := p.count(`SELECT count(*) FROM audit_events a JOIN outbox_events o ON o.payload->>'auditEventId'=a.id::text WHERE a.event_type='posture.device.non-compliant' AND a.occurred_at > now()-interval '1 hour' AND a.occurred_at=o.created_at AND o.created_at=o.available_at`); got != 13 {
		t.Fatalf("dated audit notifications=%d", got)
	}
}
