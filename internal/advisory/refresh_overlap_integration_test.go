package advisory

import (
	"context"
	"testing"
	"time"
)

// A slow provider must not bring the first inventory sample back after a peer
// published new inventory and findings while the provider was answering.
func TestRefreshResamplesWhenPeerPublishesDuringProviderQuery(t *testing.T) {
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	ids := seedAdvisoryFleet(ctx, t, h, owner.UserID, 3, 1)
	current := &fleetProvider{state: ProviderAvailable}
	peer := NewService(h.ApplicationPool(), NewCuratedMapper(), current)
	calls := 0
	slow := providerFunc(func(ctx context.Context, _ []MappedPackage) (ProviderResult, error) {
		calls++
		if calls == 1 {
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE device_homebrew_inventory_current_packages SET facts='{"installed":[{"version":"8.10.2"}]}' WHERE device_id=$1 AND token='curl'`, ids[0]); err != nil {
				t.Fatal(err)
			}
			if r, err := peer.Refresh(ctx); err != nil || r.FindingCount != 4 {
				t.Fatalf("peer findings = %d: %v", r.FindingCount, err)
			}
			return ProviderResult{Provider: "osv", State: ProviderUnavailable}, nil
		}
		return current.result(), nil
	})
	r, err := NewService(h.ApplicationPool(), NewCuratedMapper(), slow).Refresh(ctx)
	if err != nil || calls != 2 || r.ProviderState != ProviderAvailable || r.FindingCount != 4 {
		t.Fatalf("queries=%d state=%s findings=%d, want two queries and four current findings: %v", calls, r.ProviderState, r.FindingCount, err)
	}
	var headers, stale int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE provider_state <> 'available') FROM advisory_refreshes`).Scan(&headers, &stale); err != nil || headers != 2 || stale != 0 {
		t.Fatalf("headers=%d stale=%d: %v", headers, stale, err)
	}
}

func TestRefreshRechecksWriterInProgressAtSnapshot(t *testing.T) {
	h := startAdvisoryReadSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	owner := seedAdvisoryReadSession(ctx, t, h)
	seedAdvisoryFleet(ctx, t, h, owner.UserID, 3, 1)
	ready, release := make(chan struct{}), make(chan struct{})
	first := &refreshPublicationTrace{afterAssessments: func() {
		close(ready)
		select {
		case <-release:
		case <-ctx.Done():
		}
	}}
	writer := NewService(tracedAdvisoryPool(ctx, t, h, first), NewCuratedMapper(), &fleetProvider{state: ProviderAvailable})
	done := make(chan error, 1)
	go func() { _, err := writer.Refresh(ctx); done <- err }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("first refresh ended before finding insert: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// Commit a higher xid so the waiting writer is below xmax. Only the
	// in-progress list can identify it when the second refresh checks.
	if _, err := h.ApplicationPool().Exec(ctx, `SELECT pg_current_xact_id()`); err != nil {
		t.Fatal(err)
	}
	second := &refreshPublicationTrace{afterAssessments: func() {
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("first refresh: %v", err)
		}
	}}
	calls := 0
	provider := providerFunc(func(context.Context, []MappedPackage) (ProviderResult, error) {
		calls++
		return (&fleetProvider{state: ProviderAvailable}).result(), nil
	})
	r, err := NewService(tracedAdvisoryPool(ctx, t, h, second), NewCuratedMapper(), provider).Refresh(ctx)
	if err != nil || calls != 2 || r.FindingCount != 6 {
		t.Fatalf("queries=%d findings=%d, want a fresh query and six findings: %v", calls, r.FindingCount, err)
	}
}

func TestRefreshStopsAfterFiveSupersededSamples(t *testing.T) {
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	seedAdvisoryFleet(ctx, t, h, owner.UserID, 3, 1)
	current := &fleetProvider{state: ProviderAvailable}
	peer := NewService(h.ApplicationPool(), NewCuratedMapper(), current)
	trace := &refreshPublicationTrace{}
	calls, attempts := 0, 0
	var interrupt func()
	interrupt = func() {
		attempts++
		if attempts > 5 {
			return
		}
		if _, err := peer.Refresh(ctx); err != nil {
			t.Fatalf("peer refresh %d: %v", attempts, err)
		}
		trace.afterAssessments = interrupt
	}
	trace.afterAssessments = interrupt
	p := providerFunc(func(context.Context, []MappedPackage) (ProviderResult, error) {
		calls++
		return current.result(), nil
	})
	r, err := NewService(tracedAdvisoryPool(ctx, t, h, trace), NewCuratedMapper(), p).Refresh(ctx)
	if err == nil || failureStage(err) != "superseded_by_other_refreshes" || r.ID != "" || calls != 5 || attempts != 5 {
		t.Errorf("queries=%d attempts=%d receipt=%q, want five attempts and no receipt: %v", calls, attempts, r.ID, err)
	}
	var headers, findings int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM advisory_refreshes), (SELECT count(*) FROM advisory_findings)`).Scan(&headers, &findings); err != nil || headers != 5 || findings != 30 {
		t.Fatalf("headers=%d findings=%d, want only five peer commits: %v", headers, findings, err)
	}
}
