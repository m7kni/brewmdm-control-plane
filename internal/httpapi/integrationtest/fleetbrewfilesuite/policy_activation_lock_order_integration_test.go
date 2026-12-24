package fleetbrewfilesuite

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Regression for #1417: fleet apply locked static group members' endpoint rows
// FOR UPDATE before it took policy_state to publish, while policy activation
// holds policy_state and then takes FOR KEY SHARE on every active endpoint as
// it inserts their bundles. The apply is paused with the member endpoint
// locked; a second Owner's activation then waits on it, and on release the old
// order makes the apply wait for the activation's policy_state: 40P01.
func TestFleetApplyAndPolicyActivationTakePolicyStateBeforeEndpoints(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	member := f.endpoint()
	activator := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Owner)
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInput(open, open)
	if err != nil {
		t.Fatal(err)
	}
	activate := func(ctx context.Context, service *policy.Service, expected uint64, label string) (policy.ActivationReceipt, error) {
		request, err := policy.NewActivationRequest(activator.UserID, activator.ID, expected, endpoint.IdempotencyDigest(digestOf("lock order activation "+label)), endpoint.RequestFingerprint(digestOf("lock order activation fingerprint "+label)), input)
		if err != nil {
			return policy.ActivationReceipt{}, err
		}
		return service.Activate(ctx, request)
	}
	// The first activation creates the signing root and the member's first
	// bundle, so the raced activation reissues over an existing head.
	if receipt, err := activate(f.ctx, f.policy, 0, "seed"); err != nil || receipt.Revision != 1 {
		t.Fatalf("seed activation = %#v, %v", receipt, err)
	}
	bundle := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"engineering", "tools"}},
		applyResource{"StaticGroup", "engineering", staticSpec("Engineering", member)},
		applyResource{"Brewfile", "tools", map[string]any{"name": "Tools", "entries": []any{map[string]any{"kind": "brew", "value": "git"}}, "authoritative": false}})
	plan := f.planOf(bundle)
	request := fleetconfig.ApplyRequest{Bundle: bundle, PlanDigest: plan.PlanDigest, BundleDigest: plan.BundleDigest, SourceRevision: plan.SourceRevision, ExpiresAt: plan.ExpiresAt}

	// Pause the apply once it holds the static group member's endpoint row.
	barrier := newApplyQueryBarrier(func(query string) bool {
		return strings.HasPrefix(query, "SELECT id FROM managed_endpoints WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE")
	}, true)
	pool := tracedApplyPool(t, f, barrier)
	apply := tracedApplyService(t, f, pool)
	material := sha256.Sum256([]byte("fleet apply test policy wrapping material"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	racer := policy.NewService(pool, keys, audit.NewPostgresAppender())
	ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	defer cancel()
	defer close(barrier.release)
	applied := make(chan error, 1)
	go func() { _, err := apply.Apply(ctx, f.apply.Secret, "lock-order-apply-01", request); applied <- err }()
	waitApplyBarrier(ctx, t, barrier)
	activated := make(chan error, 1)
	go func() { _, err := activate(ctx, racer, 1, "race"); activated <- err }()
	for {
		var waiting int
		if err := f.h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case err := <-activated:
			t.Fatalf("activation ended without meeting the apply's locks: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	barrier.release <- struct{}{}
	var applyErr, activationErr error
	select {
	case applyErr = <-applied:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case activationErr = <-activated:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if deadlocks := barrier.deadlocks.Load(); deadlocks != 0 {
		t.Fatalf("fleet apply and policy activation deadlocked (40P01 x%d): apply=%v activation=%v", deadlocks, applyErr, activationErr)
	}
	if applyErr != nil {
		t.Fatalf("apply = %v", applyErr)
	}
	// The apply published fleet revision 2 first, so the activation that
	// expected revision 1 is refused as a plain revision conflict.
	if !errors.Is(activationErr, policy.ErrActivationConflict) {
		t.Fatalf("activation after the apply = %v, want %v", activationErr, policy.ErrActivationConflict)
	}
	var head int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT current_baseline_revision FROM policy_state WHERE singleton`).Scan(&head); err != nil || head != 2 {
		t.Fatalf("policy head=%d error=%v, want 2", head, err)
	}
}
