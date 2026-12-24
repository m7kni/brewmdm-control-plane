package enrolmentlife

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

func TestOwnerLifecycleCorrelationFence(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"release", "retire"} {
		t.Run(kind, func(t *testing.T) {
			h := lifecycleDatabase(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			owner := lifecycleOwner(t, h)
			f := seedRetirement(t, h)
			pool := h.ApplicationPool()
			endpoint := uuid.New()
			if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner.OwnerUserID); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), f.channel, endpoint, make([]byte, 32)); err != nil {
				t.Fatal(err)
			}
			release := releaseRequest(owner, f.target)
			owner.IdempotencyDigest, owner.RequestFingerprint = Digests(uuid.NewString(), &f.target)
			retire := RetirementRequest{IssueRequest: owner, EnrolmentID: f.target}
			mutate := func(p *pgxpool.Pool) error {
				s := &Service{config: Config{Pool: p, Audit: audit.NewPostgresAppender()}}
				if kind == "release" {
					_, err := s.Release(ctx, release)
					return err
				}
				_, err := s.Retire(ctx, retire)
				return err
			}
			holder, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = holder.Rollback(context.Background()) }()
			if _, err := holder.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint); err != nil {
				t.Fatal(err)
			}
			if err := mutate(pool); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("contested %s: %v", kind, err)
			}
			if err := holder.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			active := func(want bool) {
				t.Helper()
				var enabled bool
				if err := pool.QueryRow(ctx, `SELECT enabled AND NOT checked_out FROM mdm_enrolments WHERE id=$1`, f.target).Scan(&enabled); err != nil || enabled != want {
					t.Fatalf("active=%v, want %v: %v", enabled, want, err)
				}
			}
			active(true)
			gate := &lifecycleCommitFence{ready: make(chan struct{}), release: make(chan struct{})}
			config := pool.Config()
			config.ConnConfig.Tracer = gate
			traced, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(traced.Close)
			done := make(chan error, 1)
			go func() { done <- mutate(traced) }()
			select {
			case <-gate.ready:
			case err := <-done:
				t.Fatalf("ended before commit: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			active(true)
			probe, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = probe.Rollback(context.Background()) }()
			if ok, err := mdm.TryLockDeviceChannel(ctx, probe, f.channel); err != nil || ok {
				t.Fatalf("channel free before commit: %v %v", ok, err)
			}
			var free bool
			if err := probe.QueryRow(ctx, `SELECT EXISTS(SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE SKIP LOCKED)`, endpoint).Scan(&free); err != nil || free {
				t.Fatalf("endpoint free before commit: %v %v", free, err)
			}
			close(gate.release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			active(false)
		})
	}
}

type lifecycleCommitFence struct{ ready, release chan struct{} }

func (g *lifecycleCommitFence) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL == "commit" {
		close(g.ready)
		select {
		case <-g.release:
		case <-ctx.Done():
		}
	}
	return ctx
}
func (*lifecycleCommitFence) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
