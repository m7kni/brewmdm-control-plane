package appinstall_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// onNode is the fixture as another server process sees it: the same Mac, and
// a service over that process's own pool.
func (f agentFixture) onNode(t *testing.T, pool *pgxpool.Pool) (agentFixture, error) {
	t.Helper()
	service, err := appinstall.NewService(pool, "https://console.example.test")
	if err != nil {
		return agentFixture{}, err
	}
	service.WithAgentPackageDeclarations(declarative.NewPostgresEngine(pool, false))
	f.service = service
	f.releaseChannelFixture(t, false)
	return f, nil
}

func TestTwoNodesStartAFreshMacOnce(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	f.joinRollout(t)
	f.recordHomebrewPin(t, fixtureHomebrewPin())
	started := testdb.RaceTwoNodes(f.ctx, t, f.h, f.h.ApplicationPool(), "mdm_agent_package_deliveries", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
		node, err := f.onNode(t, pool)
		if err != nil {
			return 0, err
		}
		return node.service.StartFreshMacSequences(ctx)
	})
	if deliveries := f.declaredDeliveries(t, fixturePreparationIdentity); started[0]+started[1] != 1 || deliveries != 1 {
		t.Fatalf("sequences started by each node = %v, preparations = %d, want one in all", started, deliveries)
	}
}

func TestTwoNodesReleaseAHeldPackageOnce(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	report := f.packageReporter(t)
	f.recordHomebrewPin(t, fixtureHomebrewPin())
	preparation, err := f.service.CreateAgent(f.ctx, f.session, f.preparationInput())
	if err != nil {
		t.Fatal(err)
	}
	if homebrew, err := f.service.CreateAgent(f.ctx, f.session, f.homebrewInput()); err != nil || homebrew.State != "held" {
		t.Fatalf("Homebrew = %+v, %v; want held", homebrew, err)
	}
	report(installedPackage(preparation, fixturePreparationIdentity, "1.2.3"))
	released := testdb.RaceTwoNodes(f.ctx, t, f.h, f.h.ApplicationPool(), "mdm_agent_package_deliveries", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
		node, err := f.onNode(t, pool)
		if err != nil {
			return 0, err
		}
		return node.service.ReleaseHeldAgentPackages(ctx)
	})
	if deliveries := f.declaredDeliveries(t, "sh.brew.homebrew"); released[0]+released[1] != 1 || deliveries != 1 {
		t.Fatalf("released by each node = %v, deliveries = %d, want one in all", released, deliveries)
	}
}
