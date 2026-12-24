package servicecert_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesRenewAServiceCertificateOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := installedInWindow(t, f)
	limits, err := adminapi.ServiceCertificateLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	queued := testdb.RaceTwoNodes(f.ctx, t, f.h, f.h.ApplicationPool(), "mdm_commands", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
		service, err := servicecert.NewService(pool, f.custody, limits, "https://mdm.example.test")
		if err != nil {
			return 0, err
		}
		return service.Reconcile(ctx)
	})
	var renewals int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_service_certificate_deliveries WHERE enrolment_id=$1 AND reason='renewal'`, mac).Scan(&renewals); err != nil {
		t.Fatal(err)
	}
	if queued[0]+queued[1] != 1 || renewals != 1 {
		t.Fatalf("renewals queued by each node = %v, recorded = %d, want one in all", queued, renewals)
	}
}
