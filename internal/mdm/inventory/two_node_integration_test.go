package inventory

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesQueueEachDueInventoryRequestOnce(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		platform, requestType string
		sweep                 func(context.Context, *pgxpool.Pool, time.Time, time.Duration) (int, error)
	}{
		{"ios", "InstalledApplicationList", SweepInstalledApplicationsEvery},
		{"ios", "SecurityInfo", SweepIOSSecurityInfoEvery},
		{"macos", "CertificateList", SweepCertificateInventory},
		{"macos", "DeviceInformation", SweepDeviceInformation},
		{"macos", "ProfileList", SweepProfileList},
	} {
		t.Run(tc.requestType, func(t *testing.T) {
			ctx := t.Context()
			h := startCurrentSchema(t)
			enrolment := seedCertificateEnrolment(ctx, t, h, "two-node-device", tc.platform, "device", true, 8191)
			now := time.Now().UTC()
			queued := testdb.RaceTwoNodes(ctx, t, h, h.ApplicationPool(), "mdm_commands", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
				return tc.sweep(ctx, pool, now, 0)
			})
			var commands int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type=$2`, enrolment, tc.requestType).Scan(&commands); err != nil {
				t.Fatal(err)
			}
			if queued[0]+queued[1] != 1 || commands != 1 {
				t.Fatalf("queued by each node = %v, commands = %d, want one in all", queued, commands)
			}
		})
	}
}
