package filevault

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesAskForSecurityInfoOnce(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	seedSelectedFileVaultPolicy(t, f)
	now := time.Now().UTC()

	queued := testdb.RaceTwoNodes(f.ctx, t, f.h, f.h.ApplicationPool(), "mdm_commands", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
		return SweepSecurityInfo(ctx, pool, now, 10)
	})
	var commands int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='SecurityInfo'`, f.enrolment).Scan(&commands); err != nil {
		t.Fatal(err)
	}
	if queued[0]+queued[1] != 1 || commands != 1 {
		t.Fatalf("queued by each node = %v, commands = %d, want one in all", queued, commands)
	}
}
