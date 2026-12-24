package localadmin_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Two rotations of one password would leave the Mac on whichever command ran
// last, so only one node may queue one.
func TestTwoNodesRotateALocalAdminPasswordOnce(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	x := newHarness(t)
	owner := x.session(t, "owner")
	enrolment, first := x.created(t, owner)
	x.reportAccounts(t, enrolment, "fleetadmin")
	x.reveal(t, owner, enrolment, first)
	due := *x.status(t, owner, enrolment).RotationDueAt
	var instance string
	if err := x.app.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}

	queued := testdb.RaceTwoNodes(ctx, t, x.h, x.app, "mdm_commands", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
		// The wrapping newHarness uses, so each node opens the same instance key.
		wrapping := sha256.Sum256([]byte("ephemeral synthetic local admin fixture wrapping"))
		keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
		if err != nil {
			return 0, err
		}
		manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
		if err != nil {
			return 0, err
		}
		if err = manager.Prepare(ctx); err != nil {
			return 0, err
		}
		return localadmin.NewService(pool, manager, audit.NewPostgresAppender()).SweepRotations(ctx, due)
	})
	if queued[0]+queued[1] != 1 {
		t.Fatalf("rotations queued by each node = %v, want one in all", queued)
	}
	var commands int
	if err := x.app.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='SetAutoAdminPassword'`, enrolment).Scan(&commands); err != nil || commands != 1 {
		t.Fatalf("rotation commands = %d err=%v, want one", commands, err)
	}
}
