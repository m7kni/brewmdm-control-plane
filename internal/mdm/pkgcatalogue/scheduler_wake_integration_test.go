package pkgcatalogue_test

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// Only a successful LISTEN on the fixture's private pool supplies a socket.
// Close the socket, not the pgx connection, which the listener still owns.
type sweepListenTrace struct{ subscribed chan net.Conn }

func (sweepListenTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (trace sweepListenTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err == nil && data.CommandTag.String() == "LISTEN" {
		select {
		case trace.subscribed <- conn.PgConn().Conn():
		case <-ctx.Done():
		}
	}
}

func TestStandingCatalogueWakeListenerRecovers(t *testing.T) {
	t.Parallel()
	h := startSchema(t)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), limits.SweepCadence+time.Minute)
	defer cancel()

	trace := sweepListenTrace{subscribed: make(chan net.Conn, 2)}
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service, err := pkgcatalogue.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	apps, err := appinstall.NewService(pool, "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.EnableVendorDelivery(apps, inventory.NewService(pool)); err != nil {
		t.Fatal(err)
	}
	f := deliveryFixture{
		fixture: fixture{ctx: ctx, h: h, service: service, owner: session(ctx, t, h, "owner")},
		queue:   command.NewPostgresQueue(h.ApplicationPool()),
	}
	e := f.mac(t, 8191)

	// Seed an item and an approved vendor revision as metadata only. This test
	// does not sign, admit or fetch package bytes. The fake Mac has no app list.
	f.item = uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_package_catalogue_items
 (id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7,clock_timestamp())`, f.item, toolItem.DisplayName, toolItem.InstallerIdentifier,
		toolItem.PublisherTeamID, toolItem.TargetBundleIdentifier, toolItem.TargetVersionField, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	revision := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_package_catalogue_revisions
 (id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,
  signer_team_id,signer_common_name,signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,
  verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at,source_url)
 SELECT $1,id,1,decode(repeat('ab',32),'hex'),1,'1.0','1.0',publisher_team_id,'Example Signer',
  decode(repeat('cd',32),'hex'),'sha256','fixture','fixture',created_at,created_by_user_id,created_at,
  created_by_user_id,created_at,'https://packages.example.test/tool-1.0.pkg'
 FROM mdm_package_catalogue_items WHERE id=$2`, revision, f.item); err != nil {
		t.Fatal(err)
	}

	const checkpoint = `SELECT xmin::text, round_id IS NULL FROM mdm_package_catalogue_sweep_checkpoint WHERE singleton`
	var original string
	var idle bool
	if err := pool.QueryRow(ctx, checkpoint).Scan(&original, &idle); err != nil || !idle {
		t.Fatalf("read idle sweep checkpoint: %v (idle=%t)", err, idle)
	}
	// A new committed idle row is the completion barrier: both rounds start
	// with one item and one enrolment, and the final step commits this row
	// before returning no more work to Tick. A new round cannot start in that
	// Tick, even if the goroutine has not yet reached the wake select.
	waitRound := func(previous, stage string) string {
		t.Helper()
		wait, stop := context.WithTimeout(ctx, limits.SweepTickBudget+5*time.Second)
		defer stop()
		poll := time.NewTicker(25 * time.Millisecond)
		defer poll.Stop()
		for {
			var version string
			var idle bool
			if err := pool.QueryRow(wait, checkpoint).Scan(&version, &idle); err != nil {
				t.Fatalf("%s: read sweep checkpoint: %v", stage, err)
			}
			if idle && version != previous {
				return version
			}
			select {
			case <-poll.C:
			case <-wait.Done():
				t.Fatalf("%s: waiting for committed sweep completion: %v", stage, wait.Err())
			}
		}
	}
	waitListen := func(stage string, budget time.Duration) net.Conn {
		t.Helper()
		wait, stop := context.WithTimeout(ctx, budget)
		defer stop()
		select {
		case socket := <-trace.subscribed:
			return socket
		case <-wait.Done():
			t.Fatalf("%s: waiting for successful LISTEN: %v", stage, wait.Err())
			return nil
		}
	}
	worker, err := pkgcatalogue.NewAssignmentSweep(service)
	if err != nil {
		t.Fatal(err)
	}
	workerCtx, stopWorker := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- worker.RunWakeOnlyForTest(workerCtx) }()
	join := sync.OnceFunc(func() {
		stopWorker()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("sweep stopped with an error: %v", err)
			}
		case <-time.After(limits.SweepTargetBudget + 5*time.Second):
			t.Error("sweep and listener did not stop after cancellation")
		}
	})
	defer join()

	initial := waitRound(original, "initial tick")
	first := waitListen("initial subscription", 5*time.Second)
	if got := f.count(t, `SELECT count(*) FROM mdm_commands WHERE request_type='InstalledApplicationList'`); got != 0 {
		t.Fatalf("before assignment: got %d inventory commands, want none", got)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close only the first listener's socket: %v", err)
	}
	second := waitListen("resubscription", limits.SweepCadence+10*time.Second)
	if second == first {
		t.Fatal("listener did not subscribe on a distinct connection")
	}

	_, created, err := service.SetAssignment(ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: revision.String(),
	})
	if err != nil || !created {
		t.Fatalf("commit fixed assignment: created=%t, err=%v", created, err)
	}
	waitRound(initial, "committed assignment wake")
	join()

	// Read after both workers stop, so the assertion cannot outrun a second
	// queue write in this page. No device has polled for the request.
	var commands, queuedForMac, installs int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_commands WHERE request_type='InstalledApplicationList'),
 (SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
  WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='InstalledApplicationList'),
 (SELECT count(*) FROM mdm_commands WHERE request_type='InstallEnterpriseApplication')`, e).Scan(&commands, &queuedForMac, &installs); err != nil {
		t.Fatal(err)
	}
	if commands != 1 || queuedForMac != 1 || installs != 0 {
		t.Fatalf("inventory commands=%d, queued for target=%d, install commands=%d; want 1, 1, 0", commands, queuedForMac, installs)
	}
}
