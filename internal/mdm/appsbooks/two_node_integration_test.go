package appsbooks

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesQueueALicensedInstallOnce(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	adam, pricing, bundle, serial := "123456", "STDQ", "app.example.fixture", "fixture-serial-1"
	device, group := f.seedInstallDevice(t, serial), f.seedGroup(t, "two-node-install-group")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, uuid.New(), f.uid, adam, pricing, group, f.session.UserID)
	f.syncInstalls(t)
	if err := recordBundle(f.ctx, f.h.ApplicationPool(), ContentMetadata{AdamID: adam, BundleID: bundle}); err != nil {
		t.Fatal(err)
	}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{{adam, pricing, serial}})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	target := installTarget{Adam: adam, Pricing: pricing, Serial: serial, Bundle: bundle, Enrolment: device}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1`, device).Scan(&target.ID); err != nil {
		t.Fatal(err)
	}
	testdb.RaceTwoNodes(f.ctx, t, f.h, f.h.ApplicationPool(), "mdm_commands", func(ctx context.Context, _ int, pool *pgxpool.Pool) (struct{}, error) {
		return struct{}{}, queueInstall(ctx, pool, f.uid, target)
	})
	if count, _ := f.queuedInstalls(t, device); count != 1 {
		t.Fatalf("queued installs = %d, want one", count)
	}
}
