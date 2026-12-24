package cohort

import (
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

// The update preview resolves the stored enforce-latest intents against the same
// catalogue and the cohort's own devices, and LatestDevices hands the owner
// routes those devices: a device whose facts carry no hardware identifier is
// held, never placed in a group.
func TestUpdatePreviewResolvesEnforceLatestIntentsAgainstTheCohortDevices(t *testing.T) {
	t.Parallel()
	s, _, owner, _, _ := publicationFixture(t)
	ctx := t.Context()
	raw, err := os.ReadFile("../softwareupdate/testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	if _, err = s.pool.Exec(ctx, `INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,response_status,content_type,body,body_sha256,parser_version,fetched_at)VALUES($1,$3,200,'application/json',$2,sha256($2::bytea),1,clock_timestamp())`, id, raw, softwareupdate.CatalogueURL); err != nil {
		t.Fatal(err)
	}
	if _, err = s.pool.Exec(ctx, `UPDATE mdm_software_update_catalogue_state SET current_snapshot_id=$1,last_success_at=(SELECT fetched_at FROM mdm_software_update_catalogue_snapshots WHERE id=$1),last_attempt_at=(SELECT fetched_at FROM mdm_software_update_catalogue_snapshots WHERE id=$1),next_attempt_at=(SELECT fetched_at+interval '24 hours' FROM mdm_software_update_catalogue_snapshots WHERE id=$1),last_error_code=NULL`, id); err != nil {
		t.Fatal(err)
	}
	view, err := s.UpdatePreview(ctx, owner)
	if err != nil || len(view.Latest) != 0 {
		t.Fatalf("a preview with no intent lists latest cohorts: %+v (%v)", view.Latest, err)
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	intent := softwareupdate.LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: softwareupdate.MajorUpgradesInclude}
	if err = softwareupdate.SetLatestIntent(ctx, tx, "server", intent, uuid.Nil, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	view, err = s.UpdatePreview(ctx, owner)
	if err != nil || len(view.Latest) != 1 || view.Latest[0].Role != "server" {
		t.Fatalf("latest = %+v (%v)", view.Latest, err)
	}
	server := view.Latest[0]
	if len(server.HeldDevices) != 1 || server.HeldDevices[0].Reason != softwareupdate.HeldHardwareUnknown || server.Resolution.Effective != nil {
		t.Fatalf("a device with no hardware identifier was not held: %+v", server)
	}

	tx, err = s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	devices, complete, err := s.LatestDevices(ctx, tx)
	if err != nil || !complete || len(devices["server"]) != 1 || devices["server"][0].Hardware != "" || devices["laptop"] == nil || len(devices["laptop"]) != 0 {
		t.Fatalf("LatestDevices = %+v complete=%v (%v)", devices, complete, err)
	}
}
