package export

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// A fleet's inventory is larger than the 10 MiB an export could once hold.
func TestExportLargerThanTenMebibytesSucceeds(t *testing.T) {
	ctx := context.Background()
	harness := startExportSchema(t)
	db := harness.ApplicationPool()
	actor := uuid.New()
	if _, err := db.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor); err != nil {
		t.Fatal(err)
	}
	// 100 devices with 128 KiB of facts each.
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		SELECT gen_random_uuid(),'mac-'||n,'test','active',$1,clock_timestamp(),'macos','/opt/homebrew' FROM generate_series(1,100) n`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
		SELECT id,id,clock_timestamp(),clock_timestamp(),sha256(convert_to(id::text,'UTF8')),jsonb_build_object('synthetic',repeat('x',128*1024)) FROM managed_endpoints`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at)
		SELECT device_id,id,collected_at,accepted_at FROM device_fact_observations`); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(db)
	if err != nil {
		t.Fatal(err)
	}
	job, err := service.Create(ctx, actor.String(), "fleet-sized-export", Devices)
	if err != nil {
		t.Fatalf("export of a fleet-sized inventory: %v", err)
	}
	if job.RowCount != 100 {
		t.Fatalf("rows = %d, want 100", job.RowCount)
	}
	for _, format := range []string{"json", "csv"} {
		if _, err := service.Open(ctx, actor.String(), job.ID, format); err != nil {
			t.Fatalf("open %s: %v", format, err)
		}
	}
}
