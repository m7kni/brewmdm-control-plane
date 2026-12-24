package packagerollup

import (
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestVersionSummariesShareAnEndpointScan(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startPackageRollupSchema(t)
	owner := seedPackageRollupOwner(ctx, t, h)
	db := h.MigrationPool()
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
 SELECT md5(n::text)::uuid,'Mac '||lpad(n::text,4,'0'),'test','active',now(),$1,'macos','/opt/homebrew' FROM generate_series(1,2000) n`, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
 SELECT id,sha256(id::text::bytea),'gzip',1,now() FROM managed_endpoints;
 INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 SELECT device_id,gen_random_uuid(),now(),now(),now(),now(),'test','test',device_id::text,evidence_digest,true,'baseline' FROM homebrew_inventory_evidence_descriptors;
 INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
 SELECT device_id,'cask','homebrew/cask','app-'||n,observation_id,now(),
 jsonb_build_object('installedVersion',CASE WHEN name<='Mac 0010' THEN '1' ELSE '2' END)
 FROM homebrew_inventory_observations o JOIN managed_endpoints e ON e.id=o.device_id CROSS JOIN generate_series(1,20) n
 WHERE name<='Mac 0010' OR (right(name,4)::int+n)%5=0;
 ANALYZE managed_endpoints; ANALYZE device_homebrew_inventory_current_packages; ANALYZE homebrew_inventory_observations`); err != nil {
		t.Fatal(err)
	}
	service := NewService(h.ApplicationPool(), 10)
	items := make([]Package, 20)
	for i := range items {
		items[i].Identity = fmt.Sprintf("homebrew/cask/app-%d", i+1)
	}
	if err := pgx.BeginFunc(ctx, h.ApplicationPool(), func(tx pgx.Tx) error {
		// Fit the first page in memory but not a cache of every device.
		if _, err := tx.Exec(ctx, "SET LOCAL work_mem='64kB'; SET LOCAL hash_mem_multiplier=1"); err != nil {
			return err
		}
		if err := service.summarizeVersions(ctx, tx, "cask", items); err != nil {
			return err
		}
		for _, item := range items {
			summary := item.VersionSummary
			if summary == nil || !summary.Truncated || len(summary.Installed) != 1 || summary.Installed[0] != (VersionCount{Version: "1", EndpointCount: 10}) {
				t.Fatalf("%s summary=%+v", item.Identity, summary)
			}
		}
		var read int64
		if err := tx.QueryRow(ctx, `SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relname='managed_endpoints'`).Scan(&read); err != nil {
			return err
		}
		t.Logf("visited %d endpoints", read)
		if read == 0 || read > 4000 {
			t.Fatalf("twenty version summaries visited %d endpoint rows for 2,000 Macs", read)
		}
		if err := tx.QueryRow(ctx, `SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relname = 'device_homebrew_inventory_current_packages'`).Scan(&read); err != nil {
			return err
		}
		t.Logf("visited %d package rows", read)
		if read > 20*11*2 {
			t.Fatalf("read %d package rows to return 20 first pages of 11 devices", read)
		}
		if err := tx.QueryRow(ctx, `SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relname = 'homebrew_inventory_observations'`).Scan(&read); err != nil {
			return err
		}
		t.Logf("visited %d observations", read)
		if read > 20*11*2 {
			t.Fatalf("read %d observations to return 20 first pages of 11 devices", read)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// A package with only late matches needs the same first-page order and
	// continuation decision, even if none appear in the first device pages.
	if _, err := db.Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
 SELECT device_id,'cask','homebrew/cask','rare',observation_id,now(),jsonb_build_object('installedVersion',name)
 FROM homebrew_inventory_observations o JOIN managed_endpoints e ON e.id=o.device_id
 WHERE name >= 'Mac 1990'`); err != nil {
		t.Fatal(err)
	}
	rare := []Package{{Identity: "homebrew/cask/rare"}}
	if err := pgx.BeginFunc(ctx, h.ApplicationPool(), func(tx pgx.Tx) error { return service.summarizeVersions(ctx, tx, "cask", rare) }); err != nil {
		t.Fatal(err)
	}
	if got := rare[0].VersionSummary; got == nil || !got.Truncated || len(got.Installed) != 10 || got.Installed[0].Version != "Mac 1990" || got.Installed[9].Version != "Mac 1999" {
		t.Fatalf("rare summary=%+v", got)
	}
}
