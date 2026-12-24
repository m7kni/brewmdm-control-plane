package packagerollup

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestLicenseCountsDoNotSpillRepeatedInstallations(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startPackageRollupSchema(t)
	owner := seedPackageRollupOwner(ctx, t, h)
	db := h.MigrationPool()
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
 SELECT md5(n::text)::uuid,'Mac '||n,'test','active',now(),$1,'macos','/opt/homebrew' FROM generate_series(1,100) n`, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
 SELECT id,sha256(id::text::bytea),'gzip',1,now() FROM managed_endpoints;
 INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 SELECT device_id,gen_random_uuid(),now(),now(),now(),now(),'test','test',device_id::text,evidence_digest,true,'baseline' FROM homebrew_inventory_evidence_descriptors;
 INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts,license)
 SELECT device_id,CASE WHEN i=100 THEN 'cask' ELSE 'formula' END,
 CASE WHEN i=100 THEN 'homebrew/cask' WHEN i<50 THEN 'homebrew/core' ELSE 'example/tools' END,
 'tool-'||(i%50),observation_id,now(),'{}',CASE WHEN i<99 THEN 'MIT' END
 FROM homebrew_inventory_observations CROSS JOIN generate_series(0,100) i;
 ANALYZE device_homebrew_inventory_current_packages`); err != nil {
		t.Fatal(err)
	}
	// Give the application enough memory for the distinct Macs and titles,
	// but refuse a disk sort of all ten thousand installations. The temporary
	// file limit must be set before dropping the test connection's privileges.
	cfg := h.AdminPool().Config()
	cfg.ConnConfig.OnPgError = func(_ *pgconn.PgConn, err *pgconn.PgError) bool {
		t.Logf("licence read SQLSTATE %s: %s", err.Code, err.Message)
		return err.Severity != "FATAL"
	}
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET work_mem='128kB'; SET temp_file_limit=0; SET ROLE brewmdm_app")
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	page, err := NewService(pool, 50).Licenses(ctx, owner)
	if err != nil {
		t.Fatalf("read licence counts without temporary files: %v", err)
	}
	if len(page.Items) != 2 || page.Items[0] != (License{Devices: 100, Formulae: 1}) || page.Items[1].License == nil || *page.Items[1].License != "MIT" || page.Items[1].Devices != 100 || page.Items[1].Formulae != 99 {
		t.Fatalf("licence counts = %+v", page.Items)
	}
}
