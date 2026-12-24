package report

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5"
)

// With two versions shared by thousands of Macs, distinct version lists
// should fit in memory even when work_mem is small.
type titleVersionPlan struct {
	pgx.Tx
	queries int
	written int64
}

func (tx *titleVersionPlan) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.queries++
	var raw []byte
	if err := tx.Tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) "+sql, args...).Scan(&raw); err != nil {
		return nil, err
	}
	var plans []struct {
		Plan struct {
			Written int64 `json:"Temp Written Blocks"`
		}
	}
	if err := json.Unmarshal(raw, &plans); err != nil {
		return nil, err
	}
	tx.written += plans[0].Plan.Written
	return tx.Tx.Query(ctx, sql, args...)
}

func TestTitlePatchAggregatesRepeatedVersionsBeforeSorting(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startReportSchema(t)
	f := seedPatchComplianceState(ctx, t, h)
	db := h.MigrationPool()
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
 SELECT md5(n::text)::uuid,'Mac '||n,'test','active',now(),$1,'macos','/opt/homebrew' FROM generate_series(1,4000) n`, f.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
 SELECT id,sha256(id::text::bytea),'gzip',1,now() FROM managed_endpoints WHERE name LIKE 'Mac %';
 INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 SELECT device_id,gen_random_uuid(),now(),now(),now(),now(),'test','test',device_id::text,evidence_digest,true,'baseline'
 FROM homebrew_inventory_evidence_descriptors WHERE evidence_digest=sha256(device_id::text::bytea);
 INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
 SELECT device_id,'formula','homebrew/core','shared',observation_id,now(),
 CASE WHEN row_number() OVER () <= 2000 THEN '{"installedVersion":"1","currentVersion":"2","outdated":true}'::jsonb
 ELSE '{"linkedVersion":"2","installedVersion":"3","currentVersion":"2","outdated":false}'::jsonb END
 FROM homebrew_inventory_observations WHERE content_hash=device_id::text;
 ANALYZE managed_endpoints; ANALYZE device_homebrew_inventory_current_packages`); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, h.ApplicationPool(), func(tx pgx.Tx) error {
		// Keep the endpoint hash table in memory to isolate version sorts.
		if _, err := tx.Exec(ctx, "SET LOCAL hash_mem_multiplier=8; SET LOCAL work_mem='64kB'"); err != nil {
			return err
		}
		plan := &titleVersionPlan{Tx: tx}
		var rows []Row
		if err := brewPackagePatch(ctx, plan)(func(row Row) error { rows = append(rows, row); return nil }); err != nil {
			return err
		}
		wantFields(t, onlyRow(t, rows, "brew-package", "package", "homebrew/core/shared"), "devicesInstalled", int64(4000), "outdatedDevices", int64(2000), "installedVersions", "1; 2", "latestKnownVersion", "2")
		if plan.queries != 1 || plan.written != 0 {
			t.Fatalf("version lists took %d queries and wrote %d temporary blocks", plan.queries, plan.written)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
