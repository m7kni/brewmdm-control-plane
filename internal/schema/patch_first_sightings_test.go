package schema_test

import (
	"bytes"
	"strconv"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Two Macs share the next timestamp. The last package changes version
// everywhere except the first and last Macs, so its next sighting falls
// outside the dense prefix. A retained change adds a third tied sighting.
func seedPatchFleet(t *testing.T, h *testdb.Harness, devices int) {
	t.Helper()
	ctx := t.Context()
	app := h.ApplicationPool()
	mustExec(ctx, t, app, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 SELECT md5(n::text)::uuid,'Mac '||n,'test','active',gen_random_uuid(),now(),'macos','/opt/homebrew' FROM generate_series(1,$1::int) n`, devices)
	mustExec(ctx, t, app, `INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
 SELECT id,sha256('patch'),'gzip',1,now() FROM managed_endpoints`)
	mustExec(ctx, t, app, `INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 SELECT id,id,stamp,stamp,now(),now(),'test','test','first',sha256('patch'),true,'baseline'
 FROM (SELECT md5(n::text)::uuid id,now()-interval '2 days'+interval '1 second'*(CASE WHEN n=3 THEN 2 ELSE n END) stamp FROM generate_series(1,$1::int) n) fleet`, devices)
	mustExec(ctx, t, app, `INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
 SELECT device_id,'formula','','pkg-'||n,observation_id,accepted_at,
 jsonb_build_object('currentVersion',CASE WHEN n=100 AND device_id NOT IN (md5('1')::uuid,md5($1::text)::uuid) THEN '2' ELSE '1' END,'outdated',true)
 FROM homebrew_inventory_observations CROSS JOIN generate_series(1,100) n`, strconv.Itoa(devices))
	mustExec(ctx, t, app, `INSERT INTO device_homebrew_inventory_package_changes(device_id,after_observation_id,kind,tap_key,token,change_kind,after_facts)
 VALUES(md5('2')::uuid,md5('2')::uuid,'formula','','pkg-1','added','{"currentVersion":"1"}')`)
	mustExec(ctx, t, h.MigrationPool(), `ANALYZE device_homebrew_inventory_current_packages; ANALYZE homebrew_inventory_observations; ANALYZE device_homebrew_inventory_package_changes`)
}

func patchUpload(t *testing.T, h *testdb.Harness, mac int) ([]byte, int64) {
	t.Helper()
	ctx := t.Context()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := store.LockCatalogueAvailabilityReconciliation(ctx, tx); err != nil {
		t.Fatal(err)
	}
	key := strconv.Itoa(mac)
	const counter = `SELECT seq_tup_read+idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relid='device_homebrew_inventory_current_packages'::regclass`
	var initial int64
	if err := tx.QueryRow(ctx, counter).Scan(&initial); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := tx.Exec(ctx, `INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 SELECT device_id,md5('next')::uuid,now(),accepted_at+interval '1 day',now(),now(),'test','test','next',sha256('patch'),true,'advanced-changed'
 FROM homebrew_inventory_observations WHERE device_id=md5($1::text)::uuid`, key); err != nil {
		t.Fatal(err)
	}
	tag, err := tx.Exec(ctx, `UPDATE device_homebrew_inventory_current_packages SET observation_id=md5('next')::uuid,
 facts='{"currentVersion":"3","outdated":false}' WHERE device_id=md5($1::text)::uuid`, key)
	elapsed := time.Since(start)
	if err != nil || tag.RowsAffected() != 100 {
		t.Fatalf("upload: %v %v", tag, err)
	}
	var reads int64
	if err := tx.QueryRow(ctx, counter).Scan(&reads); err != nil {
		t.Fatal(err)
	}
	reads -= initial
	t.Logf("Mac %d: 100 packages under the reconciliation lock in %s, %d package tuples visited", mac, elapsed, reads)
	if mac == 1 {
		var correct bool
		if err := tx.QueryRow(ctx, `SELECT
 (SELECT first_sightings=3 AND observed_at=(SELECT accepted_at FROM homebrew_inventory_observations WHERE device_id=md5('2')::uuid)
  FROM patch_package_versions WHERE token='pkg-1' AND version='1')
 AND (SELECT first_sightings=1 AND observed_at=(SELECT accepted_at FROM homebrew_inventory_observations WHERE device_id=md5('5000')::uuid)
  FROM patch_package_versions WHERE token='pkg-100' AND version='1')`).Scan(&correct); err != nil || !correct {
			t.Fatalf("incorrect tied or sparse first sighting: %v", err)
		}
	}
	var snapshot []byte
	if err := tx.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(v ORDER BY kind,tap_key,token,version) FROM patch_package_versions v),
 (SELECT jsonb_agg(d ORDER BY device_id) FROM patch_outdated_devices d))`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot, reads
}

func TestPatchFirstSightingsAfterUpload(t *testing.T) {
	h := startEmptyParallel(t)
	ctx := t.Context()
	current := currentSchemaCached(t)
	_, index := auditSchemaAt(t, current, "312")
	before := auditSchemaAfter(t, current, index)
	fingerprinttest.Apply(ctx, t, h, current)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)
	seedPatchFleet(t, h, 5000)
	ordinary, _ := patchUpload(t, h, 10)
	first, _ := patchUpload(t, h, 1)
	fingerprinttest.Apply(ctx, t, h, current)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and populated upgrade catalogues differ")
	}
	if got, _ := patchUpload(t, h, 10); !bytes.Equal(got, ordinary) {
		t.Fatal("ordinary upload changed the rollup after upgrade")
	}
	got, reads := patchUpload(t, h, 1)
	if !bytes.Equal(got, first) {
		t.Fatal("first sightings, ties, sparse versions or counts changed after upgrade")
	}
	// Allow a full index walk over the one sparse package, with room for
	// repeated lookups. Visiting tens of thousands of common rows is waste.
	if reads <= 0 || reads > 15000 {
		t.Fatalf("first-sighting upload visited %d current package rows, want at most 15000", reads)
	}
}
