package ownerread

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// Count heap tuples in the actual page transaction, including those discarded
// by a sort. A statement count alone cannot distinguish a scan from a seek.
type pageReads struct {
	endpoints, correlations int64
	err                     error
}

func (reads *pageReads) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(data.SQL, "commit") {
		reads.err = conn.QueryRow(ctx, `SELECT
			(SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relname = 'managed_endpoints'),
			(SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relname = 'mdm_agent_device_correlations')`).Scan(&reads.endpoints, &reads.correlations)
	}
	return ctx
}

func (*pageReads) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestDevicePagesSeekPastTiedCreationTimes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAuthoritativeOwnerReadSchema(t)
	// Isolate the query shape from the schema migration. Even with a matching
	// index, a sort after the joins can read every remaining device.
	if _, err := h.MigrationPool().Exec(ctx, `CREATE INDEX IF NOT EXISTS managed_endpoints_created_page_idx
 ON managed_endpoints (created_at, id) WHERE platform IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints
        (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
        SELECT md5(n::text)::uuid, 'Mac ' || n, 'production','active',$1,now(),'macos','/opt/homebrew'
        FROM generate_series(1,2000) n`, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, "ANALYZE managed_endpoints"); err != nil {
		t.Fatal(err)
	}
	reads := &pageReads{}
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = reads
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	const size = 10
	service := NewService(pool, size, 1<<20)
	query := ListQuery{}
	var previous string
	for range 2 {
		reads.endpoints = 0
		page, err := service.ListDevicesQuery(ctx, owner, query)
		if err != nil {
			t.Fatal(err)
		}
		if reads.err != nil {
			t.Fatal(reads.err)
		}
		if len(page.Items) != size || page.NextCursor == nil {
			t.Fatal("expected a full page and a continuation")
		}
		for _, item := range page.Items {
			if previous != "" && item.ID >= previous {
				t.Fatal("page did not advance in descending ID order")
			}
			previous = item.ID
		}
		// Allow several lookups per device for names, history and metadata.
		if reads.endpoints == 0 || reads.endpoints > 10*size {
			t.Fatalf("a page of %d devices read %d endpoint rows", size, reads.endpoints)
		}
		query.Cursor = *page.NextCursor
	}
}

func TestDeviceSearchSharesTheEnrolmentLookup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	const size = 500
	db := h.MigrationPool()
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints
        (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
        SELECT md5(n::text)::uuid, 'Mac ' || n, 'production','active',$1,now(),'macos','/opt/homebrew'
        FROM generate_series(1,$2::int) n`, owner.UserID, 2*size); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation)
		SELECT name,'macOS','26.0','macos','Mac',gen_random_uuid() FROM managed_endpoints;
	INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,topic,push_magic,token_hex,token_update_tally,last_seen_at)
		SELECT gen_random_uuid(),name,name,'device',true,false,'topic','magic','aa',1,now() FROM managed_endpoints;
	INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
		SELECT id,id::text,'SecurityInfo','payload',now()+interval '1 hour' FROM mdm_enrolments;
	INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
		SELECT id,id,'SecurityInfo','SecurityInfo/SecurityInfo/FDE_Enabled','true',now() FROM mdm_enrolments;
	ANALYZE managed_endpoints; ANALYZE mdm_agent_device_correlations; ANALYZE mdm_enrolments;
	ANALYZE device_logical_names; ANALYZE mdm_devices;`); err != nil {
		t.Fatal(err)
	}
	link := func(offset int) {
		t.Helper()
		if _, err := db.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
			SELECT gen_random_uuid(),name,id,'verified','verified','{}',sha256('fixture'),now()
			FROM managed_endpoints ORDER BY id LIMIT $1 OFFSET $2`, size, offset); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, "ANALYZE mdm_agent_device_correlations"); err != nil {
			t.Fatal(err)
		}
	}
	link(0)
	// Use a separate backend for each measurement so a pending statistics
	// flush from the first search cannot affect the second.
	search := func() int64 {
		t.Helper()
		reads := &pageReads{}
		config := h.ApplicationPool().Config()
		config.ConnConfig.Tracer = reads
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		service := NewService(pool, 10, 1<<20)
		page, err := service.ListDevicesQuery(ctx, owner, ListQuery{Search: "missing"})
		if err != nil || reads.err != nil || len(page.Items) != 0 || page.NextCursor != nil {
			t.Fatalf("empty search page: %d items, cursor %v, errors %v / %v", len(page.Items), page.NextCursor, err, reads.err)
		}
		t.Logf("correlation reads: %d", reads.correlations)
		return reads.correlations
	}
	before := search()
	link(size)
	// Subtract fixed planner reads. Counting eligible links and reading the
	// unique match cost one visit each per newly linked Mac.
	extra := search() - before
	t.Logf("linking %d more Macs added %d correlation reads", size, extra)
	if extra > 2*size {
		t.Fatalf("linking %d more Macs added %d correlation reads", size, extra)
	}
}

// A platform filter within a small group must not walk every device outside
// the group, even when the group has fewer members than a single page.
func TestDevicePageByGroupAndPlatformReadsMembers(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	const group = "af421a47-89da-4447-864e-933d1a2592cd"
	db := h.MigrationPool()
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints
 (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 SELECT md5(n::text)::uuid, 'Device ' || n, 'production','active',$1,now(),
 CASE WHEN n%3=0 THEN 'linux' ELSE 'macos' END,
 CASE WHEN n%3=0 THEN '/home/linuxbrew/.linuxbrew' ELSE '/opt/homebrew' END
 FROM generate_series(1,3000) n`, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `WITH g AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,'Team',1,$2,now(),now())), revision AS (
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 VALUES($1,1,'Team',sha256('team'),$2,now()))
 INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id)
 SELECT $1,1,md5(n::text)::uuid FROM generate_series(1,30) n`, group, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "ANALYZE managed_endpoints; ANALYZE device_group_membership_spans; ANALYZE device_group_revisions; ANALYZE device_groups"); err != nil {
		t.Fatal(err)
	}
	reads := &pageReads{}
	cfg := h.ApplicationPool().Config()
	cfg.ConnConfig.Tracer = reads
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service := NewService(pool, 50, 1<<20)
	for platform, want := range map[string]int{"linux": 10, "macos": 20} {
		pool.Reset()
		reads.endpoints = 0
		page, err := service.ListDevicesQuery(ctx, owner, ListQuery{Filters: map[string]string{"group": group, "platform": platform}})
		if err != nil || reads.err != nil || len(page.Items) != want || page.NextCursor != nil {
			t.Fatalf("%s devices = %d, want %d: %v, %v", platform, len(page.Items), want, err, reads.err)
		}
		t.Logf("%s page visited %d endpoints", platform, reads.endpoints)
		if reads.endpoints == 0 || reads.endpoints > 100 {
			t.Errorf("read %d endpoints for a 30-member group", reads.endpoints)
		}
	}
}

func TestComplianceRosterUsesBoundedBatchesAndKeepsFleetOrder(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(h.ApplicationPool(), limits.PageItems, limits.ResponseBytes)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints
	(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
	SELECT md5(n::text)::uuid, 'Mac ' || n, 'production','active',$1,now(),'macos','/opt/homebrew'
	FROM generate_series(1,2001) n`, owner.UserID); err != nil {
		t.Fatal(err)
	}
	q := ListQuery{Sort: "createdAt", Direction: "desc", Filters: map[string]string{"view": "compliance"}}
	var ids []string
	for i := 0; i < 4; i++ {
		page, err := service.ListDevicesQuery(ctx, owner, q)
		if err != nil || len(page.Items) != 500 || page.NextCursor == nil {
			t.Fatalf("batch %d: got %d items, more=%t err=%v", i, len(page.Items), page.NextCursor != nil, err)
		}
		for _, item := range page.Items {
			if len(ids) > 0 && item.ID >= ids[len(ids)-1] {
				t.Fatal("missing descending tie break")
			}
			ids = append(ids, item.ID)
		}
		q.Cursor = *page.NextCursor
	}
	last, err := service.ListDevicesQuery(ctx, owner, q)
	if err != nil || len(last.Items) != 1 || last.NextCursor != nil || last.Items[0].ID >= ids[len(ids)-1] {
		t.Fatalf("last batch: %d items, more=%t err=%v", len(last.Items), last.NextCursor != nil, err)
	}
	if _, err := service.ListDevicesQuery(ctx, owner, ListQuery{Cursor: q.Cursor}); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("roster cursor accepted outside its view")
	}
	// If a batch is too large, resume at the last row that actually fit.
	limited := NewService(h.ApplicationPool(), limits.PageItems, 64<<10)
	q.Cursor = ""
	offset := 0
	for range 2 {
		page, err := limited.ListDevicesQuery(ctx, owner, q)
		fits, encodeErr := fitsJSONResponse(page, limited.responseBytes)
		if err != nil || encodeErr != nil || !fits || len(page.Items) == 0 || len(page.Items) >= 500 || page.NextCursor == nil {
			t.Fatalf("byte bound: %d items fit=%v err=%v encode=%v", len(page.Items), fits, err, encodeErr)
		}
		for _, item := range page.Items {
			if item.ID != ids[offset] {
				t.Fatalf("different device at byte boundary %d", offset)
			}
			offset++
		}
		q.Cursor = *page.NextCursor
	}
	ordinary, err := service.ListDevicesQuery(ctx, owner, ListQuery{})
	if err != nil || uint64(len(ordinary.Items)) != limits.PageItems || ordinary.NextCursor == nil {
		t.Fatalf("ordinary page: %d items err=%v", len(ordinary.Items), err)
	}
	for i, item := range ordinary.Items {
		if item.ID != ids[i] {
			t.Fatalf("different device at %d", i)
		}
	}
}
