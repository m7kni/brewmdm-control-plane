package maintenance

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

func logRetentionResources(t *testing.T, stage string, pool *pgxpool.Pool) {
	if runtime.GOOS != "linux" || !testing.Verbose() {
		return
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	t.Logf("retention-probe %s heap_bytes=%d", stage, mem.HeapAlloc)
	var fs syscall.Statfs_t
	if syscall.Statfs(".", &fs) == nil {
		t.Logf("retention-probe %s disk_available_bytes=%d", stage, uint64(fs.Bavail)*uint64(fs.Bsize))
	}
	readCounters := func(path, unit string, keys ...string) {
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		for line := range strings.Lines(string(data)) {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			for _, key := range keys {
				if strings.TrimSuffix(fields[0], ":") == key {
					if n, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
						t.Logf("retention-probe %s %s%s=%d", stage, key, unit, n)
					}
				}
			}
		}
	}
	readCounters("/proc/meminfo", "_KiB", "MemAvailable", "Shmem")
	readCounters("/sys/fs/cgroup/memory.events", "_events", "low", "high", "max", "oom", "oom_kill", "oom_group_kill")
	for _, key := range []string{"current", "peak"} {
		data, err := os.ReadFile("/sys/fs/cgroup/memory." + key)
		if err == nil {
			if n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64); err == nil {
				t.Logf("retention-probe %s cgroup_%s_bytes=%d", stage, key, n)
			}
		}
	}
	if pool == nil {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var dbBytes, relationBytes, rows, rowBytes int64
	if err := pool.QueryRow(ctx, `SELECT pg_database_size(current_database()),
 pg_total_relation_size('maintenance_domain_runs'), count(*), coalesce(sum(pg_column_size(r)), 0)
 FROM maintenance_domain_runs r`).Scan(&dbBytes, &relationBytes, &rows, &rowBytes); err == nil {
		t.Logf("retention-probe %s db_bytes=%d relation_bytes=%d rows=%d row_bytes_total=%d", stage, dbBytes, relationBytes, rows, rowBytes)
	}
}

func TestRetentionJobPrunesSupersededListsAndOldReceipts(t *testing.T) {
	t.Parallel()
	logRetentionResources(t, "before-schema", nil)
	h := startMaintenanceSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	logRetentionResources(t, "before-fixture", pool)
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, h)
	source := retention.NewRuntimePolicyService(pool, nil)
	if err := source.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	policy := retention.ProtocolRuntimePolicy()
	policy.MaintenanceBatchSize = 2
	policy.Revision = 2
	setRuntimePolicyForMaintenanceTest(ctx, t, h, policy)
	for _, q := range []string{
		`INSERT INTO catalogue_availability_baseline_snapshots
 SELECT gen_random_uuid(),label,stamp,stamp,sha256('x'),CASE WHEN label='partial' THEN 'partial' ELSE 'fresh' END,
 label<>'partial', CASE WHEN label<>'partial' THEN stamp END
 FROM (VALUES ('old',4000),('active',3000),('newest',2000),('partial',1000)) v(label,age_days)
 CROSS JOIN LATERAL (SELECT now()-age_days*interval '1 day' AS stamp) d`,
		`INSERT INTO catalogue_availability_baseline_state SELECT true,id,activated_at FROM catalogue_availability_baseline_snapshots WHERE generator_format='active'`,
		`INSERT INTO catalogue_availability_baseline_rows(snapshot_id,package_kind,package_identity,platform,architecture,status)
 SELECT id,'formula','fixture-'||n,'macos','arm64','unknown' FROM catalogue_availability_baseline_snapshots CROSS JOIN generate_series(1,5) n`,
		`INSERT INTO quota_maintenance_receipts SELECT gen_random_uuid(),'resolved-identity-pruning',n,now()-CASE WHEN n=1 THEN interval '1 day' ELSE interval '400 days' END FROM generate_series(1,4) n`,
		`INSERT INTO maintenance_domain_runs(run_id,domain,scheduled_at,completed_at)
 SELECT run_id,'quota',completed_at-affected_count*interval '1 hour',CASE WHEN affected_count=2 THEN completed_at END FROM quota_maintenance_receipts WHERE affected_count IN (2,3)`,
		`INSERT INTO maintenance_domain_runs(run_id,domain,scheduled_at,completed_at,last_failure_class,last_failed_at)
 SELECT gen_random_uuid(),'quota',stamp-interval '1 hour',stamp,
 CASE WHEN n=1 THEN 'task-failed' ELSE 'run-interrupted' END,
 CASE WHEN n=1 THEN stamp ELSE stamp-interval '1 hour' END
 FROM (SELECT n,now()-interval '600 days' + n*interval '1 millisecond' AS stamp FROM generate_series(1,10002) n) history`,
		`INSERT INTO maintenance_domain_runs(run_id,domain,scheduled_at,completed_at)
 SELECT run_id,'quota',now()-interval '450 days',now()-interval '449 days' FROM quota_maintenance_receipts WHERE affected_count=1`,
		`INSERT INTO maintenance_domain_runs(run_id,domain,scheduled_at,completed_at)
 SELECT gen_random_uuid(),'invitation',now()-age*interval '1 day',now()-age*interval '1 day' FROM (VALUES (1),(2),(500)) v(age)`,
		`INSERT INTO maintenance_domain_cursors(domain,run_id,next_due_at,overdue_at)
 SELECT domain,run_id,now(),now()+interval '1 day' FROM maintenance_domain_runs WHERE domain='invitation' ORDER BY scheduled_at LIMIT 1`,
		`INSERT INTO retention_maintenance_receipts SELECT gen_random_uuid(),'raw-inventory-evidence',1,sha256('x'),now()-interval '500 days',n,now()-n*interval '1 day' FROM (VALUES(1),(400)) v(n)`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: retention.NewService(pool, maintenanceRetentionAppender{}), PolicySource: source}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 2}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	logRetentionResources(t, "after-setup", pool)
	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("RunOnce = %v, %v", ran, err)
	}
	for pass, want := range []int{2, 1, 1} {
		if pass > 0 {
			if _, err := pool.Exec(ctx, `SELECT public.prune_maintenance_receipts()`); err != nil {
				t.Fatal(err)
			}
		}
		var remaining int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM maintenance_domain_runs WHERE domain='quota' AND last_failed_at IS NOT NULL`).Scan(&remaining); err != nil || remaining != want {
			t.Fatalf("pass %d: completed failure history = %d, want %d: %v", pass+1, remaining, want, err)
		}
	}
	logRetentionResources(t, "after-passes", pool)
	view, err := NewHealthService(pool).Read(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatal(err)
	}
	quota := view.Domains[1]
	if quota.ReceiptState != "recorded" || quota.LastErrorClass != "task-failed" || quota.LastErrorAt == nil {
		t.Fatalf("quota health after pruning = %#v", quota)
	}
	for label, q := range map[string]string{
		"run with retained receipt":            `SELECT count(*)=1 FROM maintenance_domain_runs JOIN quota_maintenance_receipts USING(run_id) WHERE affected_count=1`,
		"active quota run and receipt":         `SELECT count(*)=1 FROM maintenance_domain_runs JOIN quota_maintenance_receipts USING(run_id) WHERE affected_count=3 AND maintenance_domain_runs.completed_at IS NULL`,
		"recent and cursor-bound runs":         `SELECT count(*)=3 FROM maintenance_domain_runs WHERE domain='invitation'`,
		"superseded snapshot and all its rows": `SELECT string_agg(generator_format,',' ORDER BY generator_format)='active,newest,partial' AND (SELECT count(*) FROM catalogue_availability_baseline_rows)=15 FROM catalogue_availability_baseline_snapshots`,
		"quota replay and health":              `SELECT array_agg(affected_count ORDER BY affected_count)=ARRAY[1,2,3]::bigint[] FROM quota_maintenance_receipts`,
		"old retention receipt":                `SELECT count(*)=1 AND min(affected_count)=1 FROM retention_maintenance_receipts WHERE policy_authority_fingerprint=sha256('x')`,
	} {
		var ok bool
		if err := pool.QueryRow(ctx, q).Scan(&ok); err != nil || !ok {
			t.Errorf("%s: %v, %v", label, ok, err)
		}
	}
}
