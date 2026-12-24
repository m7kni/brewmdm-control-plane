package maintenance

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Try the upload lock from a different connection while each deletion's
// transaction is still open. Only a package-change batch may hold it.
type historyLockProbe struct {
	pool *pgxpool.Pool
	free []bool
}

func (p *historyLockProbe) AppendRetentionMaintenance(ctx context.Context, _ pgx.Tx, _ retention.AuditRecord) error {
	var free bool
	if err := p.pool.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('brewmdm.catalogue.availability.reconciliation.v1',0))`).Scan(&free); err != nil {
		return err
	}
	p.free = append(p.free, free)
	return nil
}

func TestHistoryRetentionYieldsToUploadsBetweenBatches(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	probe := &historyLockProbe{pool: pool}
	task := RetentionClassesTask{Service: retention.NewService(pool, probe)}
	policy, err := NewRetentionPolicyWithBatches(RetentionConfiguration{RawEvidenceDays: 1, CompactedHistoryDays: 1}, 1000, 10)
	if err != nil {
		t.Fatal(err)
	}
	run := func(ctx context.Context, parent uuid.UUID) error {
		return task.drainClass(ctx, parent, retention.NormalizedInventoryHistory, policy, retention.PolicyAuthority{})
	}
	t.Run("no expired changes", func(t *testing.T) {
		// Keep the upload lock for the whole run. Bound only a real
		// database lock wait, never the cost of opening a connection or
		// checking the retention classes on a loaded machine.
		cfg := pool.Config()
		cfg.ConnConfig.RuntimeParams["lock_timeout"] = "250ms"
		checked, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer checked.Close()
		writer, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = writer.Rollback(ctx) }()
		if err := store.LockCatalogueAvailabilityReconciliation(ctx, writer); err != nil {
			t.Fatal(err)
		}
		// Positive control: a real wait for the held lock must be
		// refused by PostgreSQL, independently of Go scheduling.
		contender, err := checked.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = contender.Rollback(ctx) }()
		if _, err := contender.Exec(ctx, "SET LOCAL statement_timeout = '3s'"); err != nil {
			t.Fatal(err)
		}
		var pgErr *pgconn.PgError
		if err := store.LockCatalogueAvailabilityReconciliation(ctx, contender); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Fatalf("upload contention did not trigger the lock timeout: %v", err)
		}
		empty := RetentionClassesTask{Service: retention.NewService(checked, probe)}
		if err := empty.drainClass(ctx, uuid.New(), retention.NormalizedInventoryHistory, policy, retention.PolicyAuthority{}); err != nil {
			t.Fatalf("empty history waited for an upload: %v", err)
		}
	})

	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO advisory_finding_transition_retention(id,retention_days,updated_at) VALUES(true,1,now())
 ON CONFLICT(id) DO UPDATE SET retention_days=1`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		changes int
		want    []bool
	}{
		{"short page", 1, []bool{false, true, true}},
		// Five bounded change batches release the lock between commits.
		// The transition must get a turn before the last change is gone.
		{"backlog", 1025, []bool{false, false, false, true, false, false, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe.free = nil
			device := uuid.New()
			for _, query := range []string{
				`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 VALUES($1,$1::uuid::text,'test','active',gen_random_uuid(),now(),'macos','/opt/homebrew')`,
				`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
 VALUES($1,sha256('batch'),'gzip',1,now())`,
				`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 VALUES($1,$1,now()-interval '3 days',now()-interval '3 days',now(),now(),'test','test','batch',sha256('batch'),true,'baseline')`,
				`INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at)
 VALUES($1,'osv','available',now(),now(),now())`,
				`INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,resolution_reason,installed_versions,occurred_at,first_detection_known)
 VALUES($1,$1,'formula','','tool','example','resolved','uninstalled','["1"]',now()-interval '3 days',false)`,
			} {
				if _, err := pool.Exec(ctx, query, device); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := pool.Exec(ctx, `INSERT INTO device_homebrew_inventory_package_changes(device_id,after_observation_id,kind,tap_key,token,change_kind,after_facts)
 SELECT $1,$1,'formula','','tool-'||n,'added','{"currentVersion":"1"}' FROM generate_series(1,$2::int) n`, device, tc.changes); err != nil {
				t.Fatal(err)
			}
			parent := uuid.New()
			for range 2 {
				if err := run(ctx, parent); err != nil {
					t.Fatal(err)
				}
				var drained bool
				if err := pool.QueryRow(ctx, `SELECT NOT EXISTS(TABLE device_homebrew_inventory_package_changes)
 AND NOT EXISTS(TABLE homebrew_inventory_observations) AND NOT EXISTS(TABLE advisory_finding_transitions)
 AND NOT EXISTS(TABLE patch_resolution_evidence)`).Scan(&drained); err != nil || !drained {
					t.Fatalf("short batches did not drain history and publish evidence: %v", err)
				}
				if !slices.Equal(probe.free, tc.want) {
					t.Fatalf("upload lock available at each audit = %v, want %v", probe.free, tc.want)
				}
			}
		})
	}
}
