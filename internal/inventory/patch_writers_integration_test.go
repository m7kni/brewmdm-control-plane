package inventory

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/errgroup"

	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type patchHistoryPolicy struct{}

func (patchHistoryPolicy) Window(retention.Class) (time.Duration, bool) { return 24 * time.Hour, true }
func (patchHistoryPolicy) BatchSize(retention.Class) (int, bool)        { return 2, true }

// Alternate a detection and a resolution through the real refresh service.
type patchProvider bool

func (affected patchProvider) Query(_ context.Context, packages []advisory.MappedPackage) (advisory.ProviderResult, error) {
	result := advisory.ProviderResult{Provider: "osv", State: advisory.ProviderAvailable}
	for _, pkg := range packages {
		if affected && pkg.Identity.Name == "curl" {
			result.Findings = append(result.Findings, advisory.Finding{
				AdvisoryID: "OSV-A", Severity: "HIGH", AffectedRange: "[]", Source: "osv.dev",
				Identity: pkg.Identity, MappingConfidence: advisory.ConfidenceCurated,
			})
		}
	}
	return result, nil
}

// Seed a current installation to erase and a retained sighting to expire.
// Both share the package and version touched by the live writers.
func seedPatchWriters(t *testing.T, h *testdb.Harness, active uuid.UUID) uuid.UUID {
	t.Helper()
	pool := h.ApplicationPool()
	victim, observation := uuid.New(), uuid.New()
	for _, query := range []string{
		`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at,platform,homebrew_prefix)
 VALUES($1,'Mac','test','revoked',gen_random_uuid(),now(),now(),'macos','/opt/homebrew')`,
		`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
 VALUES($1,sha256('old'),'gzip',1,now())`,
		`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 VALUES($1,$1,now(),now(),now(),now(),'test','test','current',sha256('old'),true,'baseline')`,
		`INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
 VALUES($1,'formula','homebrew/core','curl',$1,now(),'{"currentVersion":"1","outdated":true}')`,
	} {
		if _, err := pool.Exec(t.Context(), query, victim); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 SELECT device_id,$2,now()-interval '3 days',now()-interval '3 days',now(),now(),'test','test',$2::uuid::text,evidence_digest,true,'baseline'
 FROM homebrew_inventory_observations WHERE device_id=$1 LIMIT 1`, active, observation); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO device_homebrew_inventory_package_changes(device_id,after_observation_id,kind,tap_key,token,change_kind,after_facts)
 VALUES($1,$2,'formula','homebrew/core','curl','added','{"currentVersion":"1"}')`, active, observation); err != nil {
		t.Fatal(err)
	}
	return victim
}

func TestConcurrentPatchWriters(t *testing.T) {
	t.Parallel()
	h := startRepairSchema(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	uploads := NewService(pool, audit.NewPostgresAppender())
	expiry := retention.NewService(pool, audit.NewRetentionMaintenanceAppender())
	base := time.Now().UTC().Add(-time.Hour)
	token := endpoint.SessionTokenDigest(seedInventoryAuthorityOnSchema(ctx, t, h, true))
	pkg := rollupPackage{kind: rollupFormula, tap: coreTap, token: "curl", version: "1"}
	if _, err := uploads.Accept(ctx, token, rollupSnapshot(t, base, pkg)); err != nil {
		t.Fatal(err)
	}
	var active uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT device_id FROM device_homebrew_inventory_current_packages WHERE token='curl'`).Scan(&active); err != nil {
		t.Fatal(err)
	}
	mapper := advisory.NewCuratedMapper()
	for i := range 8 {
		victim := seedPatchWriters(t, h, active)
		affected := i%2 == 0
		refresh := advisory.NewService(pool, mapper, patchProvider(affected))
		pkg.outdated = affected
		raw := rollupSnapshot(t, base.Add(time.Duration(i+10)*time.Second), pkg)
		start := make(chan struct{})
		var writers errgroup.Group
		writers.Go(func() error {
			<-start
			result, err := uploads.Accept(ctx, token, raw)
			if err != nil || result.Status() != "committed" {
				return fmt.Errorf("upload %s: %w", result.Status(), err)
			}
			return nil
		})
		writers.Go(func() error {
			<-start
			return store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
				if err := store.LockCatalogueAvailabilityReconciliation(ctx, tx); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, victim); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `SELECT erase_revoked_device($1)`, victim)
				return err
			})
		})
		writers.Go(func() error {
			<-start
			result, err := expiry.Run(ctx, retention.RunInput{RunID: uuid.NewString(), Class: retention.NormalizedInventoryHistory, Policy: patchHistoryPolicy{}})
			if err != nil || result.AffectedCount() == 0 {
				return fmt.Errorf("retention affected %d: %w", result.AffectedCount(), err)
			}
			return nil
		})
		writers.Go(func() error {
			<-start
			result, err := refresh.Refresh(ctx)
			if err != nil || (result.FindingCount > 0) != affected {
				return fmt.Errorf("refresh found %d: %w", result.FindingCount, err)
			}
			return nil
		})
		close(start)
		if err := writers.Wait(); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		var correct bool
		if err := h.MigrationPool().QueryRow(ctx, `SELECT NOT EXISTS (TABLE patch_package_versions EXCEPT TABLE patch_version_counts)
 AND NOT EXISTS (TABLE patch_version_counts EXCEPT TABLE patch_package_versions)
 AND NOT EXISTS (TABLE patch_outdated_devices EXCEPT TABLE patch_device_counts)
 AND NOT EXISTS (TABLE patch_device_counts EXCEPT TABLE patch_outdated_devices)
 AND NOT EXISTS (TABLE patch_resolution_evidence EXCEPT TABLE patch_expected_evidence)
 AND NOT EXISTS (TABLE patch_expected_evidence EXCEPT TABLE patch_resolution_evidence)
 AND NOT EXISTS (SELECT FROM device_homebrew_inventory_current_packages WHERE device_id=$1)
 AND EXISTS (TABLE advisory_finding_transitions)`, victim).Scan(&correct); err != nil || !correct {
			t.Fatalf("round %d: patch projections disagree with the source rows: %v", i, err)
		}
	}
}
