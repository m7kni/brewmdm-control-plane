package inventory

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestDailyFindingEvidenceFollowsInventoryProjectionNotLastReport(t *testing.T) {
	t.Parallel()
	h := startAdoptionInventorySchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	digest := endpoint.SessionTokenDigest(seedAdoptionInventoryAuthority(ctx, t, h))
	inventory := NewService(pool, audit.NewPostgresAppender())
	advisories := advisory.NewService(pool, advisory.NewCuratedMapper(), dailyInventoryProvider{})
	collected := time.Now().UTC().Add(-time.Minute).Truncate(time.Millisecond)
	var refreshAt time.Time
	report := func(changed bool, formulae ...inventoryFormula) {
		t.Helper()
		collected = collected.Add(time.Second)
		result, err := inventory.Accept(ctx, digest, validInventorySnapshotForFormulae(t, collected, formulae...))
		if err != nil {
			t.Fatalf("accept inventory: %v", err)
		}
		receipt := result.Receipt()
		if result.Status() != "committed" || !receipt.BecameCurrent() || receipt.PackagesChanged() != changed || !receipt.AcceptedAt().After(refreshAt) {
			t.Fatalf("unexpected acceptance: status=%s current=%t changed=%t after refresh=%t", result.Status(), receipt.BecameCurrent(), receipt.PackagesChanged(), receipt.AcceptedAt().After(refreshAt))
		}
	}
	refresh := func(want int) {
		t.Helper()
		receipt, err := advisories.Refresh(ctx)
		if err != nil || receipt.FindingCount != want {
			t.Fatalf("refresh: %d findings, %v; want %d", receipt.FindingCount, err, want)
		}
		refreshAt = receipt.ProviderAsOf
	}
	assertDaily := func(label, wantLevel string, want int64) {
		t.Helper()
		var evidence *advisory.DailyFindingEvidence
		err := store.WithTx(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			evidence, err = advisory.ObserveDailyFindings(ctx, tx, refreshAt.UTC().Truncate(24*time.Hour), now)
			return err
		})
		if err != nil || evidence == nil || evidence.Completeness != wantLevel {
			t.Fatalf("%s: daily evidence = %#v, %v; want %s", label, evidence, err, wantLevel)
		}
		if wantLevel == "missing" {
			if evidence.Count != nil || evidence.ReportedCount != nil {
				t.Fatalf("%s: missing evidence must not have counts: %#v", label, evidence)
			}
		} else if evidence.Count == nil || *evidence.Count != want || evidence.ReportedCount == nil || *evidence.ReportedCount != want {
			t.Fatalf("%s: complete evidence = %#v; want total and reported count %d", label, evidence, want)
		}
	}

	refresh(0)
	assertDaily("no inventory report", "missing", 0)
	curl := inventoryFormula{token: "curl", version: "8.10.1", additionalVersions: []string{"8.10.2"}}
	report(true, curl)
	refresh(2)
	assertDaily("one advisory across two installed versions", "complete", 1)
	report(false, curl)
	assertDaily("unchanged nonempty projection", "complete", 1)
	curl.version = "8.10.3"
	curl.additionalVersions = nil
	report(true, curl)
	assertDaily("changed version without an assessment", "missing", 0)

	// A refresh with no mapped packages can still distinguish whether the
	// current list was observed at that point. Row absence cannot do that.
	report(true, inventoryFormula{token: "fixture-unmapped", version: "1.0"})
	refresh(0)
	assertDaily("observed nonempty list outside mapping coverage", "complete", 0)
	report(true)
	assertDaily("became empty after refresh", "missing", 0)
	refresh(0)
	assertDaily("confirmed empty projection", "complete", 0)
	report(false)
	assertDaily("unchanged empty projection", "complete", 0)

	curl.version, curl.additionalVersions = "8.10.1", []string{"8.10.2"}
	report(true, curl)
	refresh(2)
	owner := seedRollupErasureOwner(t, h)
	reads := advisory.NewReadService(pool, 10)
	before, err := reads.OpenFindingTrend(ctx, owner)
	if err != nil || len(before.Items) == 0 || before.Items[len(before.Items)-1].OpenFindings != 1 {
		t.Fatalf("trend before revocation = %#v, %v; want one finding in the latest answer", before, err)
	}
	if tag, err := pool.Exec(ctx, `UPDATE managed_endpoints SET status='revoked', revoked_at=clock_timestamp() WHERE status='active'`); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("revoke the fixture endpoint: %v", err)
	}
	assertDaily("revoked endpoint excluded from new capture", "complete", 0)
	if after, err := reads.OpenFindingTrend(ctx, owner); err != nil || !slices.Equal(after.Items, before.Items) {
		t.Fatalf("revocation changed retained refresh answers: got %#v (%v), want %#v", after, err, before)
	}
}

type dailyInventoryProvider struct{}

func (dailyInventoryProvider) Query(_ context.Context, packages []advisory.MappedPackage) (advisory.ProviderResult, error) {
	result := advisory.ProviderResult{Provider: "osv", State: advisory.ProviderAvailable}
	for _, pkg := range packages {
		if pkg.Identity.Version == "8.10.1" || pkg.Identity.Version == "8.10.2" {
			result.Findings = append(result.Findings, advisory.Finding{
				Identity: pkg.Identity, AdvisoryID: "CVE-2099-1020", Severity: "LOW", Source: "osv.dev", AffectedRange: "[]", MappingConfidence: advisory.ConfidenceCurated,
			})
		}
	}
	return result, nil
}
