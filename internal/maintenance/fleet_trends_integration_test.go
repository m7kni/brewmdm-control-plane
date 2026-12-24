package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func TestRuntimeRecordsDailyFleetTrends(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	dependencies := testRuntimeDependencies(t)
	dependencies.Pool = pool
	runtime, err := NewRuntime(ProtocolRuntimeSettings(), dependencies)
	if err != nil {
		t.Fatal(err)
	}
	// Claim only the trend domain, through the same scheduler the serving runtime uses.
	scheduler := runtime.runner.(*Scheduler)
	domain := Domain("fleet_trends")
	if scheduler.tasks[domain] == nil {
		t.Fatal("the maintenance runtime does not schedule fleet trends")
	}
	scheduler.domainList = []Domain{domain}
	run := func() {
		t.Helper()
		if ran, err := scheduler.RunOnce(ctx); !ran || err != nil {
			t.Fatalf("RunOnce() = %t, %v", ran, err)
		}
	}
	read := func(metric, dimension string) (int64, bool) {
		t.Helper()
		var count int64
		var found bool
		if err := pool.QueryRow(ctx, `SELECT COALESCE(max(count), -1), count(*) = 1 FROM daily_fleet_trends WHERE metric = $1 AND dimension = $2`, metric, dimension).Scan(&count, &found); err != nil {
			t.Fatal(err)
		}
		return count, found
	}
	run()
	for _, pair := range [][2]string{{"posture", "unknown"}, {"liveness", "never-seen"}} {
		if count, found := read(pair[0], pair[1]); !found || count != 0 {
			t.Fatalf("empty observed fleet %v = %d, %t; want observed zero", pair, count, found)
		}
	}
	if _, found := read("vulnerabilities", "open"); found {
		t.Fatal("a missing provider refresh must not be persisted as observed zero")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at)
SELECT $1, 'osv', 'available', now(), now(), now()`, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE maintenance_domain_cursors SET next_due_at = clock_timestamp() WHERE domain = 'fleet_trends'`); err != nil {
		t.Fatal(err)
	}
	run()
	if count, found := read("liveness", "never-seen"); !found || count != 0 {
		t.Fatalf("same-day retry duplicated the series: %d, %t", count, found)
	}
	if count, found := read("vulnerabilities", "open"); !found || count != 0 {
		t.Fatalf("available refresh with no findings = %d, %t; want observed zero", count, found)
	}
	var complete bool
	if err := pool.QueryRow(ctx, `SELECT COALESCE(completeness = 'complete' AND reported_count = 0, false)
		FROM daily_fleet_trends WHERE metric='vulnerabilities' AND dimension='open'`).Scan(&complete); err != nil || !complete {
		t.Fatalf("legacy refresh in an empty fleet did not record a complete zero: %v", err)
	}
}

func TestDailyVulnerabilityTrendUsesCurrentEnrolmentAndCompleteEvidence(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"checkout", "missing-list", "never-reported", "app-added-after-refresh", "partial-positive", "partial-zero", "unavailable-provider", "uninstall"} {
		t.Run(scenario, func(t *testing.T) {
			h := startMaintenanceSchema(t)
			ctx, pool := t.Context(), h.ApplicationPool()
			owner := seedRetentionPolicyOwner(ctx, t, h)
			enrolment := uuid.New()
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := pool.Exec(ctx, query, args...); err != nil {
					t.Fatal(err)
				}
			}
			exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES('fixture-mac','macos','Mac',gen_random_uuid())`)
			exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'fixture-mac','fixture-mac','device','fixture','fixture','a0',true,1)`, enrolment)
			forgetList := func() {
				t.Helper()
				exec(`DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1 AND request_type='InstalledApplicationList'`, enrolment)
			}
			list := func(bundle, version string, position int) {
				t.Helper()
				forgetList()
				command, queue := uuid.New(), uuid.New()
				exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','fixture',clock_timestamp()+interval '1 hour')`, command, command.String())
				exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,$4,'acknowledged')`, queue, enrolment, command, position)
				exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','fixture')`, queue, enrolment, command)
				apps := []any{}
				if bundle != "" {
					apps = append(apps, map[string]any{"Identifier": bundle, "ShortVersion": version})
				}
				raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": apps})
				if err != nil {
					t.Fatal(err)
				}
				facts, err := inventory.ProjectForTarget("InstalledApplicationList", raw, mdmschema.Target{OS: "macOS"})
				if err != nil {
					t.Fatal(err)
				}
				for _, fact := range facts {
					value, err := json.Marshal(fact.Value)
					if err != nil {
						t.Fatal(err)
					}
					exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES
					 ($1,$2,'InstalledApplicationList',$3,$4::jsonb,clock_timestamp())`, enrolment, command, fact.Path, value)
				}
			}
			refresh := func(partial bool, want int) {
				t.Helper()
				service := advisory.NewService(pool, advisory.NewCuratedMapper(), dailyAdvisoryProvider{partial: partial})
				if receipt, err := service.Refresh(ctx); err != nil || receipt.FindingCount != want {
					t.Fatalf("refresh findings = %d, %v; want %d", receipt.FindingCount, err, want)
				}
			}
			capture := func(wantLevel string, wantCount, wantReported int64) time.Time {
				t.Helper()
				if err := captureFleetTrends(ctx, pool); err != nil {
					t.Fatal(err)
				}
				var count, reported int64
				var level string
				var observedAt time.Time
				err := pool.QueryRow(ctx, `SELECT COALESCE(completeness,'legacy'), COALESCE(count,-1),
				 COALESCE(reported_count,-1), observed_at
				 FROM daily_fleet_trends WHERE metric='vulnerabilities' AND dimension='open'`).Scan(&level, &count, &reported, &observedAt)
				if errors.Is(err, pgx.ErrNoRows) {
					t.Fatalf("daily capture left no row; want %s observation", wantLevel)
				}
				if err != nil || level != wantLevel || count != wantCount || reported != wantReported {
					t.Fatalf("daily observation = %s, total %d, reported %d (%v); want %s, total %d, reported %d", level, count, reported, err, wantLevel, wantCount, wantReported)
				}
				return observedAt
			}
			firstRefresh := func() advisory.FindingTrendPoint {
				t.Helper()
				trend, err := advisory.NewReadService(pool, 10).OpenFindingTrend(ctx, owner)
				if err != nil || len(trend.Items) == 0 || trend.Items[0].OpenFindings != 1 {
					t.Fatalf("first refresh no longer reports one finding: %#v, %v", trend, err)
				}
				return trend.Items[0]
			}
			latestRefresh := func(observation, completeness string, reported uint64) {
				t.Helper()
				trend, err := advisory.NewReadService(pool, 10).OpenFindingTrend(ctx, owner)
				if err != nil || len(trend.Items) == 0 {
					t.Fatalf("trend unavailable: %#v, %v", trend, err)
				}
				point := trend.Items[len(trend.Items)-1]
				raw, err := json.Marshal(point)
				if err != nil {
					t.Fatal(err)
				}
				var wire struct{ Completeness string }
				if err := json.Unmarshal(raw, &wire); err != nil {
					t.Fatal(err)
				}
				if wire.Completeness != completeness || point.OpenFindings != reported {
					t.Fatalf("%s: refresh got completeness %q and %d reported; want %q and %d", observation, wire.Completeness, point.OpenFindings, completeness, reported)
				}
			}
			if scenario == "never-reported" || scenario == "app-added-after-refresh" {
				// A refresh with no assessments is not evidence that this enrolled Mac is clean.
				refresh(false, 0)
				if scenario == "app-added-after-refresh" {
					list("org.mozilla.firefox", "2.9", 1)
				}
				recordedAt := capture("missing", -1, -1)
				if scenario == "never-reported" {
					list("org.mozilla.firefox", "3.0", 1)
					refresh(false, 0)
					latestRefresh("first conclusive inventory", "complete", 0)
				} else {
					refresh(false, 1)
					latestRefresh("newly assessed app", "complete", 1)
				}
				if after := capture("missing", -1, -1); !after.Equal(recordedAt) {
					t.Fatalf("later assessment rewrote the daily missing observation: %s, want %s", after, recordedAt)
				}
				return
			}
			list("org.mozilla.firefox", "2.9", 1)
			refresh(false, 1)
			original := firstRefresh()
			switch scenario {
			case "checkout":
				refresh(true, 1)
				exec(`UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, enrolment)
				capture("complete", 0, 0)
				latestRefresh("after checkout", "partial", 1)
			case "missing-list":
				forgetList()
				refresh(false, 0)
				capture("missing", -1, -1)
				latestRefresh("missing list", "missing", 0)
				var transition string
				if err := pool.QueryRow(ctx, `SELECT transition_kind FROM advisory_finding_transitions WHERE device_id=$1 ORDER BY transition_sequence DESC LIMIT 1`, enrolment).Scan(&transition); err != nil || transition != "detected" {
					t.Fatalf("missing list closed the episode: %q, %v", transition, err)
				}
			case "partial-positive":
				// The same finding appears on two refreshes. Capture the latest answer, not their sum.
				refresh(true, 1)
				latestRefresh("partial provider answer", "partial", 1)
				capture("partial", -1, 1)
			case "partial-zero":
				list("org.mozilla.firefox", "3.0", 2)
				refresh(true, 0)
				latestRefresh("partial provider answer with no findings", "partial", 0)
				capture("partial", -1, 0)
			case "unavailable-provider":
				service := advisory.NewService(pool, advisory.NewCuratedMapper(), dailyAdvisoryProvider{unavailable: true})
				if receipt, err := service.Refresh(ctx); err != nil || receipt.ProviderState != advisory.ProviderUnavailable {
					t.Fatalf("expected an unavailable provider refresh: %#v, %v", receipt, err)
				}
				capture("missing", -1, -1)
			case "uninstall":
				// A live, explicitly empty answer establishes that the app was removed.
				list("", "", 2)
				refresh(false, 0)
				latestRefresh("explicit empty list", "complete", 0)
				var uninstall string
				if err := pool.QueryRow(ctx, `SELECT resolution_reason FROM advisory_finding_transitions WHERE device_id=$1 ORDER BY transition_sequence DESC LIMIT 1`, enrolment).Scan(&uninstall); err != nil || uninstall != "uninstalled" {
					t.Fatalf("empty list resolution = %q, %v; want uninstalled", uninstall, err)
				}
				recordedAt := capture("complete", 0, 0)
				// Remove the resolved transition history before reading the old refresh again.
				for range 2 {
					var swept int64
					if err := pool.QueryRow(ctx, `SELECT sweep_advisory_finding_transitions(clock_timestamp()+interval '1 minute', 10)`).Scan(&swept); err != nil || swept != 1 {
						t.Fatalf("swept transitions = %d, %v; want 1", swept, err)
					}
				}
				list("org.mozilla.firefox", "2.9", 3)
				refresh(false, 1)
				if observedAt := capture("complete", 0, 0); !observedAt.Equal(recordedAt) {
					t.Fatalf("repeated daily capture changed the recorded observation: %s, want %s", observedAt, recordedAt)
				}
				list("org.mozilla.firefox", "3.0", 4)
				refresh(false, 0)
				latestRefresh("conclusive clean answer", "complete", 0)
				var reason string
				if err := pool.QueryRow(ctx, `SELECT resolution_reason FROM advisory_finding_transitions WHERE device_id=$1 ORDER BY transition_sequence DESC LIMIT 1`, enrolment).Scan(&reason); err != nil || reason != "no_longer_reported" {
					t.Fatalf("clean refresh resolution = %q, %v; want no_longer_reported", reason, err)
				}
			}
			if current := firstRefresh(); current != original {
				t.Fatalf("later fleet changes rewrote the first refresh: got %#v, want %#v", current, original)
			}
		})
	}
}

func TestDailyVulnerabilityTrendWithUnreportedAgentInventory(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedRetentionPolicyOwner(ctx, t, h)
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints
		(id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1, 'fixture-agent', 'test', 'active', $2, clock_timestamp(), 'macos', '/opt/homebrew')`, uuid.New(), owner.UserID); err != nil {
		t.Fatal(err)
	}
	service := advisory.NewService(pool, advisory.NewCuratedMapper(), dailyAdvisoryProvider{})
	if _, err := service.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := captureFleetTrends(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var missing bool
	if err := pool.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(completeness='missing' AND count IS NULL AND reported_count IS NULL)
		FROM daily_fleet_trends WHERE metric='vulnerabilities'`).Scan(&missing); err != nil || !missing {
		t.Fatalf("unreported agent inventory did not record one missing observation: %v", err)
	}
}

type dailyAdvisoryProvider struct{ partial, unavailable bool }

func (provider dailyAdvisoryProvider) Query(_ context.Context, packages []advisory.MappedPackage) (advisory.ProviderResult, error) {
	if provider.unavailable {
		return advisory.ProviderResult{Provider: "nvd", State: advisory.ProviderUnavailable}, nil
	}
	result := advisory.ProviderResult{Provider: "nvd", State: advisory.ProviderAvailable, Incomplete: map[advisory.PackageIdentity]struct{}{}}
	for _, pkg := range packages {
		if provider.partial {
			result.Incomplete[pkg.Identity] = struct{}{}
		}
		if pkg.Identity.Version != "2.9" {
			continue
		}
		result.Findings = append(result.Findings, advisory.Finding{
			Identity: pkg.Identity, AdvisoryID: "CVE-2099-1020", Severity: "LOW", Source: "nvd.nist.gov", AffectedRange: "[]", MappingConfidence: advisory.ConfidenceCurated,
		})
	}
	return result, nil
}
