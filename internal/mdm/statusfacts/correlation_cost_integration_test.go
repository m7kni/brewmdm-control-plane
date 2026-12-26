package statusfacts_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	exports "github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

// TestCorrelationCostMeasurement is an opt-in local measurement, not a latency
// regression threshold. Setup and forced GC are outside timed intervals. Its
// row-count checks prevent accidentally measuring an empty correlation fixture.
func TestCorrelationCostMeasurement(t *testing.T) {
	if os.Getenv("L251_COST_MEASURE") != "1" {
		t.Skip("local synthetic-fleet measurement: set L251_COST_MEASURE=1")
	}
	deadline := time.Now().Add(12 * time.Minute)
	if testDeadline, ok := t.Deadline(); ok && testDeadline.Add(-5*time.Second).Before(deadline) {
		deadline = testDeadline.Add(-5 * time.Second)
	}
	effectiveTimeout := time.Until(deadline)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	files := fstest.MapFS{}
	paths, err := filepath.Glob("../../../db/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path) // #nosec G304 -- fixed repository schema glob.
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Base(path)] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	var pgVersion string
	if err := h.ApplicationPool().QueryRow(ctx, "SELECT version()").Scan(&pgVersion); err != nil {
		t.Fatal(err)
	}
	t.Logf("METADATA utc=%s go=%s os=%s arch=%s gomaxprocs=%d postgres=%s fleet_cap=512 packages_per_endpoint=96 repetitions=3 effective_timeout=%s sampler=1ms", time.Now().UTC().Format(time.RFC3339Nano), runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0), pgVersion, effectiveTimeout)
	t.Log("LIMITATIONS synthetic serial workload; no concurrent requests generated; external host/container load is uncontrolled. HeapAlloc sampling targets 1ms but scheduling and ReadMemStats can miss peaks and perturb latency; process-wide allocation/heap includes sampler, runtime and pools, excludes RSS and PostgreSQL memory. Post-GC reachable heap is not exact in-operation peak retained memory. Service preview is not an HTTP rejection proof.")
	actor := uuid.New()
	if _, err := rolefixture.Create(ctx, h.ApplicationPool(), rolefixture.RoleSpec{UserID: actor, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	packages := make([]map[string]string, 96)
	for i := range packages {
		packages[i] = map[string]string{"identifier": fmt.Sprintf("synthetic.package.%03d", i), "name": strings.Repeat("n", 80), "version": "1", "state": "installed"}
	}
	payload, err := json.Marshal(map[string]any{"StatusItems": map[string]any{"device.operating-system.version": "26.0", "package.list": packages}, "Errors": []any{}, "FullReport": true})
	if err != nil {
		t.Fatal(err)
	}
	endpoints := make([]uuid.UUID, 0, 512)
	config := h.ApplicationPool().Config()
	counter := &queryCounter{}
	config.ConnConfig.Tracer = counter
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer traced.Close()
	var session uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `INSERT INTO sessions(user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,'general',decode(repeat('cd',32),'hex'),decode(repeat('ef',32),'hex'),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours') RETURNING id`, actor).Scan(&session); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	t.Log("CSV operation,fleet,repeat,queries,latency_ns,baseline_heap_bytes,sampled_peak_heap_bytes,retained_heap_bytes,total_alloc_bytes,result_count,result_json_bytes,outcome")
	for _, size := range []int{1, 32, 128, 512} {
		for len(endpoints) < size {
			id, enrolment, channel := uuid.New(), uuid.New(), "cost-"+uuid.NewString()
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, enrolment, channel); err != nil {
				t.Fatal(err)
			}
			if err := engine.Enable(ctx, enrolment, "cost-measurement"); err != nil {
				t.Fatal(err)
			}
			// Ingest through the current signer and authentication-generation checks.
			signerDER := seedCanonicalStatusSigner(ctx, t, h, channel)
			if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signerDER, Endpoint: "status", Data: payload}); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,$2,'test','active',clock_timestamp(),$3,'macos','/opt/homebrew')`, id, id.String(), actor); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, uuid.New(), channel, id); err != nil {
				t.Fatal(err)
			}
			endpoints = append(endpoints, id)
		}
		var storedBytes int64
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT sum(octet_length(device_facts::text)) FROM mdm_enrolment_device_facts`).Scan(&storedBytes); err != nil {
			t.Fatal(err)
		}
		t.Logf("FIXTURE fleet=%d input_report_bytes=%d total_projection_json_bytes=%d", size, len(payload), storedBytes)
		for repeat := 1; repeat <= 3; repeat++ {
			tx, err := traced.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
			if err != nil {
				t.Fatal(err)
			}
			counter.count.Store(0)
			var facts map[uuid.UUID]statusfacts.EnrolmentFacts
			sample := measureCorrelationCost(func() { facts, err = statusfacts.ReadCorrelatedMany(ctx, tx, endpoints) })
			queries := counter.count.Load()
			if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
				t.Fatal(rollbackErr)
			}
			if err != nil || len(facts) != size {
				t.Fatalf("real population %d returned %d: %v", size, len(facts), err)
			}
			for _, id := range endpoints {
				doc := facts[id].DeviceFacts
				found := false
				for _, item := range doc.Items {
					if item.StatusItem == "package.list" {
						var records []json.RawMessage
						if item.State != "reported" || json.Unmarshal(item.Value, &records) != nil || len(records) != 96 {
							t.Fatal("fixture lost reported package payload")
						}
						found = true
					}
				}
				if !found {
					t.Fatal("fixture missing package list")
				}
			}
			encoded, err := json.Marshal(facts)
			if err != nil {
				t.Fatal(err)
			}
			sample.log(t, "reader", size, repeat, queries, len(facts), len(encoded), "ok")
			runtime.KeepAlive(facts)
		}
		// Tiny service limits do not authorize a smaller reader workload. This is a
		// real group preview, not a replacement for HTTP response-budget evidence.
		service := groups.NewService(traced, groups.Limits{PageItems: 1, CursorUTF8Bytes: 4096, ResponseBytes: 128, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 1})
		var preview groups.PreviewResult
		counter.count.Store(0)
		sample := measureCorrelationCost(func() {
			preview, err = service.Preview(ctx, groups.PreviewInput{UserID: actor.String(), SessionID: session.String(), Rule: groups.Rule{Predicate: &groups.Predicate{Fact: "ddm.device.operating-system.version", Op: "equals", Value: "26.0"}}})
		})
		queries := counter.count.Load()
		if err != nil || len(preview.EndpointIDs) != size {
			t.Fatalf("group fixture %d: %+v %v", size, preview, err)
		}
		encoded, err := json.Marshal(preview)
		if err != nil {
			t.Fatal(err)
		}
		sample.log(t, "preview_service_limits_128B_1target", size, 1, queries, len(preview.EndpointIDs), len(encoded), "ok")
		runtime.KeepAlive(preview)
		exportService, err := exports.NewService(traced)
		if err != nil {
			t.Fatal(err)
		}
		var job exports.Job
		counter.count.Store(0)
		sample = measureCorrelationCost(func() {
			job, err = exportService.Create(ctx, actor.String(), fmt.Sprintf("cost-export-%d", size), exports.Devices)
		})
		queries = counter.count.Load()
		outcome := "ok"
		bytes := 0
		if err != nil {
			outcome = err.Error()
		} else {
			artifact, openErr := exportService.Open(ctx, actor.String(), job.ID, "json")
			if openErr != nil {
				t.Fatal(openErr)
			}
			bytes = int(artifact.Size)
			if job.RowCount != int64(size) {
				t.Fatal("export row count differs from fixture")
			}
		}
		sample.log(t, "export", size, 1, queries, int(job.RowCount), bytes, outcome)
		if err != nil {
			t.Fatalf("%d-endpoint export failed: %v", size, err)
		}
		if size == 512 {
			// The shipped limit now fits this fleet. Keep the refusal proof
			// against the original 10 MiB budget on the same documents.
			limits, err := adminapi.ExportLimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			limits.ArtifactBytes = 10 << 20
			if int64(bytes) <= limits.ArtifactBytes {
				t.Fatal("the fleet no longer exceeds the test export budget")
			}
			bounded, err := exports.NewService(traced, exports.WithLimits(limits))
			if err != nil {
				t.Fatal(err)
			}
			if rejected, err := bounded.Create(ctx, actor.String(), "cost-export-over-budget", exports.Devices); !errors.Is(err, exports.ErrTooLarge) || rejected != (exports.Job{}) {
				t.Fatalf("over-budget export = %+v, %v, want no job and ErrTooLarge", rejected, err)
			}
		}
		runtime.KeepAlive(job)
	}
}

type correlationCostSample struct {
	elapsed                             time.Duration
	baseline, peak, retained, allocated uint64
}

// HeapAlloc is sampled while the operation runs; it is NOT peak live retention.
// The final forced-GC sample keeps the caller-held result reachable and measures
// retained Go heap (including pools/runtime), not PostgreSQL or process RSS.
func measureCorrelationCost(run func()) correlationCostSample {
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	stop := make(chan struct{})
	done := make(chan uint64)
	go func() {
		peak := before.HeapAlloc
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			if stats.HeapAlloc > peak {
				peak = stats.HeapAlloc
			}
			select {
			case <-stop:
				done <- peak
				return
			case <-ticker.C:
			}
		}
	}()
	started := time.Now()
	run()
	elapsed := time.Since(started)
	close(stop)
	peak := <-done
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if after.HeapAlloc > peak {
		peak = after.HeapAlloc
	}
	runtime.GC()
	var retained runtime.MemStats
	runtime.ReadMemStats(&retained)
	return correlationCostSample{elapsed: elapsed, baseline: before.HeapAlloc, peak: peak, retained: retained.HeapAlloc, allocated: after.TotalAlloc - before.TotalAlloc}
}

func (sample correlationCostSample) log(t *testing.T, operation string, size, repeat int, queries int64, count, bytes int, outcome string) {
	t.Helper()
	t.Logf("CSV %s,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%q", operation, size, repeat, queries, sample.elapsed.Nanoseconds(), sample.baseline, sample.peak, sample.retained, sample.allocated, count, bytes, outcome)
}
