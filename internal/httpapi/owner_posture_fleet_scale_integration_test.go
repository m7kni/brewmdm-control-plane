package httpapi

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

type postureStatementCounter struct{ statements atomic.Int64 }

func (counter *postureStatementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.statements.Add(1)
	return ctx
}
func (*postureStatementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Five times the devices one page lists: the counts and a benchmark cover every
// one of them, and following nextCursor lists each exactly once.
func TestPostureReadsCoverAFleetOfFiveThousandDevices(t *testing.T) {
	t.Parallel()
	const macs, phones = 4000, 1000
	h := startLedgerSchemaHarness(t)
	ctx := t.Context()
	owner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	seed, err := h.MigrationPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// One Mac in four reports its firewall off.
	for _, statement := range []string{
		`CREATE TEMP TABLE seeded AS SELECT gen_random_uuid() AS id, gen_random_uuid() AS command, gen_random_uuid() AS endpoint, gen_random_uuid() AS generation, n, n <= 4000 AS mac FROM generate_series(1, 5000) AS n`,
		`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) SELECT 'scale-'||n, CASE WHEN mac THEN 'macOS' ELSE 'iOS' END, '27.0', CASE WHEN mac THEN 'macos' ELSE 'ios' END, CASE WHEN mac THEN 'Mac' ELSE 'iPhone' END, generation FROM seeded`,
		`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,topic,push_magic,token_hex,token_update_tally,last_seen_at) SELECT id,'scale-'||n,'scale-'||n,'device',true,false,'topic','magic','aa',1,clock_timestamp()-interval '1 hour' FROM seeded`,
		`INSERT INTO mdm_device_os_observations(device_channel_id,os_version,observed_at,authentication_generation,source_kind,source_id) SELECT 'scale-'||n,'27.0',clock_timestamp(),generation,'authenticate',generation FROM seeded`,
		`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) SELECT command,command::text,'SecurityInfo','payload',clock_timestamp()+interval '1 hour' FROM seeded WHERE mac`,
		`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
 SELECT id,command,'SecurityInfo','SecurityInfo/SecurityInfo/'||fact.path,fact.value,clock_timestamp()-interval '1 hour' FROM seeded
 CROSS JOIN LATERAL (VALUES ('SystemIntegrityProtectionEnabled','true'::jsonb),('FDE_Enabled','true'::jsonb),
  ('FirewallSettings',jsonb_build_object('schemaVersion',1,'state','reported','settings',jsonb_build_object('FirewallEnabled',n % 4 <> 0)))) AS fact(path,value) WHERE mac`,
		`WITH queued AS (INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT gen_random_uuid(),id,command,1,'acknowledged' FROM seeded WHERE mac RETURNING id,enrolment_id,command_id)
 INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) SELECT id,enrolment_id,command_id,'Acknowledged','result' FROM queued`,
		`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) SELECT endpoint,'scale-'||n,'production','active',(SELECT user_id FROM access_assignments WHERE role='owner' LIMIT 1),clock_timestamp(),'macos','/opt/homebrew' FROM seeded WHERE mac`,
		`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) SELECT gen_random_uuid(),'scale-'||n,endpoint,'verified','verified','{}',sha256('fixture'),clock_timestamp() FROM seeded WHERE mac`,
		`DROP TABLE seeded`,
		`ANALYZE`,
	} {
		if _, err := seed.Exec(ctx, statement); err != nil {
			t.Fatalf("%v: %s", err, statement)
		}
	}
	seed.Release()
	counter := &postureStatementCounter{}
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	sources, err := adminapi.BenchmarkSourceLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := posture.NewService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	releases, refused := benchmark.Published()
	if len(releases) == 0 {
		t.Fatalf("no shipped benchmark: %+v", refused)
	}
	benchmarks, err := benchmark.NewService(pool, service, releases, refused, sources, limits.OperationTimeout)
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewRouter(RouterConfig{ReleaseVersion: "posture-scale-test", Ready: fleetHTTPReady{},
		Posture: &PostureRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: owner}, Service: service, Benchmarks: benchmarks, ExpectedOrigin: ownerEnrollmentTestOrigin}})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string, target any) {
		t.Helper()
		counter.statements.Store(0)
		started := time.Now()
		response := updateLatestServe(router, updateLatestRequest(http.MethodGet, path, "", true))
		t.Logf("GET %s: %d, %d bytes, %d statements, %s", path, response.Code, response.Body.Len(), counter.statements.Load(), time.Since(started).Round(time.Millisecond))
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, response.Code, response.Body)
		}
		if err := json.Unmarshal(response.Body.Bytes(), target); err != nil {
			t.Fatal(err)
		}
	}

	var report struct{ Macs int }
	get(postureBenchmarksPath+"/revisions/"+strings.TrimPrefix(releases[0].Revision.ID(), "sha256:")+"/fleet", &report)
	if report.Macs != macs {
		t.Errorf("the benchmark counts %d Macs, want %d", report.Macs, macs)
	}

	type fleetPage struct {
		Complete   bool
		Counts     map[string]int
		NextCursor *string
		Devices    []struct {
			EnrolmentID string
			DeviceID    *string
			Verdict     struct{ State posture.State }
		}
	}
	var page fleetPage
	get(postureDevicesPath, &page)
	var agent, phone, endpoint string
	want := map[string]posture.State{}
	counted, total := page.Counts, 0
	for _, count := range counted {
		total += count
	}
	if total != macs+phones {
		t.Errorf("the counts cover %d devices, want %d", total, macs+phones)
	}
	members := map[posture.State]string{posture.StateCompliant: "compliant", posture.StateNonCompliant: "nonCompliant", posture.StateStale: "stale", posture.StateUnknown: "unknown", posture.StateEvaluationError: "evaluationError"}
	listed, listedTotal, last := map[string]int{}, 0, ""
	for _, member := range members {
		listed[member] = 0
	}
	for {
		for _, device := range page.Devices {
			if device.EnrolmentID <= last {
				t.Fatalf("%s is listed after %s", device.EnrolmentID, last)
			}
			if device.DeviceID != nil && endpoint == "" {
				agent, endpoint = device.EnrolmentID, *device.DeviceID
				want[agent] = device.Verdict.State
			} else if device.DeviceID == nil && phone == "" {
				phone = device.EnrolmentID
				want[phone] = device.Verdict.State
			}
			last = device.EnrolmentID
			listed[members[device.Verdict.State]]++
			listedTotal++
		}
		if page.Complete != (page.NextCursor == nil) {
			t.Fatalf("a page of %d devices is complete %v and has a cursor: %v", len(page.Devices), page.Complete, page.NextCursor != nil)
		}
		if page.NextCursor == nil {
			break
		}
		next := *page.NextCursor
		page = fleetPage{}
		get(postureDevicesPath+"?cursor="+next, &page)
		if page.Counts != nil {
			t.Fatalf("a later page counts again: %v", page.Counts)
		}
	}
	if listedTotal != macs+phones || !maps.Equal(listed, counted) {
		t.Fatalf("the pages list %d devices %v, the counts say %v", listedTotal, listed, counted)
	}
	if counted["nonCompliant"] < macs/4 {
		t.Fatalf("counts = %v, want every Mac with its firewall off non-compliant", counted)
	}

	// Pick one linked agent and one MDM-only enrolment. The selected page
	// must agree with both full verdicts and count only those two, once.
	if agent == "" || phone == "" {
		t.Fatal("missing mixed fleet")
	}
	var linked, mismatched fleetPage
	get(postureDevicesPath+"?deviceId="+endpoint, &linked)
	if len(linked.Devices) != 1 || linked.Devices[0].EnrolmentID != agent || linked.Devices[0].Verdict.State != want[agent] {
		t.Fatal("agent selection lost its linked enrolment")
	}
	get(postureDevicesPath+"?deviceId="+phone+"&enrolmentId="+endpoint, &mismatched)
	if len(mismatched.Devices) != 0 || !mismatched.Complete {
		t.Fatal("selection crossed identity namespaces")
	}
	selected := postureDevicesPath + "?deviceId=" + endpoint + "&enrolmentId=" + phone + "&enrolmentId=" + agent + "&limit=1"
	var first, second fleetPage
	get(selected, &first)
	if len(first.Devices) != 1 || first.NextCursor == nil || first.Complete {
		t.Fatal("missing selected continuation")
	}
	get(selected+"&cursor="+*first.NextCursor, &second)
	if len(second.Devices) != 1 || second.NextCursor != nil || !second.Complete || second.Counts != nil {
		t.Fatal("wrong selected continuation")
	}
	sum := 0
	for _, n := range first.Counts {
		sum += n
	}
	if sum != 2 || first.Devices[0].EnrolmentID >= second.Devices[0].EnrolmentID ||
		first.Devices[0].Verdict.State != want[first.Devices[0].EnrolmentID] || second.Devices[0].Verdict.State != want[second.Devices[0].EnrolmentID] {
		t.Fatal("selected posture differs from fleet")
	}
}
