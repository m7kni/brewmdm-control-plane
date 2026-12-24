package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

// A static group with the most devices it may hold can be made, changed, read,
// listed, exported, planned and applied, whatever kind of devices they are and
// with the longest serial numbers. One device more is refused, and nothing is
// saved.
func TestAFullStaticGroupIsUsableEverywhere(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	display, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	budgets, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	limits := fleetconfig.ServerLimits()
	full := limits.MaximumTargets
	maximum := uint64(full) // #nosec G115 -- a positive count from the limits authority.
	pool := f.h.ApplicationPool()
	service := groups.NewService(pool, groups.Limits{PageItems: display.PageItems, CursorUTF8Bytes: display.CursorUTF8Bytes, ResponseBytes: display.ResponseBytes,
		NameUTF8Bytes: display.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: display.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: maximum})
	reads, err := fleetconfig.NewService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	writes, err := fleetconfig.NewApplyService(pool, limits, f.tokens, service, f.brews, f.policy, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	f.router = f.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.Service = reads
		config.FleetConfigApply.Service = writes
	})
	console := chi.NewRouter()
	if err := MountDeviceGroupRoutes(console, DeviceGroupRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: f.owner}, Service: service, ExpectedOrigin: endpointTestOrigin,
		IngressBytes: display.ResponseBytes, CursorUTF8Bytes: display.CursorUTF8Bytes, ResponseBytes: display.ResponseBytes,
		NameUTF8Bytes: display.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: display.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: maximum}); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// One device more than a group may hold, of each kind. Every serial number
	// has the most characters that the server stores.
	exec(`CREATE TABLE fixture_device AS SELECT kind,number,gen_random_uuid() AS enrolment,gen_random_uuid() AS endpoint,kind||'-'||number AS channel,rpad(kind||number||'X',127,'0') AS serial
 FROM generate_series(1,$1::integer) AS number CROSS JOIN (VALUES ('AGENT'),('AGENTLESS')) AS kinds(kind)`, full+1)
	exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) SELECT channel,'macOS','26.0','macos','Mac',gen_random_uuid(),serial FROM fixture_device`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) SELECT enrolment,channel,channel,'device',true,1,'fixture.topic','fixture-magic','aa',true FROM fixture_device`)
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) SELECT endpoint,'Mac '||number,'test','active',$1,clock_timestamp(),'macos','/opt/homebrew' FROM fixture_device WHERE kind='AGENT'`, f.owner.UserID)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) SELECT gen_random_uuid(),channel,endpoint,'verified','verified','{}',sha256('fixture'),clock_timestamp() FROM fixture_device WHERE kind='AGENT'`)
	exec(`ANALYZE`)
	column := func(kind, name string) (values []string) {
		t.Helper()
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT array_agg(`+name+`::text ORDER BY number) FROM fixture_device WHERE kind=$1`, kind).Scan(&values); err != nil {
			t.Fatal(err)
		}
		return values
	}
	agents, agentSerials := column("AGENT", "endpoint"), column("AGENT", "serial")
	agentless, agentlessSerials := column("AGENTLESS", "enrolment"), column("AGENTLESS", "serial")
	saved := func() (revisions, memberships int) {
		t.Helper()
		if err := pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM device_group_revisions),(SELECT count(*) FROM device_group_memberships)+(SELECT count(*) FROM device_group_enrolment_memberships)`).Scan(&revisions, &memberships); err != nil {
			t.Fatal(err)
		}
		return revisions, memberships
	}
	unchanged := func(what string, act func()) {
		t.Helper()
		revisions, memberships := saved()
		act()
		if nowRevisions, nowMemberships := saved(); nowRevisions != revisions || nowMemberships != memberships {
			t.Errorf("%s was refused but saved %d revisions and %d memberships", what, nowRevisions-revisions, nowMemberships-memberships)
		}
	}
	browser := func(method, path, key string, body any, want int) []byte {
		t.Helper()
		var request *http.Request
		if body == nil {
			request = endpointSecretOwnerRequest(method, path, "")
			request.Body = nil
			request.Header.Del("Content-Type")
		} else {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			request = endpointSecretOwnerRequest(method, path, string(raw))
			request.Header.Set("Idempotency-Key", key)
		}
		response := httptest.NewRecorder()
		start := time.Now()
		console.ServeHTTP(response, request.WithContext(f.ctx))
		t.Logf("%s %s: %d, %d bytes, %s", method, key, response.Code, response.Body.Len(), time.Since(start))
		if response.Code != want {
			t.Fatalf("%s %s = %d %.300s, want %d", method, path, response.Code, response.Body, want)
		}
		return response.Body.Bytes()
	}
	config := func(route, secret, key string, body []byte, want int) []byte {
		t.Helper()
		start := time.Now()
		response := f.post(route, secret, key, body, nil)
		t.Logf("%s: %d bytes in, %d out, %s", route, len(body), response.Body.Len(), time.Since(start))
		if response.Code != want {
			t.Fatalf("%s = %d %.300s, want %d", route, response.Code, response.Body, want)
		}
		// The command-line client refuses an answer over this size.
		if uint64(response.Body.Len()) > budgets.TransportBytes || uint64(len(body)) > budgets.TransportBytes { // #nosec G115 -- lengths are not negative.
			t.Fatalf("%s took %d bytes and answered %d, over %d", route, len(body), response.Body.Len(), budgets.TransportBytes)
		}
		return response.Body.Bytes()
	}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	const groupsPath = "/api/v1/device-groups"
	half := full / 2
	for _, fleet := range []struct {
		name              string
		agents, agentless int
	}{{"agents", full, 0}, {"agentless", 0, full}, {"mixed", half, full - half}} {
		// The devices after the first fill the group. The last one is spare.
		first, extra := agents[:fleet.agents], agents[len(agents)-1:]
		others := agentless[:fleet.agentless]
		name := "Full " + fleet.name
		body := func(expected uint64, endpoints, enrolments []string) map[string]any {
			fields := map[string]any{"name": name, "endpointIds": endpoints, "enrolmentIds": enrolments}
			if expected != 0 {
				fields["expectedRevision"] = expected
			}
			return fields
		}
		read := func(raw []byte) (id string, revision uint64) {
			t.Helper()
			var answer groups.CurrentDetail
			if err := json.Unmarshal(raw, &answer); err != nil {
				t.Fatal(err)
			}
			if got := answer.Result.Revision; len(got.EndpointIDs) != fleet.agents || len(got.MDMMembers) != fleet.agentless {
				t.Fatalf("%s lists %d agents and %d agentless devices, want %d and %d", name, len(got.EndpointIDs), len(got.MDMMembers), fleet.agents, fleet.agentless)
			}
			return answer.Result.Group.ID, answer.Result.Revision.Revision
		}
		unchanged("making "+name+" with one device too many", func() {
			browser(http.MethodPost, groupsPath, "over-"+fleet.name, body(0, append(slices.Clone(first), extra...), others), http.StatusBadRequest)
			browser(http.MethodPost, groupsPath, "over-agentless-"+fleet.name, body(0, first, append(slices.Clone(others), agentless[full])), http.StatusBadRequest)
		})
		id, revision := read(browser(http.MethodPost, groupsPath, "create-"+fleet.name, body(0, first, others), http.StatusCreated))
		path := groupsPath + "/" + id
		unchanged("changing "+name+" to one device too many", func() {
			browser(http.MethodPost, path+"/revisions", "revise-over-"+fleet.name, body(revision, append(slices.Clone(first), extra...), others), http.StatusBadRequest)
			if fleet.agentless > 0 {
				// The request does not name the agentless members that it keeps.
				kept := map[string]any{"name": name, "endpointIds": append(slices.Clone(first), extra...), "expectedRevision": revision}
				browser(http.MethodPost, path+"/revisions", "revise-kept-"+fleet.name, kept, http.StatusConflict)
			}
		})
		name += " renamed"
		_, revision = read(browser(http.MethodPost, path+"/revisions", "revise-"+fleet.name, body(revision, first, others), http.StatusOK))
		current := browser(http.MethodGet, path, "", nil, http.StatusOK)
		read(current)
		var numbered struct {
			Revision groups.Revision `json:"revision"`
		}
		if err := json.Unmarshal(browser(http.MethodGet, fmt.Sprintf("%s/revisions/%d", path, revision), "", nil, http.StatusOK), &numbered); err != nil {
			t.Fatal(err)
		}
		if got := len(numbered.Revision.EndpointIDs) + len(numbered.Revision.MDMMembers); got != full {
			t.Errorf("revision %d of %s lists %d devices, want %d", revision, name, got, full)
		}
		var page groups.Page
		if err := json.Unmarshal(browser(http.MethodGet, groupsPath, "", nil, http.StatusOK), &page); err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(page.Items, func(group groups.Group) bool { return group.ID == id && group.MemberCount == maximum }) {
			t.Errorf("the list does not show %s with %d members", name, full)
		}
		t.Logf("%s: the answer takes %d of %d bytes", name, len(current), display.ResponseBytes)

		// An export names agents by id, and a group with an agentless device by
		// serial number. Either plans no change.
		key := "imported-staticgroup-" + id
		scope := fleetconfig.Scope{Mode: "partial", Keys: []string{key}}
		exported := encode(fleetconfig.ExportRequest{SourceRevision: strings.Repeat("a", 40), Scope: scope})
		var tree fleetconfig.ExportResponse
		if err := json.Unmarshal(config("export", f.export.Secret, "", exported, http.StatusOK), &tree); err != nil {
			t.Fatal(err)
		}
		same := fleetconfig.PlanRequest{Root: tree.Root, Files: tree.Files}
		var unchangedPlan fleetconfig.Plan
		if err := json.Unmarshal(config("plan", f.plan.Secret, "", encode(same), http.StatusOK), &unchangedPlan); err != nil || len(unchangedPlan.Entries) != 1 || unchangedPlan.Entries[0].Action != "noop" {
			t.Fatalf("plan of the export = %d entries, %v, want one that changes nothing", len(unchangedPlan.Entries), err)
		}

		// Git makes the same group by serial number, reads it back unchanged and
		// empties it again.
		key = "full-" + fleet.name
		scope = fleetconfig.Scope{Mode: "partial", Keys: []string{key}}
		serials := append(slices.Clone(agentSerials[:fleet.agents]), agentlessSerials[:fleet.agentless]...)
		named := func(serials []string) fleetconfig.PlanRequest {
			return f.bundle(scope, applyResource{"StaticGroup", key, map[string]any{"name": "Git " + fleet.name, "serialNumbers": serials}})
		}
		planned := func(bundle fleetconfig.PlanRequest, action string) fleetconfig.Plan {
			t.Helper()
			var plan fleetconfig.Plan
			if err := json.Unmarshal(config("plan", f.plan.Secret, "", encode(bundle), http.StatusOK), &plan); err != nil || len(plan.Entries) != 1 || plan.Entries[0].Action != action {
				t.Fatalf("plan of %s has %d entries, %v, want one %s", key, len(plan.Entries), err, action)
			}
			return plan
		}
		unchanged("planning "+key+" with one device too many", func() {
			config("plan", f.plan.Secret, "", encode(named(append(slices.Clone(serials), agentSerials[full]))), http.StatusBadRequest)
		})
		for _, step := range []struct {
			action  string
			serials []string
		}{{"create", serials}, {"update", []string{}}} {
			bundle := named(step.serials)
			config("apply", f.apply.Secret, step.action+"-"+uuid.NewString(), applyBody(bundle, planned(bundle, step.action)), http.StatusOK)
			var members int
			if err := pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM device_group_memberships AS m WHERE m.group_id=g.id AND m.revision=g.current_revision)+(SELECT count(*) FROM device_group_enrolment_memberships AS m WHERE m.group_id=g.id AND m.revision=g.current_revision) FROM device_groups AS g WHERE g.name=$1`, "Git "+fleet.name).Scan(&members); err != nil || members != len(step.serials) {
				t.Fatalf("%s left %d members in %s, %v, want %d", step.action, members, key, err, len(step.serials))
			}
			planned(bundle, "noop")
		}
	}
}
