package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

const exportMembersRevision = "0123456789abcdef0123456789abcdef01234567"

// An export writes a static group that holds an agentless device by serial
// number, and importing it gives the group the same members again. A group whose
// members the export cannot name exactly is refused by name, never shortened.
func TestFleetExportCarriesEveryStaticGroupMember(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	mac := func(serial string) string {
		t.Helper()
		id, observation := f.endpoint(), uuid.New()
		exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,now(),now(),$3,jsonb_build_object('hardware',jsonb_build_object('serialNumber',$4::text)))`, observation, id, bytes.Repeat([]byte{0x44}, 32), serial)
		exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,now(),now())`, id, observation)
		return id
	}
	// An empty serial is one that the device did not report.
	phone := func(serial string) string {
		t.Helper()
		id := uuid.New()
		channel := "export-phone-" + id.String()
		exec(`INSERT INTO mdm_devices(device_channel_id,serial_number,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,nullif($2,''),'ios','iPhone','iOS','26.1',gen_random_uuid())`, channel, serial)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, id, channel)
		return id.String()
	}
	create := func(name string, endpoints, enrolments []string) string {
		t.Helper()
		result, err := f.groups.Create(f.ctx, groups.CreateInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Name: name, EndpointIDs: endpoints, EnrolmentIDs: enrolments, IdempotencyDigest: digestOf("create " + name), RequestFingerprint: digestOf("fingerprint " + name)})
		if err != nil {
			t.Fatal(err)
		}
		return result.Group.ID
	}
	members := func(id string) []string {
		t.Helper()
		var got []string
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT coalesce(array_agg(m.id ORDER BY m.id),'{}') FROM device_groups g JOIN LATERAL (
SELECT endpoint_id::text AS id FROM device_group_memberships WHERE group_id=g.id AND revision=g.current_revision
UNION ALL SELECT enrolment_id::text FROM device_group_enrolment_memberships WHERE group_id=g.id AND revision=g.current_revision) m ON true WHERE g.id=$1`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	export := func(scope fleetconfig.Scope) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(fleetconfig.ExportRequest{SourceRevision: exportMembersRevision, Scope: scope})
		if err != nil {
			t.Fatal(err)
		}
		return f.post("export", f.export.Secret, "", body, nil)
	}
	only := func(id string) fleetconfig.Scope {
		return fleetconfig.Scope{Mode: "partial", Keys: []string{"imported-staticgroup-" + id}}
	}

	agents := []string{mac("EXAMPLE-MAC-1"), f.endpoint()}
	slices.Sort(agents)
	namedMac, firstPhone, secondPhone := mac("EXAMPLE-MAC-2"), phone("EXAMPLE-PHONE-1"), phone("example-phone-2")
	for _, test := range []struct {
		name                  string
		endpoints, enrolments []string
		spec                  string
	}{
		// This form is older than agentless members. Its bytes must not change.
		{"Agents", agents, []string{}, `{"name":"Agents","members":["` + strings.Join(agents, `","`) + `"]}`},
		{"Agentless", []string{}, []string{firstPhone, secondPhone}, `{"name":"Agentless","serialNumbers":["EXAMPLE-PHONE-1","EXAMPLE-PHONE-2"]}`},
		{"Both", []string{namedMac}, []string{firstPhone}, `{"name":"Both","serialNumbers":["EXAMPLE-MAC-2","EXAMPLE-PHONE-1"]}`},
	} {
		id := create(test.name, test.endpoints, test.enrolments)
		t.Run(test.name, func(t *testing.T) {
			before := members(id)
			response := export(only(id))
			if response.Code != http.StatusOK {
				t.Fatalf("export = %d %s", response.Code, response.Body)
			}
			var tree fleetconfig.ExportResponse
			if err := json.Unmarshal(response.Body.Bytes(), &tree); err != nil || len(tree.Files) != 1 {
				t.Fatalf("export holds %d files, %v, want one", len(tree.Files), err)
			}
			document, err := base64.StdEncoding.DecodeString(tree.Files[0].ContentBase64)
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf(`{"apiVersion":"config.brewmdm.io/v2","kind":"StaticGroup","key":"imported-staticgroup-%s","desiredState":"present","spec":%s}`, id, test.spec)
			if string(document) != want {
				t.Fatalf("export wrote\n%s\nwant\n%s", document, want)
			}
			bundle := fleetconfig.PlanRequest{Root: tree.Root, Files: tree.Files}
			if plan := f.planOf(bundle); len(plan.Entries) != 1 || plan.Entries[0].Action != "noop" {
				t.Fatalf("plan of the unchanged export = %+v", plan.Entries)
			}
			if _, err := f.groups.ReviseAt(f.ctx, groups.ReviseInput{UserID: f.owner.UserID, SessionID: f.owner.ID, GroupID: id, Name: test.name, EndpointIDs: []string{}, EnrolmentIDs: []string{}, IdempotencyDigest: digestOf("empty " + id), RequestFingerprint: digestOf("empty fingerprint " + id)}, 1); err != nil {
				t.Fatal(err)
			}
			plan := f.planOf(bundle)
			if len(plan.Entries) != 1 || plan.Entries[0].Action != "update" {
				t.Fatalf("plan for the emptied group = %+v", plan.Entries)
			}
			if applied := f.post("apply", f.apply.Secret, "export-members-"+id, applyBody(bundle, plan), nil); applied.Code != http.StatusOK {
				t.Fatalf("apply = %d %s", applied.Code, applied.Body)
			}
			if after := members(id); !slices.Equal(after, before) {
				t.Fatalf("the import gave the group %v, want %v", after, before)
			}
		})
	}

	// Each of these groups also has a member that can be named, so a shortened
	// export would look complete.
	retired, joined := phone("EXAMPLE-RETIRED"), phone("EXAMPLE-JOINED")
	agent := f.endpoint()
	mac("EXAMPLE-SHARED")
	for _, test := range []struct {
		name, member, reason string
		change               func()
	}{
		{"No serial", phone(""), "no usable serial number", nil},
		{"Shared serial", phone("EXAMPLE-SHARED"), "more than one device", nil},
		{"Left management", retired, "left management", func() {
			exec(`UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, retired)
		}},
		{"Gained an agent", joined, "now has an agent", func() {
			exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) SELECT gen_random_uuid(),device_channel_id,$2,'verified','verified','{}',sha256('fixture'),clock_timestamp() FROM mdm_enrolments WHERE id=$1`, joined, agent)
		}},
	} {
		id := create(test.name, []string{namedMac}, []string{test.member})
		if test.change != nil {
			test.change()
		}
		t.Run(test.name, func(t *testing.T) {
			response := export(only(id))
			var refusal struct{ Error, Cause string }
			if err := json.Unmarshal(response.Body.Bytes(), &refusal); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusUnprocessableEntity || refusal.Error != "unrepresentable-resource" {
				t.Fatalf("export = %d %s, want a refusal", response.Code, response.Body)
			}
			for _, part := range []string{`"` + test.name + `"`, "imported-staticgroup-" + id, test.reason} {
				if !strings.Contains(refusal.Cause, part) {
					t.Errorf("the refusal does not say %q: %s", part, refusal.Cause)
				}
			}
			if strings.Contains(response.Body.String(), "EXAMPLE-") {
				t.Errorf("the refusal shows a serial number: %s", response.Body)
			}
		})
	}
	if response := export(fleetconfig.Scope{Mode: "complete"}); response.Code != http.StatusUnprocessableEntity {
		t.Errorf("complete export = %d, want a refusal while a group cannot be named", response.Code)
	}
	t.Run("report each omitted member without replacing the group", func(t *testing.T) {
		suggested, missing := phone("EXAMPLE-SUGGESTED"), phone("")
		unidentified := f.endpoint()
		id := create("Review these members", []string{namedMac, unidentified}, []string{secondPhone, suggested, missing})
		exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) SELECT gen_random_uuid(),device_channel_id,$2,'high','high','{}',sha256('fixture'),clock_timestamp() FROM mdm_enrolments WHERE id=$1`, suggested, f.endpoint())
		before := members(id)
		body, err := json.Marshal(map[string]any{"sourceRevision": exportMembersRevision, "scope": fleetconfig.Scope{Mode: "complete"}, "reportOmissions": true})
		if err != nil {
			t.Fatal(err)
		}
		response := f.post("export", f.export.Secret, "", body, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("export with omissions = %d %s", response.Code, response.Body)
		}
		var tree fleetconfig.ExportResponse
		if err := json.Unmarshal(response.Body.Bytes(), &tree); err != nil {
			t.Fatal(err)
		}
		report, err := tree.OmittedMembers()
		if err != nil || len(report) != 5 || len(report["imported-staticgroup-"+id]) != 3 {
			t.Fatalf("CLI omissions = %+v, %v", report, err)
		}
		if len(tree.Files) != 8 {
			t.Fatalf("exported %d groups, want all eight", len(tree.Files))
		}
		found := false
		for _, file := range tree.Files {
			raw, err := base64.StdEncoding.DecodeString(file.ContentBase64)
			if err != nil {
				t.Fatal(err)
			}
			var group struct {
				Key  string
				Spec struct {
					SerialNumbers  []string
					OmittedMembers []struct{ Kind, ID, Reason string }
				}
			}
			if err := json.Unmarshal(raw, &group); err != nil {
				t.Fatal(err)
			}
			if group.Key != "imported-staticgroup-"+id {
				continue
			}
			found = true
			if !slices.Equal(group.Spec.SerialNumbers, []string{"EXAMPLE-MAC-2", "EXAMPLE-PHONE-2"}) {
				t.Fatalf("uncertain member exported or certain member lost: %s", raw)
			}
			want := map[string]string{suggested: "enrolment:unconfirmed agent report", missing: "enrolment:no usable serial number", unidentified: "endpoint:no usable serial number"}
			for _, item := range group.Spec.OmittedMembers {
				if want[item.ID] != item.Kind+":"+item.Reason {
					t.Errorf("wrong omission %+v, want %v", item, want)
				}
				delete(want, item.ID)
			}
			if len(want) > 0 {
				t.Errorf("silent omissions %v", want)
			}
		}
		if !found {
			t.Fatal("missing mixed group")
		}
		bundle := fleetconfig.PlanRequest{Root: tree.Root, Files: tree.Files}
		plan := f.planOf(bundle)
		if len(plan.Entries) != len(tree.Files) {
			t.Fatalf("plan lost groups: %+v", plan.Entries)
		}
		for _, entry := range plan.Entries {
			if entry.Action != "noop" {
				t.Fatalf("would change membership: %+v", entry)
			}
		}
		if applied := f.post("apply", f.apply.Secret, "keep-members-"+id, applyBody(bundle, plan), nil); applied.Code != http.StatusOK {
			t.Fatalf("apply = %d %s", applied.Code, applied.Body)
		}
		if after := members(id); !slices.Equal(before, after) {
			t.Fatalf("applying the export changed %v to %v", before, after)
		}
		// Resolving the suggestion must not turn a stale export into an edit.
		exec(`DELETE FROM mdm_agent_device_correlations WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, suggested)
		raw, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}
		stale := f.post("plan", f.plan.Secret, "", raw, nil)
		if stale.Code != http.StatusUnprocessableEntity || !strings.Contains(stale.Body.String(), "omitted members") {
			t.Fatalf("stale export = %d %s", stale.Code, stale.Body)
		}

	})

}

// The export of more than 100,000 memberships holds every one. The groups are small
// because the fault was in the total over all of them.
func TestFleetExportHoldsManyStaticGroups(t *testing.T) {
	t.Parallel()
	const devices, count = 1500, 67
	f := newFleetApplyFixture(t)
	service, err := fleetconfig.NewService(f.h.ApplicationPool(), fleetconfig.Limits{MaximumTargets: devices})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.AdminPool().Exec(f.ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) SELECT gen_random_uuid(),'Mac '||number,'test','active',$1,now(),'macos','/opt/homebrew' FROM generate_series(1,$2::integer) AS number`, f.owner.UserID, devices); err != nil {
		t.Fatal(err)
	}
	// addGroups makes the groups numbered from first to last, each with every device.
	// The fixture is large, so it skips the per-row triggers.
	addGroups := func(first, last int) {
		t.Helper()
		seed, err := f.h.AdminPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = seed.Rollback(f.ctx) }()
		if _, err := seed.Exec(f.ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
			t.Fatal(err)
		}
		if _, err := seed.Exec(f.ctx, `WITH added AS (
INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) SELECT gen_random_uuid(),'Group '||number,1,$1,now(),now() FROM generate_series($2::integer,$3::integer) AS number RETURNING id,name,created_by_user_id
), revised AS (
INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,1,name,sha256('fixture'),created_by_user_id,now() FROM added
) INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) SELECT added.id,1,e.id FROM added CROSS JOIN managed_endpoints AS e`, f.owner.UserID, first, last); err != nil {
			t.Fatal(err)
		}
		if err := seed.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := f.h.AdminPool().Exec(f.ctx, `ANALYZE`); err != nil {
			t.Fatal(err)
		}
	}
	addGroups(1, count)
	var want []string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT array_agg(id::text ORDER BY id) FROM managed_endpoints`).Scan(&want); err != nil || len(want) != devices {
		t.Fatalf("seeded %d devices, %v", len(want), err)
	}
	service.UseReadTimeout(5 * time.Minute)
	server := httptest.NewTLSServer(f.composeWith(false, func(config *RouterConfig) { config.FleetConfig.Service = service }))
	defer server.Close()
	client, err := fleetclient.New(server.URL, f.export.Secret, server.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	request := fleetconfig.ExportRequest{SourceRevision: exportMembersRevision, Scope: fleetconfig.Scope{Mode: "complete"}}
	tree, err := client.Export(f.ctx, request)
	if err != nil {
		t.Fatalf("export of %d memberships: %v", devices*count, err)
	}
	if len(tree.Files) != count {
		t.Fatalf("export holds %d groups, want %d", len(tree.Files), count)
	}
	for _, file := range tree.Files {
		raw, err := base64.StdEncoding.DecodeString(file.ContentBase64)
		if err != nil {
			t.Fatal(err)
		}
		var document struct {
			Spec struct{ Members []string }
		}
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(document.Spec.Members, want) {
			t.Fatalf("%s holds %d members that are not the %d seeded", file.Path, len(document.Spec.Members), devices)
		}
	}

	// By id, 216,000 members cannot fit in one bundle of 8 MiB.
	addGroups(count+1, 144)
	_, err = client.Export(f.ctx, request)
	var refusal fleetclient.APIError
	if !errors.As(err, &refusal) || refusal.Status != http.StatusUnprocessableEntity || !strings.Contains(refusal.Cause, "Export them in parts") {
		t.Fatalf("export of more than one bundle holds = %v, want a refusal that says how to export", err)
	}
}
