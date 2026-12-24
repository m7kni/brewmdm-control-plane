package groups

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/micromdm/plist"
)

func TestMDMGroupFactsPreviewAndResolve(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	fleet := newAgentlessFixture(f.ctx, t, f.h)
	phone := fleet.device("ios", "iPhone", "iOS")
	pad := fleet.device("ios", "iPad", "iOS")
	mac := fleet.device("macos", "Mac", "macOS")
	checkedOut := fleet.device("ios", "iPhone", "iOS")
	f.exec(`UPDATE mdm_enrolments SET checked_out=true,enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, checkedOut.enrolment)
	f.exec(`UPDATE mdm_devices SET os_version='25.4',model_identifier='iPhone17,1' WHERE device_channel_id=$1`, phone.channel)
	seedMDMGroupOSObservation(f, phone.channel)
	f.exec(`UPDATE mdm_devices SET model_identifier='iPad16,1' WHERE device_channel_id=$1`, pad.channel)
	seedMDMGroupOSObservation(f, pad.channel)
	seedMDMGroupOSObservation(f, mac.channel)
	f.exec(`UPDATE mdm_enrolments SET supervised=NULL,last_seen_at=clock_timestamp()-interval '2 days' WHERE id=$1`, phone.enrolment)
	f.exec(`UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, mac.enrolment)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET ade=true WHERE id=$1`, pad.enrolment); err != nil {
		t.Fatal(err)
	}
	seedMDMGroupObservation(f, mac.enrolment, "SecurityInfo", "SecurityInfo/SecurityInfo/FDE_Enabled", `false`)
	seedMDMGroupObservation(f, pad.enrolment, "InstalledApplicationList", "InstalledApplicationList/InstalledApplicationList", `{"schemaVersion":1,"state":"reported","observedCount":1,"items":[{"Identifier":"com.example.reader"}]}`)
	seedMDMGroupObservation(f, phone.enrolment, "InstalledApplicationList", "InstalledApplicationList/InstalledApplicationList", `{"schemaVersion":1,"state":"reported","observedCount":0,"items":[]}`)
	seedMDMGroupObservations(f, mac.enrolment, "InstalledApplicationList", map[string]any{
		inventory.InstalledApplicationsPath + "/0/Identifier": "com.example.reader",
		inventory.InstalledApplicationsPath + "/0/Installing": false,
	})

	cases := []struct {
		name    string
		rule    Rule
		want    []string
		unknown int
	}{
		{"phone platform", predicateRule("platform", "equals", "ios"), []string{phone.enrolment.String()}, 0},
		{"pad platform", predicateRule("platform", "equals", "ipados"), []string{pad.enrolment.String()}, 0},
		{"ordered version", predicateRule("os_version", "less_than", "26"), []string{phone.enrolment.String()}, 0},
		{"model list", predicateRule("hardware_model", "one_of", "iPhone17,1\niPad16,1"), []string{phone.enrolment.String(), pad.enrolment.String()}, 1},
		{"model pattern", predicateRule("hardware_model", "matches", `^iPad[0-9]+,1$`), []string{pad.enrolment.String()}, 1},
		{"last contact", predicateRule("last_seen_age", "greater_than", "86400"), []string{phone.enrolment.String()}, 0},
		{"supervision unknown survives negation", not(predicateRule("supervised", "equals", "true")), []string{mac.enrolment.String()}, 1},
		{"enrolment type", predicateRule("enrolment_type", "equals", "device"), []string{phone.enrolment.String(), pad.enrolment.String(), mac.enrolment.String()}, 0},
		{"ADE", predicateRule("ade_enrolled", "equals", "true"), []string{pad.enrolment.String()}, 0},
		{"FileVault off", predicateRule("filevault_on", "equals", "false"), []string{mac.enrolment.String()}, 2},
		{"app installed", predicateRule("installed_app", "present", "com.example.reader"), []string{pad.enrolment.String(), mac.enrolment.String()}, 0},
		{"app absent", predicateRule("installed_app", "absent", "com.example.reader"), []string{phone.enrolment.String()}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			preview, err := service.Preview(f.ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: tc.rule})
			want := PreviewCounts{Matching: len(tc.want), NotMatching: 3 - len(tc.want) - tc.unknown, Unknown: tc.unknown}
			if err != nil || preview.Counts != want || !slices.Equal(sortedStrings(preview.AgentlessEnrolmentIDs), sortedStrings(tc.want)) || len(preview.EndpointIDs) != 0 {
				t.Fatalf("preview = %+v, %v; want counts %+v and enrolments %v", preview, err, want, tc.want)
			}
		})
	}
	created, err := service.Create(f.ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "MDM rule fixture", IdempotencyDigest: testDigest("mdm-group"), RequestFingerprint: testDigest("mdm-group-request")})
	if err != nil {
		t.Fatal(err)
	}
	rule := cases[1].rule
	if err := service.SetRule(f.ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	revision, changed, err := service.Evaluate(f.ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || !changed || !slices.Equal(revision.AgentlessEnrolmentIDs, []string{pad.enrolment.String()}) {
		t.Fatalf("evaluated revision = %+v, changed %t, error %v; want only the iPad", revision, changed, err)
	}
}

func TestMDMGroupFactsRefuseUnprovenAnswers(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	fleet := newAgentlessFixture(f.ctx, t, f.h)
	mac := fleet.device("macos", "Mac", "macOS")
	pad := fleet.device("ios", "iPad", "iOS")
	phone := fleet.device("ios", "iPhone", "iOS")
	seedMDMGroupObservation(f, mac.enrolment, "SecurityInfo", "SecurityInfo/SecurityInfo/FDE_Enabled", `null`)
	// Leave the app observation after its acknowledgement is withdrawn, as on reauthentication.
	seedMDMGroupObservation(f, pad.enrolment, "InstalledApplicationList", "InstalledApplicationList/InstalledApplicationList", `{"schemaVersion":1,"state":"reported","observedCount":0,"items":[]}`)
	f.exec(`DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, pad.enrolment)
	f.exec(`UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, phone.enrolment)
	seedMDMGroupObservation(f, phone.enrolment, "InstalledApplicationList", "InstalledApplicationList/InstalledApplicationList", `{"schemaVersion":1,"state":"reported","observedCount":0,"items":[]}`)
	f.exec(`UPDATE mdm_devices SET os_version='unknown' WHERE device_channel_id=$1`, mac.channel)

	for _, rule := range []Rule{
		not(predicateRule("filevault_on", "equals", "true")),
		predicateRule("installed_app", "absent", "com.example.reader"),
	} {
		preview, err := service.Preview(f.ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: rule})
		if err != nil || preview.Counts != (PreviewCounts{Unknown: 3}) {
			t.Errorf("%+v: preview = %+v, %v; want all unknown", rule, preview, err)
		}
	}
	rule := Rule{All: []Rule{predicateRule("platform", "equals", "macos"), predicateRule("os_version", "less_than", "26")}}
	if preview, err := service.Preview(f.ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: rule}); err != nil || preview.Counts != (PreviewCounts{NotMatching: 2, Unknown: 1}) {
		t.Errorf("malformed observed version preview = %+v, %v", preview, err)
	}
	groupsOnly := f.customRole(authz.DeviceGroupsRead)
	if _, err := service.Preview(f.ctx, PreviewInput{UserID: groupsOnly.UserID, SessionID: groupsOnly.ID, Rule: predicateRule("filevault_on", "equals", "false")}); !errors.Is(err, ErrForbidden) {
		t.Errorf("group read without fleet read: %v, want forbidden", err)
	}
}

func TestMDMGroupOSVersionRequiresCurrentObservation(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	mac := newAgentlessFixture(f.ctx, t, f.h).device("macos", "Mac", "macOS")
	older := predicateRule("os_version", "less_than", "27")
	seedMDMGroupOSObservation(f, mac.channel) // the fixture starts at 26.0
	f.wantCounts(service, owner, "version observed in prior generation", older, PreviewCounts{Matching: 1})

	// The same enabled enrolment can survive reauthentication and TokenUpdate.
	// Its cached version remains; neither a mismatched witness nor a cleared
	// one can answer the rule in the new authentication generation.
	f.exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, mac.channel)
	f.wantCounts(service, owner, "previous generation witness retained", older, PreviewCounts{Unknown: 1})
	f.exec(`DELETE FROM mdm_device_os_observations WHERE device_channel_id=$1`, mac.channel)
	f.wantCounts(service, owner, "cached scalar after witness cleared", older, PreviewCounts{Unknown: 1})
	f.wantCounts(service, owner, "negation after witness cleared", not(older), PreviewCounts{Unknown: 1})

	f.exec(`UPDATE mdm_devices SET os_version='27.1' WHERE device_channel_id=$1`, mac.channel)
	seedMDMGroupOSObservation(f, mac.channel)
	f.wantCounts(service, owner, "version observed in current generation", older, PreviewCounts{NotMatching: 1})
	f.wantCounts(service, owner, "exact observed value", predicateRule("os_version", "equals", "27.1"), PreviewCounts{Matching: 1})
	f.exec(`UPDATE mdm_devices SET os_version='26.1' WHERE device_channel_id=$1`, mac.channel)
	f.wantCounts(service, owner, "current witness cannot attest a different scalar", older, PreviewCounts{Unknown: 1})

	f.exec(`DELETE FROM mdm_device_os_observations WHERE device_channel_id=$1`, mac.channel)
	f.exec(`UPDATE mdm_devices SET os_version='unknown' WHERE device_channel_id=$1`, mac.channel)
	seedMDMGroupOSObservation(f, mac.channel)
	f.wantCounts(service, owner, "invalid value under inequality", predicateRule("os_version", "not_equals", "27.1"), PreviewCounts{Unknown: 1})
}

func TestMDMGroupMacApplicationRequiresInstalledEvidence(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	mac := newAgentlessFixture(f.ctx, t, f.h).device("macos", "Mac", "macOS")
	// The last app reports no Installing value, so it may still be downloading.
	apps := make([]map[string]any, 3)
	for i := range apps {
		apps[i] = map[string]any{
			"Identifier": fmt.Sprintf("com.example.app%d", i), "Name": "Example app",
			"ShortVersion": "1.0", "Version": "1", "BundleSize": 1, "Installing": true,
		}
	}
	apps[0]["Installing"] = false
	apps[1]["Installing"] = []string{"false"} // malformed and discarded by the scalar projection
	delete(apps[2], "Installing")
	raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": apps})
	if err != nil {
		t.Fatal(err)
	}
	projected, err := inventory.Project("InstalledApplicationList", raw)
	if err != nil {
		t.Fatal(err)
	}
	values := make(map[string]any, len(projected))
	for _, fact := range projected {
		values[fact.Path] = fact.Value
	}
	path := inventory.InstalledApplicationsPath + "/2"
	unstated, ok := values[path+"/Identifier"].(string)
	if !ok || values[path+"/Installing"] != nil {
		t.Fatal("fixture did not project an app identifier without its Installing value")
	}
	seedMDMGroupObservations(f, mac.enrolment, "InstalledApplicationList", values)

	for _, identifier := range []string{unstated, "com.example.app1"} {
		for _, op := range []string{"present", "absent"} {
			f.wantCounts(service, owner, op+" "+identifier, predicateRule("installed_app", op, identifier), PreviewCounts{Unknown: 1})
		}
	}
	f.wantCounts(service, owner, "explicitly installed", predicateRule("installed_app", "present", "com.example.app0"), PreviewCounts{Matching: 1})
	f.wantCounts(service, owner, "absence disproved", predicateRule("installed_app", "absent", "com.example.app0"), PreviewCounts{NotMatching: 1})
}

func TestMDMGroupTextRuleValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		op, value string
		valid     bool
	}{
		{"one_of", "first\nsecond", true}, {"one_of", "first\n\nsecond", false},
		{"matches", `^Mac[0-9]+,1$`, true}, {"matches", `[`, false},
		{"matches", `(a)\1`, false},
	} {
		_, err := CanonicalizeRule(predicateRule("hardware_model", tc.op, tc.value))
		if tc.valid && err != nil || !tc.valid && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s %q: got %v, valid=%t", tc.op, tc.value, err, tc.valid)
		}
	}
}

func seedMDMGroupOSObservation(f inventoryFixture, deviceChannel string) {
	f.t.Helper()
	f.exec(`INSERT INTO mdm_device_os_observations(device_channel_id,os_version,observed_at,authentication_generation,source_kind,source_id)
 SELECT device_channel_id,os_version,clock_timestamp(),authentication_generation,'authenticate',authentication_generation
 FROM mdm_devices WHERE device_channel_id=$1`, deviceChannel)
}

func seedMDMGroupObservation(f inventoryFixture, enrolment uuid.UUID, request, path, value string) {
	f.t.Helper()
	seedMDMGroupObservations(f, enrolment, request, map[string]any{path: json.RawMessage(value)})
}

func seedMDMGroupObservations(f inventoryFixture, enrolment uuid.UUID, request string, values map[string]any) {
	f.t.Helper()
	encoded, err := json.Marshal(values)
	if err != nil {
		f.t.Fatal(err)
	}
	command, queue := uuid.New(), uuid.New()
	f.exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,decode('01','hex'),clock_timestamp()+interval '1 hour')`, command, uuid.NewString(), request)
	f.exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,(SELECT COALESCE(max(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'acknowledged')`, queue, enrolment, command)
	f.exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged',decode('01','hex'))`, queue, enrolment, command)
	f.exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
 SELECT $1,$2,$3,key,value,clock_timestamp() FROM jsonb_each($4::jsonb)`, enrolment, command, request, encoded)
}
