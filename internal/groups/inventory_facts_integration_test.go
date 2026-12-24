package groups

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	departmentID = "0b7c1e2a-3d4f-4a5b-8c6d-7e8f9a0b1c2d"
	cyclesID     = "1c8d2f3b-4e5a-4b6c-9d7e-8f9a0b1c2d3e"
)

type inventoryFixture struct {
	ctx   context.Context
	t     *testing.T
	h     *testdb.Harness
	owner string
}

func (f inventoryFixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f inventoryFixture) deviceFacts(endpoint, serial string, freeBytes, capacityBytes uint64) {
	f.t.Helper()
	collectedAt := time.Now().UTC().Truncate(time.Second)
	model := "Mac15,6"
	facts := protocol.DeviceFactsV1{
		HashRevision:    "brewmdm.device-facts/v1",
		CollectedAt:     collectedAt.Format(time.RFC3339),
		OperatingSystem: protocol.DeviceOperatingSystemV1{Name: "macOS", Version: "15.6", Build: "24G90"},
		Hardware:        protocol.DeviceHardwareV1{ModelIdentifier: &model, Architecture: "arm64", SerialNumber: &serial, StorageFreeBytes: &freeBytes, StorageCapacityBytes: &capacityBytes},
	}
	raw, err := json.Marshal(facts)
	if err != nil {
		f.t.Fatal(err)
	}
	observation := uuid.NewString()
	f.exec(`INSERT INTO device_fact_observations (id,device_id,collected_at,accepted_at,content_digest,facts) VALUES ($1,$2,$3,clock_timestamp(),$4,$5::jsonb)`, observation, endpoint, collectedAt, testDigest("facts-"+observation), raw)
	f.exec(`INSERT INTO device_fact_heads (device_id,observation_id,collected_at,accepted_at) VALUES ($1,$2,$3,clock_timestamp())`, endpoint, observation, collectedAt)
}

// inventoryWithCask seeds a current inventory with one cask, stored as
// inventory.normalizedPackages stores it, and a latest advisory refresh that
// finds a high-severity advisory in it.
func (f inventoryFixture) inventoryWithCask(endpoint string) {
	f.t.Helper()
	seedDynamicInventory(f.ctx, f.t, f.h, endpoint, "")
	var observation string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1`, endpoint).Scan(&observation); err != nil {
		f.t.Fatal(err)
	}
	f.exec(`INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES ($1,'cask','','firefox',$2,clock_timestamp(),'{"installedVersion":"133.0","pinned":false,"pinnedVersion":null,"autoUpdates":true,"outdated":false,"currentVersion":null}'::jsonb)`, endpoint, observation)
	refresh := uuid.NewString()
	f.exec(`INSERT INTO advisory_refreshes (id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES ($1,'osv','available',clock_timestamp(),clock_timestamp(),clock_timestamp())`, refresh)
	f.exec(`INSERT INTO advisory_package_assessments (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version) VALUES ($1,$2,$3,'cask','','firefox','133.0','findings','test','firefox','curated','fixture','1')`, refresh, endpoint, observation)
	f.exec(`INSERT INTO advisory_findings (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,source,mapping_confidence) VALUES ($1,$2,$3,'cask','','firefox','133.0','OSV-FIXTURE-1','HIGH','[]'::jsonb,'osv.dev','curated')`, refresh, endpoint, observation)
}

func (f inventoryFixture) publishAttributes(publishedAt time.Time) {
	f.t.Helper()
	document, err := json.Marshal(protocol.CustomAttributeDefinitionsV1{HashRevision: "brewmdm.custom-attribute-definitions/v1", Revision: 1, IssuedAt: publishedAt.Format(time.RFC3339), Definitions: []protocol.CustomAttributeDefinitionV1{
		{DefinitionID: departmentID, Name: "Department", ValueType: "string"},
		{DefinitionID: cyclesID, Name: "Battery cycles", ValueType: "integer"},
	}})
	if err != nil {
		f.t.Fatal(err)
	}
	f.exec(`INSERT INTO custom_attribute_definition_sets (id,revision,canonical_document,created_by_user_id,created_at) VALUES ($1,1,$2,$3,$4)`, uuid.New(), document, f.owner, publishedAt)
}

func (f inventoryFixture) attribute(endpoint, definition, valueType, value string, collectedAt time.Time) {
	f.t.Helper()
	f.exec(`INSERT INTO custom_attribute_values (device_id,definition_id,value_type,value,collected_at,accepted_at) VALUES ($1,$2,$3,$4::jsonb,$5,clock_timestamp())
		ON CONFLICT (device_id,definition_id) DO UPDATE SET value=EXCLUDED.value,collected_at=EXCLUDED.collected_at,accepted_at=EXCLUDED.accepted_at`, endpoint, definition, valueType, value, collectedAt)
	f.exec(`INSERT INTO custom_attribute_reports (device_id,collected_at,accepted_at) VALUES ($1,$2,clock_timestamp()) ON CONFLICT (device_id) DO UPDATE SET collected_at=EXCLUDED.collected_at,accepted_at=EXCLUDED.accepted_at`, endpoint, collectedAt)
}

// posture records a sweep verdict and rule results for a device-channel
// enrolment, correlated with endpoint when one is given.
func (f inventoryFixture) posture(enrolment uuid.UUID, verdict string, rules map[string]string) {
	f.t.Helper()
	f.exec(`INSERT INTO posture_verdict_states (enrolment_id,policy_id,state,decisive_state,changed_at,evaluated_at,authentication_generation)
		SELECT enrolment.id,'macos',$2::text,CASE WHEN $2::text IN ('compliant','non-compliant') THEN $2::text END,clock_timestamp(),clock_timestamp(),device.authentication_generation
		FROM mdm_enrolments AS enrolment JOIN mdm_devices AS device USING (device_channel_id) WHERE enrolment.id=$1`, enrolment, verdict)
	for rule, state := range rules {
		f.exec(`INSERT INTO posture_rule_result_states (enrolment_id,rule_id,state,changed_at) VALUES ($1,$2,$3,clock_timestamp())`, enrolment, rule, state)
	}
}

func (f inventoryFixture) correlatedEnrolment(endpoint string) uuid.UUID {
	f.t.Helper()
	channel, enrolment := "inventory-"+uuid.NewString(), uuid.New()
	f.exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES ($1,'macos','Mac','macOS','15.6',gen_random_uuid())`, channel)
	f.exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, enrolment, channel)
	evidence := `{"basis":"complete-current-tuple","tuple":"complete"}`
	f.exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES ($1,$2,$3,'verified','verified',$4::jsonb,$5,clock_timestamp())`, uuid.New(), channel, endpoint, evidence, testDigest(evidence))
	return enrolment
}

// deviceInformation records an acknowledged DeviceInformation answer, read the
// way the device record reads it.
func (f inventoryFixture) deviceInformation(enrolment uuid.UUID, values map[string]string) {
	f.t.Helper()
	command, queue := uuid.New(), uuid.New()
	f.exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation',decode('01','hex'),clock_timestamp()+interval '1 hour')`, command, uuid.NewString())
	f.exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,(SELECT COALESCE(max(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'acknowledged')`, queue, enrolment, command)
	f.exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged',decode('01','hex'))`, queue, enrolment, command)
	for key, value := range values {
		f.exec(`DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path=$2`, enrolment, "DeviceInformation/QueryResponses/"+key)
		f.exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'DeviceInformation',$3,$4::jsonb,clock_timestamp())`, enrolment, command, "DeviceInformation/QueryResponses/"+key, value)
	}
}

func TestInventoryFactsSelectEndpointsAndAgentlessDevicesWithCounts(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	session := seedGroupSession(ctx, t, h, "owner")
	f := inventoryFixture{ctx: ctx, t: t, h: h, owner: session.UserID}
	studio := seedGroupEndpoint(ctx, t, h, session.UserID, "Studio Mac")
	lab := seedGroupEndpoint(ctx, t, h, session.UserID, "Lab Mac")
	f.deviceFacts(studio, "C02TEST", 42_500_000_000, 494_380_000_000)
	f.inventoryWithCask(studio)
	f.posture(f.correlatedEnrolment(studio), "non-compliant", map[string]string{"storage-encryption": "non-compliant", "firewall": "compliant"})
	published := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	f.publishAttributes(published)
	f.attribute(studio, departmentID, "string", `"Engineering"`, published.Add(time.Minute))
	// The lab Mac reports nothing: no device facts, inventory, posture or attributes.

	agentless := newAgentlessFixture(ctx, t, h)
	phone := agentless.device("ios", "iPhone", "iOS")
	f.exec(`UPDATE mdm_devices SET serial_number='F2TEST' WHERE device_channel_id=$1`, phone.channel)
	f.deviceInformation(phone.enrolment, map[string]string{"DeviceName": `"Studio iPhone"`, "AvailableDeviceCapacity": `12.5`, "DeviceCapacity": `128`})
	f.posture(phone.enrolment, "compliant", map[string]string{"storage-encryption": "compliant"})

	service := newGroupService(h)
	department := CustomAttributeFactPrefix + departmentID
	cycles := CustomAttributeFactPrefix + cyclesID
	notSales := predicateRule(department, "equals", "sales")
	for _, test := range []struct {
		name      string
		rule      Rule
		endpoints []string
		agentless bool
		counts    PreviewCounts
	}{
		{"device name", predicateRule("device_name", "contains", "studio"), []string{studio}, true, PreviewCounts{Matching: 2, NotMatching: 1}},
		{"serial number", predicateRule("serial_number", "equals", "c02test"), []string{studio}, false, PreviewCounts{Matching: 1, NotMatching: 1, Unknown: 1}},
		{"available storage", predicateRule("storage_free_gb", "less_than", "50"), []string{studio}, true, PreviewCounts{Matching: 2, Unknown: 1}},
		{"total storage", predicateRule("storage_capacity_gb", "greater_than", "400"), []string{studio}, false, PreviewCounts{Matching: 1, NotMatching: 1, Unknown: 1}},
		{"agent absent", predicateRule("agent_present", "equals", "false"), []string{}, true, PreviewCounts{Matching: 1, NotMatching: 2}},
		{"cask", predicateRule("installed_cask", "present", "firefox"), []string{studio}, false, PreviewCounts{Matching: 1, Unknown: 2}},
		{"open vulnerability", predicateRule("open_vulnerability", "present", "high"), []string{studio}, false, PreviewCounts{Matching: 1, Unknown: 2}},
		{"posture verdict", predicateRule("posture_verdict", "equals", "non-compliant"), []string{studio}, false, PreviewCounts{Matching: 1, NotMatching: 1, Unknown: 1}},
		{"posture rule", predicateRule("posture_rule", "equals", "non-compliant", "storage-encryption"), []string{studio}, false, PreviewCounts{Matching: 1, NotMatching: 1, Unknown: 1}},
		{"custom attribute equals", predicateRule(department, "equals", "engineering"), []string{studio}, false, PreviewCounts{Matching: 1, Unknown: 2}},
		{"custom attribute absent after collection", predicateRule(cycles, "absent", ""), []string{studio}, false, PreviewCounts{Matching: 1, Unknown: 2}},
		{"negated custom attribute never admits an unknown device", Rule{Not: &notSales}, []string{studio}, false, PreviewCounts{Matching: 1, Unknown: 2}},
	} {
		t.Run(test.name, func(t *testing.T) {
			preview, err := service.Preview(ctx, PreviewInput{UserID: session.UserID, SessionID: session.ID, Rule: test.rule})
			if err != nil {
				t.Fatal(err)
			}
			wantAgentless := []string{}
			if test.agentless {
				wantAgentless = []string{phone.enrolment.String()}
			}
			if !reflect.DeepEqual(sortedStrings(preview.EndpointIDs), sortedStrings(test.endpoints)) || !reflect.DeepEqual(preview.AgentlessEnrolmentIDs, wantAgentless) || preview.Counts != test.counts {
				t.Fatalf("preview endpoints=%v agentless=%v counts=%+v; want %v %v %+v", preview.EndpointIDs, preview.AgentlessEnrolmentIDs, preview.Counts, test.endpoints, wantAgentless, test.counts)
			}
		})
	}
	_ = lab
}

// A closed wave keeps matching, for agent endpoints and agentless enrolments
// alike, and the rule editor offers every wave.
func TestMigrationWaveRuleSelectsEndpointsAndAgentlessDevices(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := t.Context()
	session := seedGroupSession(ctx, t, h, "owner")
	f := inventoryFixture{ctx: ctx, t: t, h: h, owner: session.UserID}
	studio := seedGroupEndpoint(ctx, t, h, session.UserID, "Studio Mac")
	seedGroupEndpoint(ctx, t, h, session.UserID, "Lab Mac") // reports no serial number
	f.deviceFacts(studio, "C02TEST", 42_500_000_000, 494_380_000_000)
	agentless := newAgentlessFixture(ctx, t, h)
	phone := agentless.device("ios", "iPhone", "iOS")
	f.exec(`UPDATE mdm_devices SET serial_number='F2TEST' WHERE device_channel_id=$1`, phone.channel)
	wave := uuid.NewString()
	f.exec(`INSERT INTO mdm_migration_waves(id,name,created_by_user_id,created_at,updated_at) VALUES($1,'Pilot',$2,clock_timestamp(),clock_timestamp())`, wave, session.UserID)
	f.exec(`INSERT INTO mdm_migration_wave_devices(wave_id,serial_number,added_by_user_id,added_at) SELECT $1,serial,$2,clock_timestamp() FROM unnest(ARRAY['C02TEST','F2TEST']) AS serial`, wave, session.UserID)
	f.exec(`UPDATE mdm_migration_waves SET closed_at=clock_timestamp(),closed_by_user_id=$2,updated_at=clock_timestamp() WHERE id=$1`, wave, session.UserID)

	service := newGroupService(h)
	preview := func(operator string) PreviewResult {
		t.Helper()
		result, err := service.Preview(ctx, PreviewInput{UserID: session.UserID, SessionID: session.ID, Rule: predicateRule("migration_wave", operator, wave)})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	members := preview("equals")
	if !reflect.DeepEqual(members.EndpointIDs, []string{studio}) || !reflect.DeepEqual(members.AgentlessEnrolmentIDs, []string{phone.enrolment.String()}) || members.Counts != (PreviewCounts{Matching: 2, Unknown: 1}) {
		t.Fatalf("equals = %+v", members)
	}
	if others := preview("not_equals"); len(others.EndpointIDs) != 0 || others.Counts != (PreviewCounts{NotMatching: 2, Unknown: 1}) {
		t.Fatalf("not equals = %+v", others)
	}
	options, err := service.RuleOptions(ctx, session.UserID, session.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(options, func(option PredicateOption) bool { return option.Fact == "migration_wave" })
	if at < 0 || !reflect.DeepEqual(options[at].Choices, []PredicateChoice{{Value: wave, Label: "Pilot (closed)"}}) {
		t.Fatalf("migration wave option = %d %+v", at, options)
	}
}

// "Not equals" on a wave that does not exist would match every device with a
// known serial number, so each writer of a rule refuses it and keeps the old one.
func TestEveryRuleWriterRefusesAMissingMigrationWave(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	actor := uuid.MustParse(owner.UserID)
	wave := uuid.NewString()
	f.exec(`INSERT INTO mdm_migration_waves(id,name,created_by_user_id,created_at,updated_at) VALUES($1,'Pilot',$2,clock_timestamp(),clock_timestamp())`, wave, owner.UserID)
	inTx := func(write func(pgx.Tx) error) error {
		return store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.Serializable}, write)
	}
	create := func(name string, rule Rule) (group uuid.UUID, err error) {
		err = inTx(func(tx pgx.Tx) error {
			group, _, err = service.CreateTx(f.ctx, tx, DefinitionTx{ActorUserID: actor, Name: name, EndpointIDs: []string{}}, &rule)
			return err
		})
		return group, err
	}
	group, err := create("Existing group", predicateRule("platform", "equals", "macos"))
	if err != nil {
		t.Fatal(err)
	}
	stored := func() (rule string) {
		t.Helper()
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT rule::text FROM device_group_rules WHERE group_id=$1`, group).Scan(&rule); err != nil {
			t.Fatal(err)
		}
		return rule
	}
	for _, writer := range []struct {
		name  string
		write func(Rule) error
	}{
		{"browser or agent", func(rule Rule) error {
			return service.SetRule(f.ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group.String(), Rule: rule})
		}},
		{"declarative create", func(rule Rule) error {
			_, err := create("New group", rule)
			return err
		}},
		{"declarative update", func(rule Rule) error {
			return inTx(func(tx pgx.Tx) error { return service.SetRuleTx(f.ctx, tx, group, actor, rule) })
		}},
	} {
		before := stored()
		nested := Rule{Any: []Rule{predicateRule("platform", "equals", "ios"), not(predicateRule("migration_wave", "equals", uuid.NewString()))}}
		for _, rule := range []Rule{predicateRule("migration_wave", "not_equals", uuid.NewString()), nested} {
			if err := writer.write(rule); !errors.Is(err, ErrNotFound) {
				t.Errorf("%s stored a rule naming a missing wave: %v; want not found", writer.name, err)
			}
		}
		if after := stored(); after != before {
			t.Errorf("%s changed the stored rule to %s", writer.name, after)
		}
		if err := writer.write(predicateRule("migration_wave", "not_equals", wave)); err != nil {
			t.Errorf("%s refused an existing wave: %v", writer.name, err)
		}
	}
}

func TestNetworkBatteryAndBackupInventoryRules(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := t.Context()
	session := seedGroupSession(ctx, t, h, "owner")
	f := inventoryFixture{ctx: ctx, t: t, h: h, owner: session.UserID}
	mac := seedGroupEndpoint(ctx, t, h, session.UserID, "Synthetic Mac")
	f.deviceInformation(f.correlatedEnrolment(mac), map[string]string{"HostName": `"synthetic.example.test"`, "BatteryLevel": `0`})
	fleet := newAgentlessFixture(ctx, t, h)
	phone := fleet.device("ios", "iPhone", "iOS")
	stale := fleet.device("ios", "iPhone", "iOS")
	f.deviceInformation(phone.enrolment, map[string]string{"IsCloudBackupEnabled": `false`, "LastCloudBackupDate": `"2026-02-02T12:00:00Z"`, "BatteryLevel": `0.15`})
	f.deviceInformation(stale.enrolment, map[string]string{"BatteryLevel": `0`})
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_inventory_facts SET observed_at=clock_timestamp()-interval '7 days' WHERE enrolment_id=$1`, stale.enrolment); err != nil {
		t.Fatal(err)
	}
	service := newGroupService(h)
	for _, tc := range []struct {
		rule          Rule
		agent, mobile bool
		counts        PreviewCounts
	}{
		{predicateRule("hostname", "equals", "SYNTHETIC.EXAMPLE.TEST"), true, false, PreviewCounts{Matching: 1, Unknown: 2}},
		{predicateRule("battery_level_percent", "less_than", "20"), true, true, PreviewCounts{Matching: 2, Unknown: 1}},
		{predicateRule("icloud_backup_enabled", "equals", "false"), false, true, PreviewCounts{Matching: 1, Unknown: 2}},
		{predicateRule("last_icloud_backup_date", "less_than", "2026-02-03"), false, true, PreviewCounts{Matching: 1, Unknown: 2}},
	} {
		t.Run(tc.rule.Predicate.Fact, func(t *testing.T) {
			preview, err := service.Preview(ctx, PreviewInput{UserID: session.UserID, SessionID: session.ID, Rule: tc.rule})
			if err != nil {
				t.Fatal(err)
			}
			agents, mobiles := []string{}, []string{}
			if tc.agent {
				agents = append(agents, mac)
			}
			if tc.mobile {
				mobiles = append(mobiles, phone.enrolment.String())
			}
			if !reflect.DeepEqual(preview.EndpointIDs, agents) || !reflect.DeepEqual(preview.AgentlessEnrolmentIDs, mobiles) || preview.Counts != tc.counts {
				t.Fatalf("preview = %+v; want endpoints %v, enrolments %v and counts %+v", preview, agents, mobiles, tc.counts)
			}
		})
	}
}

func TestStoragePreviewDistinguishesMissingStaleAndUnsupported(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := t.Context()
	session := seedGroupSession(ctx, t, h, "owner")
	f := inventoryFixture{ctx: ctx, t: t, h: h, owner: session.UserID}
	fleet := newAgentlessFixture(ctx, t, h)
	fresh := fleet.device("ios", "iPhone", "iOS")
	stale := fleet.device("ios", "iPhone", "iOS")
	fleet.device("ios", "iPhone", "iOS") // No observation yet.
	legacy := fleet.device("macos", "Mac", "macOS")
	f.exec(`UPDATE mdm_devices SET os_version='11.7' WHERE device_channel_id=$1`, legacy.channel)
	for _, device := range []agentlessDevice{fresh, stale, legacy} {
		f.deviceInformation(device.enrolment, map[string]string{"AvailableDeviceCapacity": `0`})
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_inventory_facts SET observed_at=clock_timestamp()-interval '7 days' WHERE enrolment_id=$1`, stale.enrolment); err != nil {
		t.Fatal(err)
	}
	service := newGroupService(h)
	free := predicateRule("storage_free_gb", "greater_than", "10")
	preview, err := service.Preview(ctx, PreviewInput{UserID: session.UserID, SessionID: session.ID, Rule: Rule{Not: &free}})
	if err != nil {
		t.Fatal(err)
	}
	want := PreviewUnknownReasons{MissingOrInvalid: 1, Stale: 1, Unsupported: 1}
	if preview.Counts != (PreviewCounts{Matching: 1, Unknown: 3}) || preview.UnknownReasons == nil || *preview.UnknownReasons != want || !reflect.DeepEqual(preview.AgentlessEnrolmentIDs, []string{fresh.enrolment.String()}) {
		t.Fatalf("negated storage preview = %+v; want one current match and %+v", preview, want)
	}
}

// A changed observation reaches membership through the existing scheduled
// evaluation, for agent endpoints and agentless enrolments alike.
func TestScheduledEvaluationFollowsChangedInventoryObservations(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	session := seedGroupSession(ctx, t, h, "owner")
	f := inventoryFixture{ctx: ctx, t: t, h: h, owner: session.UserID}
	studio := seedGroupEndpoint(ctx, t, h, session.UserID, "Studio Mac")
	published := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	f.publishAttributes(published)
	f.attribute(studio, departmentID, "string", `"Engineering"`, published.Add(time.Minute))
	phone := newAgentlessFixture(ctx, t, h).device("ios", "iPhone", "iOS")
	f.deviceInformation(phone.enrolment, map[string]string{"AvailableDeviceCapacity": `12.5`})

	service := newGroupService(h)
	create := func(name string, rule Rule) string {
		t.Helper()
		created, err := service.Create(ctx, CreateInput{UserID: session.UserID, SessionID: session.ID, Name: name, IdempotencyDigest: testDigest("create-" + name), RequestFingerprint: testDigest("request-" + name)})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.SetRule(ctx, SetRuleInput{UserID: session.UserID, SessionID: session.ID, GroupID: created.Group.ID, Rule: rule}); err != nil {
			t.Fatal(err)
		}
		return created.Group.ID
	}
	engineering := create("Engineering", predicateRule(CustomAttributeFactPrefix+departmentID, "equals", "engineering"))
	lowStorage := create("Low storage", predicateRule("storage_free_gb", "less_than", "50"))
	members := func() map[string]string {
		t.Helper()
		evaluations, err := service.EvaluateScheduled(ctx)
		if err != nil {
			t.Fatal(err)
		}
		result := map[string]string{}
		for _, evaluation := range evaluations {
			result[evaluation.GroupID] = fmt.Sprint(sortedStrings(evaluation.Revision.EndpointIDs), sortedStrings(evaluation.Revision.AgentlessEnrolmentIDs))
		}
		return result
	}
	if got := members(); got[engineering] != fmt.Sprint([]string{studio}, []string{}) || got[lowStorage] != fmt.Sprint([]string{}, []string{phone.enrolment.String()}) {
		t.Fatalf("first scheduled members = %v", got)
	}
	f.attribute(studio, departmentID, "string", `"Sales"`, published.Add(2*time.Minute))
	f.deviceInformation(phone.enrolment, map[string]string{"AvailableDeviceCapacity": `100`})
	if got := members(); got[engineering] != fmt.Sprint([]string{}, []string{}) || got[lowStorage] != fmt.Sprint([]string{}, []string{}) {
		t.Fatalf("members after the observations changed = %v", got)
	}
}

func attributeReport(t *testing.T, collectedAt time.Time, values ...protocol.CustomAttributeValueV1) []byte {
	t.Helper()
	if values == nil {
		values = []protocol.CustomAttributeValueV1{}
	}
	raw, err := json.Marshal(protocol.CustomAttributeValuesV1{HashRevision: "brewmdm.custom-attribute-values/v1", CollectedAt: collectedAt.Format(time.RFC3339), Values: values})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A value the agent stops reporting must stop matching, even when its report
// then carries no value at all. This goes through the real report path.
func TestCustomAttributeDroppedFromAnEmptyReportNoLongerMatches(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	session := seedGroupSession(ctx, t, h, "owner")
	f := inventoryFixture{ctx: ctx, t: t, h: h, owner: session.UserID}
	studio := seedGroupEndpoint(ctx, t, h, session.UserID, "Studio Mac")
	published := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	f.publishAttributes(published)
	report := func(collectedAt time.Time, values ...protocol.CustomAttributeValueV1) {
		t.Helper()
		if err := customattribute.NewService(h.ApplicationPool()).Report(ctx, studio, attributeReport(t, collectedAt, values...)); err != nil {
			t.Fatal(err)
		}
	}
	service := newGroupService(h)
	counts := func(op, value string) PreviewCounts {
		t.Helper()
		preview, err := service.Preview(ctx, PreviewInput{UserID: session.UserID, SessionID: session.ID, Rule: predicateRule(CustomAttributeFactPrefix+departmentID, op, value)})
		if err != nil {
			t.Fatal(err)
		}
		return preview.Counts
	}
	report(published.Add(time.Minute), protocol.CustomAttributeValueV1{DefinitionID: departmentID, ValueType: "string", Value: "Engineering"})
	if got := counts("equals", "engineering"); got != (PreviewCounts{Matching: 1}) {
		t.Fatalf("reported value counts = %+v", got)
	}
	report(published.Add(2 * time.Minute))
	if got := counts("equals", "engineering"); got != (PreviewCounts{Unknown: 1}) {
		t.Fatalf("value dropped from the latest report still decides: %+v", got)
	}
}
