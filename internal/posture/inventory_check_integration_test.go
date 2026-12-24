package posture

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestInventoryCheckPolicyVisibilityAndTransitions(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	member, other := p.device(macSeed("true")), p.device(macSeed("true"))
	group := p.group("Lab Macs", []uuid.UUID{member})
	command, queue := uuid.New(), uuid.New()
	p.exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 VALUES ($1,$2,'DeviceInformation',$3,clock_timestamp()+interval '1 hour')`, command, command.String(), []byte("fixture"))
	p.exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES ($1,$2,$3,2,'acknowledged')`, queue, member, command)
	p.exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES ($1,$2,$3,'Acknowledged','fixture')`, queue, member, command)
	p.exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
 VALUES ($1,$2,'DeviceInformation',$3,'40'::jsonb,clock_timestamp()-interval '1 hour')`, member, command, inventory.AvailableCapacityPath)

	// Use JSON to model the Owner write without requiring the new Go field to
	// exist on the red-proof base.
	var request CheckPolicyRequest
	if err := json.Unmarshal([]byte(`{"name":"Lab baseline","platform":"macos","ruleIds":[],"groupIds":["`+group.String()+`"],"customCheck":{"name":"Free storage floor","predicate":{"fact":"storage_free_gb","op":"greater_than_or_equal","value":"20"}}}`), &request); err != nil {
		t.Fatal(err)
	}
	policy, err := p.service.CreateCheckPolicy(ctx, p.owner, request)
	if err != nil || len(policy.RuleIDs) != 1 {
		t.Fatalf("Owner write = %+v, %v", policy, err)
	}
	if _, err := p.service.CreateCheckPolicy(ctx, p.reader, request); !errors.Is(err, ErrForbidden) {
		t.Fatalf("reader write = %v, want forbidden", err)
	}
	id := policy.RuleIDs[0]
	fleet, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if !fleet.Policies[0].RuleKnown(id) || fleetDevice(t, fleet, member).Verdict.State != StateCompliant || len(fleetDevice(t, fleet, other).Verdict.AppliedPolicies) != 0 {
		t.Fatalf("unexpected fleet rule or assignment: %+v", fleet)
	}
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	p.exec(`UPDATE mdm_inventory_facts SET value='10'::jsonb WHERE enrolment_id=$1 AND path=$2`, member, inventory.AvailableCapacityPath)
	if n, err := p.service.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("non-compliance notification transitions = %d, %v", n, err)
	}
	if n := p.count(`SELECT count(*) FROM outbox_events o JOIN audit_events a ON a.id::text=o.payload->>'auditEventId'
 WHERE a.event_type='posture.device.non-compliant' AND a.subject_id=$1 AND o.topic='audit.event-recorded'`, member); n != 1 {
		t.Fatalf("custom check notification wakeups = %d, want 1", n)
	}
	device, err := p.service.Device(ctx, p.reader, member.String())
	if err != nil {
		t.Fatal(err)
	}
	if rule := ruleOf(t, device.Device, id); !device.Policy.RuleKnown(id) || rule.State != RuleNonCompliant || len(rule.Evidence) != 1 || rule.Evidence[0].Observed == nil || *rule.Evidence[0].Observed {
		t.Fatalf("device rule = %+v", rule)
	}
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	grant, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: member.String(), RuleID: id, ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	if rule := ruleResult(t, p.verdict(member), id); rule.State != RuleExcepted || rule.Exception == nil {
		t.Fatalf("excepted rule = %+v", rule)
	}
	if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: other.String(), RuleID: id, ExpiresAt: expires}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("exception on an unassigned device = %v, want invalid input", err)
	}
	p.exec(`UPDATE mdm_inventory_facts SET observed_at=clock_timestamp()-interval '1 year' WHERE enrolment_id=$1 AND path=$2`, member, inventory.AvailableCapacityPath)
	if _, err := p.service.Revoke(ctx, p.owner, member.String(), grant.ID); err != nil {
		t.Fatal(err)
	}
	if rule := ruleResult(t, p.verdict(member), id); rule.State != RuleUnknown {
		t.Fatalf("stale rule = %+v, want unknown", rule)
	}
}

func TestInventoryCheckCustomAttributeNeedsAReportedValue(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	endpoint, attribute := uuid.New(), uuid.NewString()
	p.exec(`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 VALUES ($1,'Fixture Mac','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, endpoint, p.owner.UserID)
	p.agentSeen(endpoint, time.Minute)
	group := p.group("Agent Macs", nil)
	p.revise(group, nil, []uuid.UUID{endpoint})
	published := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	doc, err := json.Marshal(protocol.CustomAttributeDefinitionsV1{HashRevision: "brewmdm.custom-attribute-definitions/v1", Revision: 1, IssuedAt: published.Format(time.RFC3339), Definitions: []protocol.CustomAttributeDefinitionV1{{DefinitionID: attribute, Name: "Asset class", ValueType: "string"}}})
	if err != nil {
		t.Fatal(err)
	}
	p.exec(`INSERT INTO custom_attribute_definition_sets (id,revision,canonical_document,created_by_user_id,created_at) VALUES ($1,1,$2,$3,$4)`, uuid.New(), doc, p.owner.UserID, published)
	var request CheckPolicyRequest
	if err := json.Unmarshal([]byte(`{"name":"Asset policy","platform":"macos","ruleIds":[],"groupIds":["`+group.String()+`"],"customCheck":{"name":"Asset classification","predicate":{"fact":"custom_attribute.`+attribute+`","op":"not_equals","value":"unclassified"}}}`), &request); err != nil {
		t.Fatal(err)
	}
	policy, err := p.service.CreateCheckPolicy(ctx, p.owner, request)
	if err != nil || len(policy.RuleIDs) != 1 {
		t.Fatalf("Owner write = %+v, %v", policy, err)
	}
	id := policy.RuleIDs[0]
	check := func(want RuleState) {
		t.Helper()
		device, err := p.service.Device(ctx, p.reader, endpoint.String())
		if err != nil {
			t.Fatal(err)
		}
		if got := ruleOf(t, device.Device, id); got.State != want {
			t.Fatalf("attribute check = %+v, want %s", got, want)
		}
	}
	check(RuleUnknown)
	at := published.Add(time.Minute)
	p.exec(`INSERT INTO custom_attribute_reports (device_id,collected_at,accepted_at) VALUES ($1,$2,$2)`, endpoint, at)
	p.exec(`INSERT INTO custom_attribute_values (device_id,definition_id,value_type,value,collected_at,accepted_at)
 VALUES ($1,$2,'string','null',$3,$3)`, endpoint, attribute, at)
	check(RuleUnknown)
	p.exec(`UPDATE custom_attribute_values SET value='"standard"' WHERE device_id=$1 AND definition_id=$2`, endpoint, attribute)
	check(RuleCompliant)
}
