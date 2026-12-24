package posture

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

func TestRestrictedAppsCheckUsesCurrentInstalledAppEvidence(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	seed := func(family, enrolmentType, items string, at time.Duration, managedOnly bool) uuid.UUID {
		t.Helper()
		id := p.device(deviceSeed{platform: "ios", family: family, enrolmentType: enrolmentType, lastSeen: time.Minute})
		if items == "" {
			return id
		}
		command := uuid.New()
		payload, err := plist.Marshal(map[string]any{"CommandUUID": command.String(), "Command": map[string]any{"RequestType": "InstalledApplicationList", "ManagedAppsOnly": managedOnly}})
		if err != nil {
			t.Fatal(err)
		}
		p.exec(`INSERT INTO mdm_commands(id, command_uuid, request_type, raw_payload, expires_at) VALUES ($1,$2,'InstalledApplicationList',$3,clock_timestamp()+interval '1 hour')`, command, command.String(), payload)
		p.exec(`INSERT INTO mdm_inventory_facts(enrolment_id, command_id, request_type, path, value, observed_at) VALUES ($1,$2,'InstalledApplicationList',$3,$4::jsonb,clock_timestamp()-make_interval(secs => $5))`, id, command, inventory.InstalledApplicationsPath, items, at.Seconds())
		p.acknowledge(id)
		return id
	}
	installed := `{"schemaVersion":1,"state":"reported","observedCount":1,"items":[{"Identifier":"com.example.Restricted","Name":"Fixture App"}]}`
	empty := `{"schemaVersion":1,"state":"reported","observedCount":0,"items":[]}`
	devices := []struct {
		id     uuid.UUID
		state  State
		reason Reason
	}{
		{seed("iPad", "device", installed, time.Minute, false), StateNonCompliant, ReasonValueMismatch},
		{seed("iPhone", "device", "", 0, false), StateUnknown, ReasonFactMissing},
		{seed("iPhone", "device", installed, p.service.limits.FactMaxAge+time.Hour, false), StateUnknown, ReasonFactStale},
		{seed("iPhone", "device", empty, time.Minute, false), StateCompliant, ReasonSatisfied},
		{seed("iPhone", "device", strings.ReplaceAll(installed, "Restricted", "restricted"), time.Minute, false), StateCompliant, ReasonSatisfied},
		{seed("iPhone", "device", `{"schemaVersion":1,"state":"invalid","observedCount":1,"items":null}`, time.Minute, false), StateUnknown, ReasonFactInvalid},
		{seed("iPhone", "device", empty, time.Minute, true), StateUnknown, ReasonFactInvalid},
		{seed("iPhone", "device", installed, time.Minute, true), StateNonCompliant, ReasonValueMismatch},
		{seed("iPhone", "device", strings.Replace(installed, `"Name":"Fixture App"`, `"Installing":true`, 1), time.Minute, false), StateUnknown, ReasonFactInvalid},
		{seed("iPhone", "user-enrollment-device", empty, time.Minute, false), StateUnknown, ReasonFactInvalid},
		{seed("iPhone", "device", installed, time.Minute, false), StateUnknown, ReasonFactMissing},
	}
	p.reauthenticate(devices[len(devices)-1].id)
	ids := make([]uuid.UUID, 0, len(devices))
	for _, device := range devices {
		ids = append(ids, device.id)
	}
	group := p.group("Restricted app fixture", ids)
	var request CheckPolicyRequest
	if err := json.Unmarshal([]byte(`{"restrictedBundleIds":["com.example.other","com.example.Restricted"]}`), &request); err != nil {
		t.Fatal(err)
	}
	request.Name, request.Platform, request.RuleIDs, request.GroupIDs = "Restricted app check", "ios", []string{"restricted-apps"}, []string{group.String()}
	created, err := p.service.CreateCheckPolicy(ctx, p.owner, request)
	if err != nil {
		t.Fatalf("authoring a restricted-apps check: %v", err)
	}
	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range devices {
		verdict := fleetDevice(t, view, fixture.id).Verdict
		if verdict.State != fixture.state || verdict.Reason != fixture.reason || !slices.Equal(ruleIDs(verdict), []string{"restricted-apps"}) {
			t.Errorf("%s: got %s/%s over %v, want %s/%s", fixture.id, verdict.State, verdict.Reason, ruleIDs(verdict), fixture.state, fixture.reason)
		}
	}
	detail, err := p.service.Device(ctx, p.reader, devices[0].id.String())
	if err != nil {
		t.Fatal(err)
	}
	rule := ruleResult(t, detail.Device.Verdict, "restricted-apps")
	evidence, err := json.Marshal(rule.Evidence)
	if err != nil || !strings.Contains(string(evidence), `"restrictedApp":{"bundleId":"com.example.Restricted","name":"Fixture App"}`) {
		t.Fatalf("fresh failure does not name the exact installed app: %s; %v", evidence, err)
	}
	saved, err := p.service.CheckPolicy(ctx, p.reader, created.ID)
	if err != nil || len(saved.History) != 1 {
		t.Fatalf("policy readback = %+v; %v", saved, err)
	}
	wire, err := json.Marshal(saved.History[0])
	if err != nil || !strings.Contains(string(wire), `"restrictedBundleIds":["com.example.other","com.example.Restricted"]`) {
		t.Fatalf("revision did not retain the authored list: %s; %v", wire, err)
	}
	if err := json.Unmarshal([]byte(`{"restrictedBundleIds":["com.example.other"]}`), &request); err != nil {
		t.Fatal(err)
	}
	request.ExpectedRevision = created.Revision
	if _, err := p.service.UpdateCheckPolicy(ctx, p.owner, created.ID, request); err != nil {
		t.Fatal(err)
	}
	if got := p.verdict(devices[0].id); got.State != StateCompliant {
		t.Fatalf("the previous revision still restricts the removed app: %s/%s", got.State, got.Reason)
	}
}
