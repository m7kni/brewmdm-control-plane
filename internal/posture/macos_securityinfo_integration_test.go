package posture

import (
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

func TestMacOSPostureRequiresSecurityInfoAcknowledgedOnCurrentQueue(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute})
	queue := command.NewPostgresQueue(p.h.ApplicationPool())
	serve := func() string {
		t.Helper()
		id := uuid.NewString()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": "SecurityInfo"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: mac, UUID: id, RequestType: "SecurityInfo", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		served, err := queue.ReportAndNext(ctx, mac, command.Result{Status: "Idle"})
		if err != nil || served.Command == nil || served.Command.UUID != id {
			t.Fatalf("serve SecurityInfo command: %v, %v", served.Command != nil, err)
		}
		return id
	}
	ack := func(id string, enabled bool) {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Status": "Acknowledged", "SecurityInfo": map[string]any{
			"SystemIntegrityProtectionEnabled": true,
			"FDE_Enabled":                      enabled,
			"FDE_HasPersonalRecoveryKey":       enabled,
			"FirewallSettings":                 map[string]any{"FirewallEnabled": enabled},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, mac, command.Result{CommandUUID: id, Status: "Acknowledged", Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}
	type want struct {
		state   RuleState
		reason  Reason
		sources []string
	}
	check := func(phase string, sip, fileVault, firewall want) {
		t.Helper()
		device, err := p.service.Device(ctx, p.reader, mac.String())
		if err != nil {
			t.Fatal(err)
		}
		fleet, err := p.service.Fleet(ctx, p.reader)
		if err != nil {
			t.Fatal(err)
		}
		for surface, view := range map[string]Device{"device": device.Device, "fleet": fleetDevice(t, fleet, mac)} {
			for rule, expected := range map[string]want{"system-integrity-protection": sip, "storage-encryption": fileVault, "firewall": firewall} {
				got := ruleOf(t, view, rule)
				if got.State != expected.state || got.Reason != expected.reason || len(got.Evidence) != len(expected.sources) {
					t.Errorf("%s %s %s = %+v, want %+v", phase, surface, rule, got, expected)
					continue
				}
				for i, source := range expected.sources {
					evidence := got.Evidence[i]
					if evidence.Source != source || evidence.Observed == nil || *evidence.Observed != (expected.state == RuleCompliant) {
						t.Errorf("%s %s %s evidence = %+v, want %s", phase, surface, rule, evidence, source)
					}
				}
			}
		}
	}
	passing := want{RuleCompliant, ReasonSatisfied, []string{SourceSecurityInfo}}
	failing := want{RuleNonCompliant, ReasonValueMismatch, []string{SourceSecurityInfo}}
	missing := want{RuleUnknown, ReasonFactMissing, nil}
	old := serve()
	ack(old, false)
	check("before reauthentication", passing, failing, failing)

	p.reauthenticate(mac)
	if n := p.count(`SELECT count(*) FROM mdm_inventory_facts fact JOIN mdm_commands command ON command.id=fact.command_id WHERE fact.enrolment_id=$1 AND command.command_uuid=$2 AND fact.path = ANY($3::text[])`, mac, old,
		[]string{securityInfoSIP, securityInfoFileVault, statusfacts.FirewallInventoryPath, "SecurityInfo/SecurityInfo/FDE_HasPersonalRecoveryKey"}); n != 4 {
		t.Fatalf("reauthentication retained %d of 4 SecurityInfo rows", n)
	}
	check("after reauthentication", missing, missing, missing)

	current := serve()
	check("fresh command in flight", missing, missing, missing)
	p.macStatusItem(mac, statusfacts.ItemValue{Name: ddmFileVault, Value: []byte(`true`)})
	check("current DDM only", missing, want{RuleCompliant, ReasonSatisfied, []string{SourceDDMStatus}}, missing)

	ack(current, true)
	check("current acknowledgement", passing, want{RuleCompliant, ReasonSatisfied, []string{SourceDDMStatus, SourceSecurityInfo}}, passing)
}
