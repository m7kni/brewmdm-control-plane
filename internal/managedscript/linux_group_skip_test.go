package managedscript

import (
	"encoding/json"
	"strings"
	"testing"
)

// A script assigned to a group reaches the group's Macs. The assignment names a
// Linux member with the reason. TestScriptWorkSkipsALinuxDevice checks that the
// server signs it nothing.
func TestGroupScriptsSkipTheGroupsLinuxDevices(t *testing.T) {
	f := startScriptFixture(t)
	ctx := t.Context()
	mac, _ := seedScriptDevice(ctx, t, f.harness, f.owner, "Mixed group Mac", "macos")
	linux, _ := seedScriptDevice(ctx, t, f.harness, f.owner, "Mixed group Linux", "linux")
	group := seedScriptGroup(ctx, t, f.harness, f.owner, "Mixed script group", mac, linux)
	created, err := f.service.Create(ctx, f.owner, CreateInput{Name: "Mixed", Draft: Draft{
		Interpreter: "zsh", ExecutionContext: ContextRoot, Body: "true",
		TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096,
	}})
	if err != nil {
		t.Fatal(err)
	}
	assignments, err := f.service.SetAssignments(ctx, f.owner, created.ID, []AssignmentInput{{ApprovedRevision: 1, GroupID: group.String(), Frequency: FrequencyRecurring, IntervalSeconds: 600}})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(assignments)
	if err != nil || !strings.Contains(string(encoded), `"skippedTargets":[{"endpointId":"`+linux.String()+`","reason":"platform-unsupported"}]`) {
		t.Fatalf("assignments = %s (%v), want the skipped Linux device", encoded, err)
	}
}
