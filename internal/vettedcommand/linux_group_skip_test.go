package vettedcommand

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/command"
)

// A saved check assigned to a group runs on the group's Macs and names the
// Linux devices it leaves out.
func TestSavedCheckGroupSkipsItsLinuxDevices(t *testing.T) {
	ctx := context.Background()
	h := startVettedSchema(t)
	owner, _, _, _ := seedVettedAuthority(ctx, t, h)
	mac := seedVettedEndpoint(ctx, t, h, owner, "active")
	linux := seedVettedEndpoint(ctx, t, h, owner, "active")
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, linux); err != nil {
		t.Fatal(err)
	}
	group := uuid.NewString()
	reviseVettedGroup(ctx, t, h, owner, group, 1, mac, linux)
	runner := &vettedRunner{pool: h, actor: owner.UserID}
	service := NewService(h.ApplicationPool(), runner)
	check, err := service.Save(ctx, owner, SaveInput{Name: "group doctor", Description: "saved", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{mac}})
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := service.SetGroups(ctx, owner, check.ID, []string{group}); err != nil {
		t.Fatalf("SetGroups: %v", err)
	}
	if _, err := service.Start(ctx, owner, check.ID); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !reflect.DeepEqual(runner.endpoints, [][]string{{mac}}) {
		t.Fatalf("run targets = %v, want only the Mac", runner.endpoints)
	}
	checks, err := service.List(ctx, owner)
	if err != nil || len(checks) != 1 {
		t.Fatalf("List = %#v, %v", checks, err)
	}
	encoded, err := json.Marshal(checks[0])
	if err != nil || !strings.Contains(string(encoded), `"skippedTargets":[{"endpointId":"`+linux+`","reason":"platform-unsupported"}]`) {
		t.Fatalf("check = %s (%v), want the skipped Linux device", encoded, err)
	}
}
