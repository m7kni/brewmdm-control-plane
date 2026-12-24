package schedule

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestGroupScheduleSkipsItsLinuxDevices(t *testing.T) {
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	mac := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	linux := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, linux); err != nil {
		t.Fatal(err)
	}
	groupService := newScheduleGroupService(harness)
	group, err := groupService.Create(ctx, groups.CreateInput{
		UserID: session.UserID, SessionID: session.ID, Name: "Mixed group",
		EndpointIDs: []string{mac, linux}, IdempotencyDigest: scheduleDigest("linux-group"), RequestFingerprint: scheduleDigest("linux-group-request"),
	})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	notBefore := time.Now().UTC().Add(time.Hour)
	created, err := newScheduleServiceWithGroups(t, harness, groupService).Create(ctx, CreateInput{
		Session: session, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:  TargetSelector{GroupID: group.Group.ID, GroupRevision: group.Revision.Revision},
		NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "linux-group-schedule",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if len(created.EndpointIDs) != 1 || created.EndpointIDs[0] != mac {
		t.Fatalf("targets = %v, want only the Mac", created.EndpointIDs)
	}
	encoded, err := json.Marshal(created.Group)
	if err != nil || !strings.Contains(string(encoded), `"skippedTargets":[{"endpointId":"`+linux+`","reason":"platform-unsupported"}]`) {
		t.Fatalf("group = %s (%v), want the skipped Linux device", encoded, err)
	}
}
