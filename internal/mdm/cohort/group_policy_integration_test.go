package cohort

import (
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	protocolruntime "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestCohortGroupPrecedenceAndLiveDynamicEvaluation(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	var endpoint string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT agent_device_id::text FROM mdm_agent_device_correlations WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment).Scan(&endpoint); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	manager := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: protocolruntime.OperationCommandOperationTargets})
	create := func(name string, members []string) string {
		t.Helper()
		digest := sha256.Sum256([]byte(name))
		result, err := manager.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, EndpointIDs: members, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
		if err != nil {
			t.Fatal(err)
		}
		return result.Group.ID
	}
	include, exclude := create("Cohort include", []string{endpoint}), create("Cohort exclude", []string{endpoint})
	request.Workloads[0].IncludeGroups = []string{include}
	// A suggestion alone does not make the enrolled Mac a member.
	setLink := func(status string) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_agent_device_correlations SET status=$1,confidence=$1 WHERE agent_device_id=$2`, status, endpoint); err != nil {
			t.Fatal(err)
		}
	}
	setLink("high")
	if suggested, err := service.Preview(ctx, owner, request); err != nil || suggested.Counts.Included != 0 {
		t.Fatalf("suggested link included Mac: %+v, %v", suggested.Counts, err)
	}
	setLink("verified")
	if confirmed, err := service.Preview(ctx, owner, request); err != nil || confirmed.Counts.Included != 1 {
		t.Fatalf("confirmed link omitted Mac: %+v, %v", confirmed.Counts, err)
	}
	request.Workloads[0].ExcludeGroups = []string{exclude}
	preview, err := service.Preview(ctx, owner, request)
	if err != nil || preview.Counts.Excluded != 1 {
		t.Fatalf("exclude precedence=%+v err=%v", preview, err)
	}
	request.Workloads[0].Exceptions = map[string]bool{enrolment.String(): true}
	preview, err = service.Preview(ctx, owner, request)
	if err != nil || preview.Counts.Included != 1 {
		t.Fatalf("explicit exception precedence=%+v err=%v", preview, err)
	}
	dynamic := create("Cohort dynamic without saved members", []string{})
	rule := groups.Rule{Predicate: &groups.Predicate{Fact: "platform", Op: "equals", Value: "macos"}}
	if err = manager.SetRule(ctx, groups.SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: dynamic, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	request.Workloads[0].Exceptions = map[string]bool{}
	request.Workloads[0].ExcludeGroups = []string{}
	request.Workloads[0].IncludeGroups = []string{dynamic}
	preview, err = service.Preview(ctx, owner, request)
	if err != nil || preview.Counts.Included != 1 {
		t.Fatalf("preview did not evaluate dynamic group=%+v err=%v", preview, err)
	}
	var persisted int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_group_memberships WHERE group_id=$1`, uuid.MustParse(dynamic)).Scan(&persisted); err != nil || persisted != 0 {
		t.Fatalf("preview wrote membership history=%d err=%v", persisted, err)
	}
}
