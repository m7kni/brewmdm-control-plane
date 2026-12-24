package endpoint_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

// A pre-authorised enrolment writes its target group revision itself, so a
// subscription to the group membership events must still see the device join
// a dynamic target group, and see it leave when a later rule evaluation drops
// it because the device no longer matches.
func TestPreauthorizedPlacementPublishesGroupMembershipEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fixture, endpointID := completePreauthorizedEnrollmentIntoFixtureGroup(t, func(fixture *preauthorizedEnrollmentFixture) {
		pool := fixture.harness.ApplicationPool()
		sink := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES($1,'email','process-configuration',$2,clock_timestamp())`, sink, fixture.session.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES ($1,'{"predicate":{"fact":"ring","op":"equals","value":"canary"}}'::jsonb,$2,clock_timestamp(),clock_timestamp())`, fixture.groupID, fixture.session.UserID); err != nil {
			t.Fatalf("make the target group dynamic: %v", err)
		}
		for _, event := range []string{"group.member-joined", "group.member-left"} {
			if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, uuid.New(), sink, event, fixture.session.UserID); err != nil {
				t.Fatal(err)
			}
		}
	})
	pool := fixture.harness.ApplicationPool()
	count := func(event string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_event_records WHERE event_type=$1 AND subject_kind='device' AND subject_id=$2 AND related_kind='group' AND related_id=$3`, event, endpointID, fixture.groupID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if joined, left := count("group.member-joined"), count("group.member-left"); joined != 1 || left != 0 {
		t.Fatalf("after placement joined=%d left=%d, want 1 and 0", joined, left)
	}
	service := groups.NewService(pool, groups.Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8})
	evaluate := func(wantChanged bool) {
		t.Helper()
		if _, changed, err := service.Evaluate(ctx, groups.EvaluateInput{UserID: fixture.session.UserID, SessionID: fixture.session.ID, GroupID: fixture.groupID.String(), TriggerKind: "on-demand"}); err != nil || changed != wantChanged {
			t.Fatalf("evaluate changed=%v err=%v, want changed=%v", changed, err, wantChanged)
		}
	}
	setRing := func(ring string) {
		t.Helper()
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET update_ring=$2 WHERE id=$1`, endpointID, ring); err != nil {
			t.Fatalf("set update ring: %v", err)
		}
	}
	// Still matching: evaluation keeps the member and publishes nothing.
	setRing("canary")
	evaluate(false)
	if joined, left := count("group.member-joined"), count("group.member-left"); joined != 1 || left != 0 {
		t.Fatalf("after a matching evaluation joined=%d left=%d, want 1 and 0", joined, left)
	}
	// The device stops matching the rule, so the evaluation drops it.
	setRing("broad")
	evaluate(true)
	if joined, left := count("group.member-joined"), count("group.member-left"); joined != 1 || left != 1 {
		t.Fatalf("after the rule dropped the device joined=%d left=%d, want 1 and 1", joined, left)
	}
}
