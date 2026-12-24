package groups

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// Agentless enrolments (an iPhone, a Mac with no agent) are group members too,
// held in device_group_enrolment_memberships; their joins and leaves publish.
func TestEvaluationPublishesEventsForAgentlessEnrolmentMembers(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, h, "owner")
	service := newGroupService(h)
	f := newAgentlessFixture(ctx, t, h)
	joiner := f.device("macos", "Mac", "macOS")
	f.correlate(joiner, "uncorrelated", nil)
	f.osVersion(joiner, "26.0")
	leaver := f.device("macos", "Mac", "macOS")
	f.correlate(leaver, "uncorrelated", nil)
	f.osVersion(leaver, "25.0")

	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Agentless notify", IdempotencyDigest: testDigest("agentless-notify"), RequestFingerprint: testDigest("agentless-notify-request")})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: Rule{Predicate: &Predicate{Fact: "ddm.device.operating-system.version", Op: "equals", Value: "26.0"}}}); err != nil {
		t.Fatal(err)
	}
	pool := h.ApplicationPool()
	sink := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES($1,'email','process-configuration',$2,clock_timestamp())`, sink, owner.UserID); err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"group.member-joined", "group.member-left"} {
		if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, uuid.New(), sink, event, owner.UserID); err != nil {
			t.Fatal(err)
		}
	}
	evaluate := func() {
		t.Helper()
		if _, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"}); err != nil || !changed {
			t.Fatalf("evaluate changed=%v err=%v", changed, err)
		}
	}
	events := func() map[string]string {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT event_type||'/'||subject_kind||'/'||subject_id::text||'/'||related_kind||'/'||related_id::text, event_type FROM notification_event_records`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var key, event string
			if err := rows.Scan(&key, &event); err != nil {
				t.Fatal(err)
			}
			out[key] = event
		}
		return out
	}
	member := func(event string, enrolment uuid.UUID) string {
		return event + "/enrolment/" + enrolment.String() + "/group/" + created.Group.ID
	}

	evaluate()
	if got := events(); len(got) != 1 || got[member("group.member-joined", joiner.enrolment)] == "" {
		t.Fatalf("first evaluation events = %v, want one enrolment join", got)
	}
	f.osVersion(leaver, "26.0")
	f.osVersion(joiner, "27.0")
	evaluate()
	got := events()
	if len(got) != 3 || got[member("group.member-joined", leaver.enrolment)] == "" || got[member("group.member-left", joiner.enrolment)] == "" {
		t.Fatalf("second evaluation events = %v, want a join of the new match and a leave of the old", got)
	}
}
