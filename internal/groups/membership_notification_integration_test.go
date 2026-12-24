package groups

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestRevisionPublishesOneEventPerMembershipChange(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "admin")
	first := seedGroupEndpoint(ctx, t, harness, owner.UserID, "notify-first")
	second := seedGroupEndpoint(ctx, t, harness, owner.UserID, "notify-second")
	service := newGroupService(harness)
	pool := harness.ApplicationPool()
	records := func() int {
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_event_records`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	// With no subscription a membership change leaves no event record.
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Notify", EndpointIDs: []string{first}, IdempotencyDigest: testDigest("notify-create"), RequestFingerprint: testDigest("notify-create-request")})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if records() != 0 {
		t.Fatal("an unsubscribed membership change left an event record")
	}

	sink := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES($1,'email','process-configuration',$2,clock_timestamp())`, sink, owner.UserID); err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"group.member-joined", "group.member-left"} {
		if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, uuid.New(), sink, event, owner.UserID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.Revise(ctx, ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Name: "Notify", EndpointIDs: []string{second}, IdempotencyDigest: testDigest("notify-revise"), RequestFingerprint: testDigest("notify-revise-request")}); err != nil {
		t.Fatalf("revise group: %v", err)
	}
	rows, err := pool.Query(ctx, `SELECT event_type,subject_kind,subject_id::text,related_kind,related_id::text FROM notification_event_records ORDER BY event_type`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type record struct{ event, subjectKind, subject, relatedKind, related string }
	var got []record
	for rows.Next() {
		var next record
		if err := rows.Scan(&next.event, &next.subjectKind, &next.subject, &next.relatedKind, &next.related); err != nil {
			t.Fatal(err)
		}
		got = append(got, next)
	}
	want := []record{
		{"group.member-joined", "device", second, "group", created.Group.ID},
		{"group.member-left", "device", first, "group", created.Group.ID},
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("event records = %+v, want %+v", got, want)
	}
	var deliveries int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries`).Scan(&deliveries); err != nil || deliveries != 2 {
		t.Fatalf("deliveries = %d err=%v, want one per change", deliveries, err)
	}
}
