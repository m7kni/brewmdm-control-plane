package ownerread

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestFleetCheckInHistoryKeepsWindowAndPopulation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, h, 1)
	var now time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-8 * 24 * time.Hour)
	observedHour := now.UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	unknown := seedOwnerReadDevice(ctx, t, h, owner.UserID, "Quiet device", "history", old)
	observed := seedOwnerReadDevice(ctx, t, h, owner.UserID, "Reporting device", "history", old.Add(time.Hour))
	seedOwnerReadDevice(ctx, t, h, owner.UserID, "Filtered device", "outside", old.Add(2*time.Hour))
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	seedFact := func(id string, collected, accepted time.Time, facts string) {
		t.Helper()
		exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
			VALUES(gen_random_uuid(),$1,$2,$3,sha256(uuid_send(gen_random_uuid())),$4::jsonb)`, id, collected, accepted, facts)
	}
	for _, offset := range []time.Duration{-169 * time.Hour, -24 * time.Hour, -24*time.Hour + time.Minute, -2 * time.Hour, 2 * time.Hour} {
		at := now.UTC().Truncate(time.Hour).Add(offset)
		seedFact(observed, at.Add(-time.Hour), at, `{"hardware":{"storageFreeBytes":0}}`)
	}
	// A newer report in the same check-in hour can omit the disk measurement.
	seedFact(observed, observedHour.Add(-time.Minute), observedHour.Add(time.Minute), `{"hardware":{"storageFreeBytes":null}}`)
	channel, enrolment := "history-"+uuid.NewString(), uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'macos','Mac','macOS','26.0')`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
		VALUES($1,$2,$2,'device','com.example.test','magic','aa',true,1)`, enrolment, channel)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
		VALUES(gen_random_uuid(),$1,$2,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, channel, observed)
	exec(`INSERT INTO posture_verdict_states(enrolment_id,policy_id,state,decisive_state,changed_at)
		VALUES($1,'macos','non-compliant','non-compliant',$2)`, enrolment, observedHour)
	exec(`INSERT INTO posture_rule_result_states(enrolment_id,rule_id,state,changed_at)
		VALUES($1,'storage-encryption','non-compliant',$2),($1,'os-current','stale',$3)`, enrolment, observedHour, old)
	seedOwnerReadPolicy(ctx, t, h, owner.UserID)
	publication := observedHour.Add(10 * time.Minute)
	groupPublication := observedHour.Add(-time.Hour)
	for i, at := range []time.Time{old, observedHour, publication, publication.Add(time.Minute), groupPublication} {
		exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
			SELECT gen_random_uuid(),$1,activated_by_owner_user_id,$2,signing_epoch,canonical_payload,canonical_payload_digest FROM policy_baselines WHERE revision=1`, i+2, at)
	}
	exec(`INSERT INTO policy_scoped_activations(baseline_revision,selector_kind,endpoint_id,activated_at) VALUES(5,'device',$1,$2)`, observed, publication.Add(time.Minute))
	group := uuid.New()
	groupTx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = groupTx.Rollback(ctx) }()
	if _, err := groupTx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'History group',2,$2,$3,$3)`, group, owner.UserID, old); err != nil {
		t.Fatal(err)
	}
	execGroup := func(statement string, args ...any) {
		t.Helper()
		if _, err := groupTx.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	execGroup(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
		VALUES($1,1,'History group',decode(repeat('ab',32),'hex'),$2,$3,NULL),($1,2,'History group',decode(repeat('cd',32),'hex'),$2,$4,1)`, group, owner.UserID, old, now)
	execGroup(`INSERT INTO device_group_membership_spans(group_id,added_revision,removed_revision,endpoint_id) VALUES($1,1,2,$2),($1,2,DEFAULT,$3)`, group, observed, unknown)
	execGroup(`INSERT INTO policy_scoped_activations(baseline_revision,selector_kind,group_id,group_revision,group_priority,activated_at)
		VALUES(6,'group',$1,1,1,$2)`, group, groupPublication)
	if err := groupTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	type historyReply struct {
		CheckInWindow *struct {
			StartsAt           time.Time   `json:"startsAt"`
			PolicyPublications []time.Time `json:"policyPublications"`
		} `json:"checkInWindow"`
		Items []struct {
			ID                       string      `json:"id"`
			CheckInHours             string      `json:"checkInHours"`
			ScopedPolicyPublications []time.Time `json:"scopedPolicyPublications"`
			Disk                     *struct {
				FreeBytes   int64     `json:"freeBytes"`
				CollectedAt time.Time `json:"collectedAt"`
			} `json:"disk"`
			PostureChanges []struct {
				Check     string    `json:"check"`
				State     string    `json:"state"`
				ChangedAt time.Time `json:"changedAt"`
			} `json:"postureChanges"`
		} `json:"items"`
	}
	read := func(query ListQuery) (DevicePage, historyReply) {
		t.Helper()
		page, err := service.ListDevicesQuery(ctx, owner, query)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		var reply historyReply
		if err := json.Unmarshal(wire, &reply); err != nil {
			t.Fatal(err)
		}
		if reply.CheckInWindow == nil || len(reply.Items) != 1 {
			t.Fatalf("expected one paged row and its check-in window, got %+v", reply)
		}
		return page, reply
	}

	query := ListQuery{Filters: map[string]string{"placement": "history"}}
	first, reply := read(query)
	start := first.LivenessEvaluation.EvaluatedAt.UTC().Truncate(time.Hour).Add(-167 * time.Hour)
	if !reply.CheckInWindow.StartsAt.Equal(start) || reply.Items[0].ID != observed || first.NextCursor == nil {
		t.Fatalf("wrong first page: %+v", reply)
	}
	want := []byte(strings.Repeat(".", 168))
	for _, offset := range []time.Duration{-24 * time.Hour, -2 * time.Hour} {
		index := now.UTC().Truncate(time.Hour).Add(offset).Sub(start) / time.Hour
		want[index] = '+'
	}
	if got := reply.Items[0].CheckInHours; got != string(want) {
		t.Fatalf("check-in hours = %q, want %q (dots are unknown, not offline)", got, want)
	}
	changes := reply.Items[0].PostureChanges
	if len(changes) != 2 || changes[0].Check != "storage-encryption" || changes[1].Check != "verdict" {
		t.Fatalf("unexpected check set (old OS state should not appear): %+v", changes)
	}
	for _, change := range changes {
		if change.State != "non-compliant" || !change.ChangedAt.Equal(observedHour) {
			t.Fatalf("wrong recorded posture transition: %+v", change)
		}
	}
	if publications := reply.CheckInWindow.PolicyPublications; len(publications) != 2 || !publications[0].Equal(publication) {
		t.Fatalf("expected current baseline and latest global publication per hour, not scoped or older publications: %v", publications)
	}
	if scoped := reply.Items[0].ScopedPolicyPublications; len(scoped) != 2 || !scoped[0].Equal(groupPublication) || !scoped[1].Equal(publication.Add(time.Minute)) {
		t.Fatalf("expected only the publication scoped to this row, got %v", scoped)
	}
	if disk := reply.Items[0].Disk; disk == nil || disk.FreeBytes != 0 || !disk.CollectedAt.Equal(observedHour.Add(-time.Hour)) {
		t.Fatalf("expected the latest measured disk sample (zero free bytes) despite a newer null report, got %+v", disk)
	}
	query.Cursor = *first.NextCursor
	seedFact(unknown, observedHour, first.LivenessEvaluation.EvaluatedAt.Add(time.Minute), `{"hardware":{"storageFreeBytes":12}}`)
	second, reply := read(query)
	if !reply.CheckInWindow.StartsAt.Equal(start) || reply.Items[0].ID != unknown || reply.Items[0].CheckInHours != strings.Repeat(".", 168) || len(reply.Items[0].PostureChanges) != 0 || len(reply.Items[0].ScopedPolicyPublications) != 0 || reply.Items[0].Disk != nil || second.NextCursor != nil {
		t.Fatalf("pagination changed the window or population, or counted a later check-in: %+v", reply)
	}
}
