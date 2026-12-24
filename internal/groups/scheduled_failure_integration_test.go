package groups

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// cancelOnWrite records the pass's log and can end the pass at its first line.
type cancelOnWrite struct {
	strings.Builder
	cancel context.CancelFunc
}

func (w *cancelOnWrite) Write(p []byte) (int, error) {
	if w.cancel != nil {
		w.cancel()
	}
	return w.Builder.Write(p)
}

func TestScheduledEvaluationContinuesPastAFailingGroup(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	endpoint := seedGroupEndpoint(ctx, t, harness, owner.UserID, "scheduled match")
	service := newGroupService(harness)
	rule := Rule{Predicate: &Predicate{Fact: "platform", Op: "equals", Value: "macos"}}
	ids := []string{}
	for _, name := range []string{"one", "two", "three"} {
		created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, IdempotencyDigest: testDigest("create-" + name), RequestFingerprint: testDigest("request-" + name)})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, created.Group.ID)
	}
	// The pass runs in group ID order, so the broken rule sits between two sound ones.
	slices.Sort(ids)
	breakRule := func(id string) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_group_rules SET rule='{}' WHERE group_id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	breakRule(ids[1])

	output := &cancelOnWrite{}
	logged := obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(output, nil)))
	results, err := service.EvaluateScheduled(logged)
	if err == nil {
		t.Fatal("scheduled pass with a broken rule reported no failure")
	}
	for _, id := range []string{ids[0], ids[2]} {
		var members int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_groups AS g JOIN device_group_memberships AS m ON m.group_id=g.id AND m.revision=g.current_revision WHERE g.id=$1 AND m.endpoint_id=$2`, id, endpoint).Scan(&members); err != nil {
			t.Fatal(err)
		}
		if members != 1 {
			t.Fatalf("healthy group beside the failing one: members=%d, want 1", members)
		}
	}
	if len(results) != 2 || results[0].GroupID != ids[0] || results[1].GroupID != ids[2] {
		t.Fatalf("scheduled results = %+v, want the two healthy groups", results)
	}
	if line := output.String(); !strings.Contains(line, `"group_id":"`+ids[1]+`"`) {
		t.Fatalf("failing group not named in the log: %q", line)
	}

	// A cancelled pass stops: the second broken rule is never reached.
	breakRule(ids[2])
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	output = &cancelOnWrite{cancel: cancel}
	results, err = service.EvaluateScheduled(obs.WithLogger(cancelled, slog.New(slog.NewJSONHandler(output, nil))))
	if err == nil || results != nil {
		t.Fatalf("cancelled pass = %+v, %v; want no results and an error", results, err)
	}
	if strings.Contains(output.String(), ids[2]) {
		t.Fatalf("cancelled pass went on to the next group: %q", output.String())
	}
}
