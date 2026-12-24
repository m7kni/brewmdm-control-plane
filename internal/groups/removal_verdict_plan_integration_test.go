package groups

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// EXPLAIN ANALYZE executes the publication and reports each trigger call.
// Counting statements alone misses a second rule check for every update.
type verdictPublicationPlan struct {
	pgx.Tx
	checks int
}

func (plan *verdictPublicationPlan) Exec(ctx context.Context, statement string, args ...any) (pgconn.CommandTag, error) {
	var raw []byte
	err := plan.Tx.QueryRow(ctx, "EXPLAIN (ANALYZE, FORMAT JSON) "+statement, args...).Scan(&raw)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	var result []struct {
		Triggers []struct {
			Name  string `json:"Trigger Name"`
			Calls int
		}
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return pgconn.CommandTag{}, err
	}
	for _, trigger := range result[0].Triggers {
		if trigger.Name == "device_group_verdict_transition" {
			plan.checks += trigger.Calls
		}
	}
	return pgconn.CommandTag{}, nil
}

func TestRepeatedVerdictPublicationChecksEachRuleOncePerEnrolment(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history := newGroupHistory(t, 10)
	rule := predicateRule("installed_package", "present", "homebrew/core/curl")
	if err := pgx.BeginFunc(ctx, history.h.ApplicationPool(), func(tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(ctx, `INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at)
 VALUES($1,$2,$3,now(),now()) RETURNING updated_at`, history.group, rule, history.owner).Scan(&now); err != nil {
			return err
		}
		for range 2 {
			now = now.Add(time.Second)
			plan := &verdictPublicationPlan{Tx: tx}
			if err := publishRemovalVerdicts(ctx, plan, history.group, 1, rule, "schedule", now, nil, verdictReadOptions{}); err != nil {
				return err
			}
			var current int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_group_enrolment_verdicts
 WHERE group_id=$1 AND evaluated_at=$2 AND verdict='unknown' AND exit_id IS NULL`, history.group, now).Scan(&current); err != nil {
				return err
			}
			if current != len(history.enrolments) || plan.checks != current {
				t.Fatalf("%d rule checks for %d current enrolment verdicts, want %d each", plan.checks, current, len(history.enrolments))
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCompletePassOnlyRefreshesUnknownVerdictsWhenNeeded(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newGroupHistory(t, 10)
	rule := predicateRule("installed_package", "present", "homebrew/core/curl")
	if err := pgx.BeginFunc(ctx, h.h.ApplicationPool(), func(tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(ctx, `INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at)
 VALUES($1,$2,$3,now(),now()) RETURNING updated_at`, h.group, rule, h.owner).Scan(&now); err != nil {
			return err
		}
		roster := make(map[uuid.UUID]Verdict)
		for _, id := range h.enrolments {
			roster[id] = VerdictUnknown
		}
		if err := publishRemovalVerdicts(ctx, tx, h.group, 1, rule, "schedule", now, roster, verdictReadOptions{}); err != nil {
			return err
		}
		held, changed, rotated := h.enrolments[0], h.enrolments[1], h.enrolments[2]
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_setup_assistant_states(enrolment_id,awaiting_configuration,observed_at)
 VALUES($1,true,now())`, held); err != nil {
			return err
		}
		// Losing a known verdict must immediately end any authority it carried.
		if _, err := tx.Exec(ctx, `UPDATE device_group_enrolment_verdicts SET verdict='false',valid_until=now()+interval '1 hour'
 WHERE group_id=$1 AND enrolment_id=$2`, h.group, changed); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid()
 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, rotated); err != nil {
			return err
		}
		next := now.Add(time.Second)
		plan := &verdictPublicationPlan{Tx: tx}
		if err := publishRemovalVerdicts(ctx, plan, h.group, 1, rule, "schedule", next, roster, verdictReadOptions{}); err != nil {
			return err
		}
		var unknown, updated int
		if err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE v.evaluated_at=$2 AND v.enrolment_id=ANY($3::uuid[]))
 FROM device_group_enrolment_verdicts v JOIN mdm_enrolments e ON e.id=v.enrolment_id
 JOIN mdm_devices d USING(device_channel_id)
 WHERE v.group_id=$1 AND v.verdict='unknown' AND v.exit_id IS NULL AND v.authentication_generation=d.authentication_generation`,
			h.group, next, []uuid.UUID{held, changed, rotated}).Scan(&unknown, &updated); err != nil {
			return err
		}
		if unknown != len(roster) || updated != 3 || plan.checks != 3 {
			t.Fatalf("got %d unknown, %d refreshed witnesses and %d trigger calls, want 10, 3 and 3", unknown, updated, plan.checks)
		}
		plan.checks = 0
		if err := publishRemovalVerdicts(ctx, plan, h.group, 1, rule, "on-demand", next.Add(time.Second), roster, verdictReadOptions{}); err != nil {
			return err
		}
		if plan.checks != len(roster) {
			t.Fatalf("on-demand pass refreshed %d verdicts, want %d", plan.checks, len(roster))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
