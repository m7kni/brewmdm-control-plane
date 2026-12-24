package groups

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// TestMembershipAuthorityMatrix exercises the real transaction gate and reads
// back every membership-bearing relation after each rejected write.
func TestMembershipAuthorityMatrix(t *testing.T) {
	t.Parallel()
	for _, route := range []string{"create", "revise", "rule", "rule/evaluate"} {
		t.Run(route, func(t *testing.T) {
			ctx := context.Background()
			h := startGroupSchema(t)
			admin := seedGroupSession(ctx, t, h, "admin")
			operator := seedGroupSession(ctx, t, h, "operator")
			auditor := seedGroupSession(ctx, t, h, "auditor")
			first := seedGroupEndpoint(ctx, t, h, admin.UserID, "authority-first")
			second := seedGroupEndpoint(ctx, t, h, admin.UserID, "authority-second")
			service := newGroupService(h)
			var groupID string
			if route != "create" {
				created, err := service.Create(ctx, CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: "Authority Matrix", EndpointIDs: []string{first}, IdempotencyDigest: testDigest("authority-seed-key"), RequestFingerprint: testDigest("authority-seed-body")})
				if err != nil {
					t.Fatal(err)
				}
				groupID = created.Group.ID
			}
			if route == "rule/evaluate" {
				rule := Rule{Predicate: &Predicate{Fact: "ring", Op: "equals", Value: "canary"}}
				if err := service.SetRule(ctx, SetRuleInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: groupID, Rule: rule}); err != nil {
					t.Fatal(err)
				}
				if _, err := h.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET update_ring='canary' WHERE id=$1`, second); err != nil {
					t.Fatal(err)
				}
			}
			write := func(session auth.Session, key string) error {
				switch route {
				case "create":
					_, err := service.Create(ctx, CreateInput{UserID: session.UserID, SessionID: session.ID, Name: "Authority Matrix", EndpointIDs: []string{first}, IdempotencyDigest: testDigest(key), RequestFingerprint: testDigest("authority-create-body")})
					return err
				case "revise":
					_, err := service.Revise(ctx, ReviseInput{UserID: session.UserID, SessionID: session.ID, GroupID: groupID, Name: "Authority Matrix", EndpointIDs: []string{second}, IdempotencyDigest: testDigest(key), RequestFingerprint: testDigest("authority-revise-body")})
					return err
				case "rule":
					return service.SetRule(ctx, SetRuleInput{UserID: session.UserID, SessionID: session.ID, GroupID: groupID, Rule: Rule{Predicate: &Predicate{Fact: "ring", Op: "equals", Value: "canary"}}})
				default:
					_, _, err := service.Evaluate(ctx, EvaluateInput{UserID: session.UserID, SessionID: session.ID, GroupID: groupID, TriggerKind: "on-demand"})
					return err
				}
			}
			before := membershipRows(ctx, t, h.ApplicationPool())
			if err := write(admin, "authority-"+route+"-admin"); err != nil {
				t.Fatalf("admin positive write: %v", err)
			}
			after := membershipRows(ctx, t, h.ApplicationPool())
			if reflect.DeepEqual(before, after) {
				t.Fatal("admin positive write had no persisted effect")
			}
			switch route {
			case "create":
				var revision, members int
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT g.current_revision, (SELECT count(*) FROM device_group_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=$1) FROM device_groups g WHERE g.name='Authority Matrix'`, first).Scan(&revision, &members); err != nil || revision != 1 || members != 1 {
					t.Fatalf("admin create revision=%d members=%d err=%v", revision, members, err)
				}
			case "revise", "rule/evaluate":
				var revision, members int
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT g.current_revision, (SELECT count(*) FROM device_group_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=$2) FROM device_groups g WHERE g.id=$1`, groupID, second).Scan(&revision, &members); err != nil || revision != 2 || members != 1 {
					t.Fatalf("admin %s revision=%d members=%d err=%v", route, revision, members, err)
				}
			case "rule":
				var fact string
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT rule #>> '{predicate,fact}' FROM device_group_rules WHERE group_id=$1`, groupID).Scan(&fact); err != nil || fact != "ring" {
					t.Fatalf("admin stored rule fact=%q err=%v", fact, err)
				}
			}
			t.Log("admin positive control persisted")
			if route == "create" {
				// Free the unique name only after the Admin's persisted write has
				// been read back. The denied actors then submit the identical body;
				// a capability mutation can actually create the group.
				if _, err := h.ApplicationPool().Exec(ctx, `UPDATE device_groups SET name='Admin Control' WHERE name='Authority Matrix'`); err != nil {
					t.Fatal(err)
				}
			}
			for _, actor := range []struct {
				name    string
				session auth.Session
			}{{"operator", operator}, {"auditor", auditor}} {
				before := membershipRows(ctx, t, h.ApplicationPool())
				if err := write(actor.session, "authority-"+route+"-"+actor.name); !errors.Is(err, ErrForbidden) {
					t.Fatalf("%s write = %v, want forbidden", actor.name, err)
				}
				if after := membershipRows(ctx, t, h.ApplicationPool()); !reflect.DeepEqual(before, after) {
					t.Fatalf("%s refusal changed membership rows: before=%v after=%v", actor.name, before, after)
				}
			}
			if route == "create" {
				beforeReplay := membershipRows(ctx, t, h.ApplicationPool())
				if err := write(operator, "authority-create-admin"); !errors.Is(err, ErrForbidden) {
					t.Fatalf("operator replay of admin create key = %v, want forbidden", err)
				}
				if afterReplay := membershipRows(ctx, t, h.ApplicationPool()); !reflect.DeepEqual(beforeReplay, afterReplay) {
					t.Fatal("operator replay changed membership rows")
				}
			}
		})
	}
}

func membershipRows(ctx context.Context, t *testing.T, pool *pgxpool.Pool) map[string]string {
	t.Helper()
	result := map[string]string{}
	for _, table := range []string{"device_groups", "device_group_revisions", "device_group_memberships", "device_group_rules", "device_group_mutation_receipts", "device_group_rule_evaluations"} {
		query := fmt.Sprintf(`SELECT COALESCE(string_agg(row_data, E'\n' ORDER BY row_data), '') FROM (SELECT to_jsonb(t)::text AS row_data FROM %s AS t) AS rows`, table)
		var rows string
		if err := pool.QueryRow(ctx, query).Scan(&rows); err != nil {
			t.Fatalf("read back %s: %v", table, err)
		}
		result[table] = rows
	}
	return result
}
