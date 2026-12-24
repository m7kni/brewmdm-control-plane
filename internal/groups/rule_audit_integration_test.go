package groups

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Every edit of a group's rule is one device-group.rule.changed event in the
// transaction that stores it, with the stored rule's digest (#1730). An unchanged
// save is not an edit, an agent's edit names its credential and its use, and an
// edit that cannot be audited is not stored.
func TestRuleEditsAreAudited(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	admin := seedGroupSession(ctx, t, h, "admin")
	service := newGroupService(h)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Audited pool", IdempotencyDigest: testDigest("create-audited"), RequestFingerprint: testDigest("create-audited-body")})
	if err != nil {
		t.Fatal(err)
	}
	model := func(value string) Rule {
		return Rule{Predicate: &Predicate{Fact: "hardware_model", Op: "equals", Value: value}}
	}
	type event struct{ Actor, Change, Digest, Credential string }
	events := func(group string) []event {
		t.Helper()
		rows, err := h.ApplicationPool().Query(ctx, `SELECT actor_user_id::text,data->>'change',data->>'ruleDigest',COALESCE(data->>'agentCredentialId','') FROM audit_events
			WHERE event_type='device-group.rule.changed' AND subject_id=$1 ORDER BY occurred_at`, group)
		if err != nil {
			t.Fatal(err)
		}
		found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[event])
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	stored := func(group string) string {
		t.Helper()
		var digest string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT encode(sha256(convert_to(rule::text,'UTF8')),'hex') FROM device_group_rules WHERE group_id=$1`, group).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	group := created.Group.ID
	var want []event
	edit := func(ctx context.Context, label string, session auth.Session, rule Rule, change, credential string) {
		t.Helper()
		if err := service.SetRule(ctx, SetRuleInput{UserID: session.UserID, SessionID: session.ID, GroupID: group, Rule: rule}); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if change != "" {
			want = append(want, event{session.UserID, change, stored(group), credential})
		}
		if got := events(group); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: events = %+v, want %+v", label, got, want)
		}
	}
	edit(ctx, "first save", owner, model("Mac16,1"), "set", "")
	edit(ctx, "replacement", admin, model("Mac16,2"), "replaced", "")
	edit(ctx, "unchanged save", owner, model("Mac16,2"), "", "")

	agent, agentCtx := admitGroupAgent(ctx, t, h, owner)
	edit(agentCtx, "agent replacement", agent, model("Mac16,3"), "replaced", agent.AgentGrant.TokenID.String())
	var linked int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM api_agent_domain_events link JOIN audit_events event ON event.id=link.event_id
		WHERE link.use_event_id=$1 AND event.event_type='device-group.rule.changed' AND event.subject_id=$2`, agent.AgentGrant.UseID, group).Scan(&linked); err != nil || linked != 1 {
		t.Fatalf("events linked to the agent's use = %d, %v; want 1", linked, err)
	}

	// A group the fleet configuration applies is audited through the same seam.
	var applied uuid.UUID
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		rule := model("Mac16,1")
		var err error
		applied, _, err = service.CreateTx(ctx, tx, DefinitionTx{ActorUserID: uuid.MustParse(owner.UserID), Name: "Applied pool", EndpointIDs: []string{}}, &rule)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	wantApplied := []event{{owner.UserID, "set", stored(applied.String()), ""}}
	if got := events(applied.String()); !reflect.DeepEqual(got, wantApplied) {
		t.Fatalf("applied group: events = %+v, want %+v", got, wantApplied)
	}
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return service.SetRuleTx(ctx, tx, applied, uuid.MustParse(admin.UserID), model("Mac16,2"))
	}); err != nil {
		t.Fatal(err)
	}
	wantApplied = append(wantApplied, event{admin.UserID, "replaced", stored(applied.String()), ""})
	if got := events(applied.String()); !reflect.DeepEqual(got, wantApplied) {
		t.Fatalf("applied replacement: events = %+v, want %+v", got, wantApplied)
	}

	for _, statement := range []string{
		`CREATE FUNCTION refuse_rule_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type = 'device-group.rule.changed' THEN RAISE EXCEPTION 'synthetic audit unavailable'; END IF; RETURN NEW; END $$`,
		`CREATE TRIGGER refuse_rule_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION refuse_rule_audit()`,
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	before := stored(group)
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group, Rule: model("Mac16,1")}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unaudited edit = %v, want %v", err, ErrUnavailable)
	}
	if after := stored(group); after != before {
		t.Fatal("a rule edit that could not be audited was stored")
	}
}
