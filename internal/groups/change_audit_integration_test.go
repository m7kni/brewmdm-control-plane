package groups

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Creating a group, and changing its name, description or members, is one audit
// event in the transaction that stores it, by a person, an agent or a fleet
// configuration apply. Members that the schedule moves are one too, by no one. A write
// that changes nothing has none, and a write that cannot be audited is not stored.
func TestGroupWritesAreAudited(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	service := newGroupService(h)
	first := seedGroupEndpoint(ctx, t, h, owner.UserID, "audited-first")
	second := seedGroupEndpoint(ctx, t, h, owner.UserID, "audited-second")

	type event struct{ Name, Actor, Changes, Credential, Trigger string }
	events := func(group string) []event {
		t.Helper()
		rows, err := h.ApplicationPool().Query(ctx, `SELECT event_type,COALESCE(actor_user_id::text,''),COALESCE(data->>'changes',''),COALESCE(data->>'agentCredentialId',''),COALESCE(data->>'trigger','')
			FROM audit_events WHERE event_type IN ('device-group.created','device-group.updated') AND subject_id=$1 ORDER BY occurred_at`, group)
		if err != nil {
			t.Fatal(err)
		}
		found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[event])
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	var group string
	var want []event
	expect := func(label string, added ...event) {
		t.Helper()
		want = append(want, added...)
		if got := events(group); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: events = %+v, want %+v", label, got, want)
		}
	}

	input := CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Audited", IdempotencyDigest: testDigest("audit-create"), RequestFingerprint: testDigest("audit-create-body")}
	created, err := service.Create(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	group = created.Group.ID
	expect("create", event{"device-group.created", owner.UserID, "", "", ""})
	if _, err := service.Create(ctx, input); err != nil {
		t.Fatal(err)
	}
	expect("replayed create")

	description := "Laptops"
	revise := func(ctx context.Context, label string, session auth.Session, name string, description *string, members []string) {
		t.Helper()
		if _, err := service.Revise(ctx, ReviseInput{UserID: session.UserID, SessionID: session.ID, GroupID: group, Name: name, Description: description, EndpointIDs: members, IdempotencyDigest: testDigest(label), RequestFingerprint: testDigest(label + "-body")}); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
	}
	revise(ctx, "rename", owner, "Renamed", nil, []string{})
	expect("rename", event{"device-group.updated", owner.UserID, `["name"]`, "", ""})
	revise(ctx, "describe", owner, "Renamed", &description, []string{})
	expect("describe", event{"device-group.updated", owner.UserID, `["description"]`, "", ""})
	revise(ctx, "members", owner, "Renamed", &description, []string{first})
	expect("members", event{"device-group.updated", owner.UserID, `["members"]`, "", ""})
	revise(ctx, "nothing", owner, "Renamed", &description, []string{first})
	expect("unchanged")

	agent, agentCtx := admitGroupAgent(ctx, t, h, owner)
	revise(agentCtx, "agent", agent, "By agent", nil, []string{second})
	expect("agent", event{"device-group.updated", owner.UserID, `["name", "description", "members"]`, agent.AgentGrant.TokenID.String(), ""})

	apply := func(run func(pgx.Tx) error) {
		t.Helper()
		if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, run); err != nil {
			t.Fatal(err)
		}
	}
	actor := uuid.MustParse(owner.UserID)
	var applied uuid.UUID
	apply(func(tx pgx.Tx) error {
		var err error
		applied, _, err = service.CreateTx(ctx, tx, DefinitionTx{ActorUserID: actor, Name: "Applied", EndpointIDs: []string{}}, nil)
		return err
	})
	group, want = applied.String(), nil
	expect("applied create", event{"device-group.created", owner.UserID, "", "", ""})
	for range 2 {
		apply(func(tx pgx.Tx) error {
			_, err := service.ReviseTx(ctx, tx, applied, DefinitionTx{ActorUserID: actor, Name: "Applied", EndpointIDs: []string{first}})
			return err
		})
	}
	expect("applied members, then the same again", event{"device-group.updated", owner.UserID, `["members"]`, "", ""})

	// A person's evaluation that moves members is audited.
	seedDynamicDeviceFact(ctx, t, h, first, time.Now().UTC(), "26.0", "Mac16,1", "arm64", true)
	dynamic, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "By rule", IdempotencyDigest: testDigest("audit-rule"), RequestFingerprint: testDigest("audit-rule-body")})
	if err != nil {
		t.Fatal(err)
	}
	group, want = dynamic.Group.ID, []event{{"device-group.created", owner.UserID, "", "", ""}}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group, Rule: Rule{Predicate: &Predicate{Fact: "hardware_model", Op: "equals", Value: "Mac16,1"}}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, _, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group, TriggerKind: "on-demand"}); err != nil {
			t.Fatal(err)
		}
	}
	expect("evaluation", event{"device-group.updated", owner.UserID, `["members"]`, "", ""})

	// So is the schedule's, which names no person, and only when members move.
	schedule := func() {
		t.Helper()
		if _, err := service.EvaluateScheduled(ctx); err != nil {
			t.Fatal(err)
		}
	}
	schedule()
	expect("scheduled evaluation that moves nobody")
	seedDynamicDeviceFact(ctx, t, h, second, time.Now().UTC(), "26.0", "Mac16,1", "arm64", true)
	schedule()
	expect("scheduled evaluation", event{"device-group.updated", "", `["members"]`, "", "schedule"})

	// The database refuses what the events do not say.
	for label, row := range map[string]struct {
		name, data string
		actor      any
	}{
		"no actor":       {"device-group.created", `{"schemaVersion":1}`, nil},
		"create changes": {"device-group.created", `{"schemaVersion":1,"changes":["name"]}`, owner.UserID},
		"no change":      {"device-group.updated", `{"schemaVersion":1,"changes":[]}`, owner.UserID},
		"unknown change": {"device-group.updated", `{"schemaVersion":1,"changes":["rule"]}`, owner.UserID},
		"a group name":   {"device-group.updated", `{"schemaVersion":1,"changes":["name"],"name":"x"}`, owner.UserID},
	} {
		_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,$4,clock_timestamp(),$5::jsonb)`, uuid.New(), row.name, row.actor, uuid.New(), row.data)
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.ConstraintName != "audit_events_device_group_change_check" {
			t.Errorf("%s: %v", label, err)
		}
	}

	for _, statement := range []string{
		`CREATE FUNCTION refuse_group_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type = 'device-group.created' THEN RAISE EXCEPTION 'synthetic audit unavailable'; END IF; RETURN NEW; END $$`,
		`CREATE TRIGGER refuse_group_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION refuse_group_audit()`,
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Unaudited", IdempotencyDigest: testDigest("audit-refused"), RequestFingerprint: testDigest("audit-refused-body")}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unaudited create = %v, want %v", err, ErrUnavailable)
	}
	var stored int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_groups WHERE name='Unaudited'`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("groups stored without their event = %d, %v", stored, err)
	}
}
