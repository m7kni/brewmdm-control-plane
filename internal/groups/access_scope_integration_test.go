package groups

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAccessGroupRulesAndMembers(t *testing.T) {
	ctx := t.Context()
	h := startGroupSchema(t)
	owner := seedGroupSession(ctx, t, h, "owner")
	admin := seedGroupSession(ctx, t, h, "admin")
	first := seedGroupEndpoint(ctx, t, h, owner.UserID, "first")
	second := seedGroupEndpoint(ctx, t, h, owner.UserID, "second")
	s := newGroupService(h)
	root := testdb.DeviceAccessGroup(t, h, owner.UserID, admin.UserID, first)
	child, err := s.Create(ctx, CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: "Source", EndpointIDs: []string{second}, IdempotencyDigest: testDigest("child"), RequestFingerprint: testDigest("source")})
	if err != nil {
		t.Fatal(err)
	}
	testdb.SetAccessRule(t, h, owner.UserID, root, `{"predicate":{"fact":"device_group","op":"absent","value":"`+child.Group.ID+`"}}`)
	refused := func(operation string, err error) {
		t.Helper()
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("%s = %v, want forbidden", operation, err)
		}
	}
	_, err = s.Revise(ctx, ReviseInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: child.Group.ID, Name: "Source", EndpointIDs: []string{first}, IdempotencyDigest: testDigest("revise"), RequestFingerprint: testDigest("first")})
	refused("revise excluded group", err)
	_, _, err = s.Evaluate(ctx, EvaluateInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: root, TriggerKind: "on-demand"})
	refused("evaluate", err)
	rule := Rule{Predicate: &Predicate{Fact: "ring", Op: "equals", Value: "canary"}}
	for _, id := range []string{child.Group.ID, root} {
		refused("set rule", s.SetRule(ctx, SetRuleInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: id, Rule: rule}))
	}
	if err := s.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: root, Rule: rule}); err != nil {
		t.Fatalf("fleet-wide set rule: %v", err)
	}
	refused("delete", s.Delete(ctx, admin.UserID, admin.ID, root))
	results, err := s.EvaluateScheduled(ctx)
	if err != nil || len(results) != 1 || results[0].GroupID != root {
		t.Fatalf("scheduled access group evaluation = %+v, %v", results, err)
	}
}

func TestAccessGroupApplyTx(t *testing.T) {
	ctx := t.Context()
	h := startGroupSchema(t)
	owner := seedGroupSession(ctx, t, h, "owner")
	admin := seedGroupSession(ctx, t, h, "admin")
	first := seedGroupEndpoint(ctx, t, h, owner.UserID, "first")
	root := testdb.DeviceAccessGroup(t, h, owner.UserID, admin.UserID, first)
	testdb.SetAccessRule(t, h, owner.UserID, root, `{"predicate":{"fact":"ring","op":"equals","value":"broad"}}`)
	id := uuid.MustParse(root)
	s := newGroupService(h)
	for _, actor := range []string{admin.UserID, owner.UserID} {
		for _, action := range []string{"rule", "members"} {
			tx, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
				t.Fatal(err)
			}
			if action == "rule" {
				err = s.SetRuleTx(ctx, tx, id, uuid.MustParse(actor), Rule{Predicate: &Predicate{Fact: "ring", Op: "equals", Value: "canary"}})
			} else {
				_, err = s.ReviseTx(ctx, tx, id, DefinitionTx{ActorUserID: uuid.MustParse(actor), Name: "Settings", EndpointIDs: []string{first}})
			}
			if rollback := tx.Rollback(ctx); rollback != nil {
				t.Fatal(rollback)
			}
			if actor == admin.UserID && !errors.Is(err, ErrForbidden) || actor == owner.UserID && err != nil {
				t.Errorf("%s limited=%v: %v", action, actor == admin.UserID, err)
			}
		}
	}
}

func TestAccessGroupApplySnapshotBeforeRuleChange(t *testing.T) {
	ctx := t.Context()
	h := startGroupSchema(t)
	owner := seedGroupSession(ctx, t, h, "owner")
	admin := seedGroupSession(ctx, t, h, "admin")
	device := seedGroupEndpoint(ctx, t, h, owner.UserID, "first")
	root := testdb.DeviceAccessGroup(t, h, owner.UserID, admin.UserID, device)
	tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_current_snapshot()`); err != nil {
		t.Fatal(err)
	}
	rule := Rule{Predicate: &Predicate{Fact: "device_name", Op: "equals", Value: "Office"}}
	if err := newGroupService(h).SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: root, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	var pg *pgconn.PgError
	if err := secrettarget.LockGroupWriter(ctx, tx); !errors.As(err, &pg) || pg.Code != "40001" {
		t.Fatalf("apply with a snapshot before the access rule change: %v", err)
	}
}
