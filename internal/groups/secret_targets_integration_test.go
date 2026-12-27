package groups

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// These tests cover #1547: choosing the group an endpoint secret goes to needs
// a fresh endpoint-secrets.manage session, and from then on the group's
// membership and rule follow ordinary group-management authority, for an agent
// grant as for a person.

type secretTargetKey struct{}

func (secretTargetKey) WithDEK(_ context.Context, fn func([]byte) error) error {
	key := bytes.Repeat([]byte{0x5a}, 32)
	defer clear(key)
	return fn(key)
}

func newSecretTargetService(t *testing.T, h *testdb.Harness) *endpointsecret.Service {
	t.Helper()
	cipher, err := endpointsecret.NewAESGCMCipher(secretTargetKey{}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := endpointsecret.NewService(h.ApplicationPool(), cipher, endpointsecret.PostgresSessionAuthorizer{})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

// seedFreshOwner returns an Owner session that signed in just now, the
// authority endpoint secret writes require.
func seedFreshOwner(ctx context.Context, t *testing.T, h *testdb.Harness) auth.Session {
	t.Helper()
	return seedGroupSession(ctx, t, h, "owner")
}

func targetSecretAt(ctx context.Context, t *testing.T, secrets *endpointsecret.Service, owner auth.Session, name string, groupIDs ...string) string {
	t.Helper()
	view, err := secrets.Set(ctx, owner, endpointsecret.SetInput{DisplayName: name, EnvironmentVariableName: name, Value: "synthetic-value", Targets: endpointsecret.Target{GroupIDs: groupIDs}})
	if err != nil {
		t.Fatalf("target secret %s at %v: %v", name, groupIDs, err)
	}
	return view.ID
}

func currentMembers(ctx context.Context, t *testing.T, h *testdb.Harness, groupID string) []string {
	t.Helper()
	var members []string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(array_agg(m.endpoint_id::text ORDER BY m.endpoint_id),ARRAY[]::text[]) FROM device_groups g JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision WHERE g.id=$1`, groupID).Scan(&members); err != nil {
		t.Fatalf("read current members: %v", err)
	}
	return members
}

func assignCustodian(ctx context.Context, t *testing.T, h *testdb.Harness, session auth.Session, endpointID, label string) {
	t.Helper()
	metadata, err := devicemeta.NewService(h.ApplicationPool(), devicemeta.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, CustodianLabelUTF8Bytes: 128, NoteBodyUTF8Bytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := metadata.AssignCustodian(ctx, session, endpointID, uuid.NewString(), devicemeta.CustodianInput{Label: label}); err != nil {
		t.Fatalf("assign custodian %q: %v", label, err)
	}
}

func custodianRule(label string) Rule {
	return Rule{Predicate: &Predicate{Fact: "custodian", Op: "equals", Value: label}}
}

func TestSecretTargetedGroupFollowsGroupManagementAuthority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	admin := seedGroupSession(ctx, t, h, "admin")
	operator := seedGroupSession(ctx, t, h, "operator")
	first := seedGroupEndpoint(ctx, t, h, owner.UserID, "first")
	second := seedGroupEndpoint(ctx, t, h, owner.UserID, "second")
	assignCustodian(ctx, t, h, owner, second, "pool-b")
	service := newGroupService(h)
	secrets := newSecretTargetService(t, h)

	create := func(name string) string {
		created, err := service.Create(ctx, CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: name, EndpointIDs: []string{first}, IdempotencyDigest: testDigest("create-" + name), RequestFingerprint: testDigest("create-body-" + name)})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return created.Group.ID
	}
	static := create("Secret static")
	dynamic := create("Secret dynamic")
	if err := service.SetRule(ctx, SetRuleInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: dynamic, Rule: custodianRule("pool-a")}); err != nil {
		t.Fatalf("admin sets rule before any target: %v", err)
	}

	// Choosing the group a secret goes to still needs a fresh
	// endpoint-secrets.manage session. A group manager and an
	// Owner whose sign-in is stale are refused and record no target.
	stale := seedFreshOwner(ctx, t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-($2::double precision * interval '1 second') WHERE id=$1`, stale.ID, (authz.FreshnessWindow + time.Minute).Seconds()); err != nil {
		t.Fatal(err)
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := h.ApplicationPool().QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	manager := seedGroupManager(ctx, t, h, owner)
	for name, session := range map[string]auth.Session{"group manager": manager, "stale owner": stale} {
		if _, err := secrets.Set(ctx, session, endpointsecret.SetInput{DisplayName: "Refused", EnvironmentVariableName: "REFUSED", Value: "synthetic-value", Targets: endpointsecret.Target{GroupIDs: []string{static}}}); !errors.Is(err, endpointsecret.ErrForbidden) {
			t.Fatalf("%s targets a secret at a group = %v, want forbidden", name, err)
		}
	}
	if targets := count(`SELECT count(*) FROM endpoint_secret_group_targets`); targets != 0 {
		t.Fatalf("refused targeting left %d targets", targets)
	}
	secretID := targetSecretAt(ctx, t, secrets, admin, "SECRET_TARGET", static, dynamic)
	// The targeting is recorded against the endpoint-secrets.manage actor.
	if recorded := count(`SELECT count(*) FROM endpoint_secret_audit_events e JOIN endpoint_secret_group_targets g ON g.secret_id=e.secret_id WHERE e.action='set' AND e.secret_id=$1 AND e.actor_user_id=$2`, secretID, admin.UserID); recorded != 2 {
		t.Fatalf("targeting audit for the two groups = %d, want 2", recorded)
	}

	revise := func(session auth.Session, groupID, key string, members ...string) error {
		_, err := service.Revise(ctx, ReviseInput{UserID: session.UserID, SessionID: session.ID, GroupID: groupID, Name: "Renamed " + key, EndpointIDs: members, IdempotencyDigest: testDigest("revise-" + key), RequestFingerprint: testDigest("revise-body-" + key)})
		return err
	}
	setRule := func(session auth.Session, label string) error {
		return service.SetRule(ctx, SetRuleInput{UserID: session.UserID, SessionID: session.ID, GroupID: dynamic, Rule: custodianRule(label)})
	}
	evaluate := func(session auth.Session) error {
		_, _, err := service.Evaluate(ctx, EvaluateInput{UserID: session.UserID, SessionID: session.ID, GroupID: dynamic, TriggerKind: "on-demand"})
		return err
	}

	// An Operator does not hold device-groups.manage, so a target changes nothing for them.
	before := membershipRows(ctx, t, h.ApplicationPool())
	for name, write := range map[string]func() error{
		"static membership": func() error { return revise(operator, static, "operator-static", first, second) },
		"rule":              func() error { return setRule(operator, "pool-b") },
		"evaluate":          func() error { return evaluate(operator) },
	} {
		if err := write(); !errors.Is(err, ErrForbidden) {
			t.Fatalf("operator %s = %v, want forbidden", name, err)
		}
	}
	if after := membershipRows(ctx, t, h.ApplicationPool()); !reflect.DeepEqual(before, after) {
		t.Fatal("operator refusal changed group rows")
	}

	// A group manager need not hold endpoint-secrets.manage to change membership.
	if err := revise(manager, static, "manager-static", first, second); err != nil {
		t.Fatalf("manager revise of a secret-targeted group: %v", err)
	}
	if got := currentMembers(ctx, t, h, static); !reflect.DeepEqual(got, sortedStrings([]string{first, second})) {
		t.Fatalf("static members after manager revise = %v", got)
	}
	if err := setRule(manager, "pool-b"); err != nil {
		t.Fatalf("manager set rule of a secret-targeted group: %v", err)
	}
	if err := evaluate(manager); err != nil {
		t.Fatalf("manager evaluate of a secret-targeted group: %v", err)
	}
	if got := currentMembers(ctx, t, h, dynamic); !reflect.DeepEqual(got, []string{second}) {
		t.Fatalf("dynamic members after manager evaluate = %v, want [%s]", got, second)
	}
	// The membership changes are recorded against the manager who made them.
	if recorded := count(`SELECT count(*) FROM device_groups g JOIN device_group_revisions r ON r.group_id=g.id AND r.revision=g.current_revision WHERE g.id=ANY($1::uuid[]) AND r.revision>1 AND r.created_by_user_id=$2`, []string{static, dynamic}, manager.UserID); recorded != 2 {
		t.Fatalf("revisions recorded against the manager = %d, want 2", recorded)
	}
	if recorded := count(`SELECT count(*) FROM device_group_rule_evaluations WHERE group_id=$1 AND trigger_kind='on-demand' AND triggered_by_user_id=$2 AND resulting_revision IS NOT NULL`, dynamic, manager.UserID); recorded != 1 {
		t.Fatalf("evaluations recorded against the manager = %d, want 1", recorded)
	}
	if recorded := count(`SELECT count(*) FROM device_group_rule_evaluations WHERE group_id=$1 AND triggered_by_user_id=$2 AND resulting_revision IS NULL`, dynamic, manager.UserID); recorded != 1 {
		t.Fatalf("rule edits recorded against the manager = %d, want 1", recorded)
	}

	// A stale Owner sign-in is an ordinary device-groups.manage session.
	if err := revise(stale, static, "stale-owner", first); err != nil {
		t.Fatalf("stale owner revise: %v", err)
	}
	if got := currentMembers(ctx, t, h, static); !reflect.DeepEqual(got, []string{first}) {
		t.Fatalf("static members after stale owner revise = %v", got)
	}

	// An agent grant manages the group with its Owner's authority. Each use names
	// the one resource it changed.
	agentRevise := func(key string) error {
		agent, agentCtx := admitGroupAgent(ctx, t, h, owner)
		_, err := service.Revise(agentCtx, ReviseInput{UserID: agent.UserID, GroupID: static, Name: "Agent " + key, EndpointIDs: []string{second}, IdempotencyDigest: testDigest("agent-" + key), RequestFingerprint: testDigest("agent-body-" + key)})
		return err
	}
	if err := agentRevise("targeted"); err != nil {
		t.Fatalf("agent revise of a secret-targeted group: %v", err)
	}
	if got := currentMembers(ctx, t, h, static); !reflect.DeepEqual(got, []string{second}) {
		t.Fatalf("static members after the agent revise = %v, want [%s]", got, second)
	}
	agent, agentCtx := admitGroupAgent(ctx, t, h, owner)
	if err := service.SetRule(agentCtx, SetRuleInput{UserID: agent.UserID, GroupID: dynamic, Rule: custodianRule("pool-c")}); err != nil {
		t.Fatalf("agent set rule of a secret-targeted group: %v", err)
	}
	if recorded := count(`SELECT count(*) FROM audit_events WHERE event_type='device-group.rule.changed' AND subject_id=$1 AND actor_user_id=$2 AND data::text LIKE '%'||$3||'%'`, dynamic, owner.UserID, agent.AgentGrant.TokenID.String()); recorded != 1 {
		t.Fatalf("rule changes that name the credential and its Owner = %d, want 1", recorded)
	}
	agent, agentCtx = admitGroupAgent(ctx, t, h, owner)
	if _, _, err := service.Evaluate(agentCtx, EvaluateInput{UserID: agent.UserID, GroupID: dynamic, TriggerKind: "on-demand"}); err != nil {
		t.Fatalf("agent evaluate of a secret-targeted group: %v", err)
	}
	if got := currentMembers(ctx, t, h, dynamic); len(got) != 0 {
		t.Fatalf("dynamic members after the agent evaluate = %v, want none", got)
	}
	if err := secrets.Delete(ctx, owner, secretID); err != nil {
		t.Fatalf("delete secret: %v", err)
	}
	if err := agentRevise("after-delete"); err != nil {
		t.Fatalf("agent revise after the secret is deleted: %v", err)
	}
}

func TestScheduledEvaluationGrowsAndShrinksSecretTargetedGroup(t *testing.T) {
	t.Parallel()
	for _, codeOwned := range []bool{false, true} {
		t.Run(map[bool]string{false: "console group", true: "code-owned group"}[codeOwned], func(t *testing.T) {
			ctx := context.Background()
			h := startGroupSchema(t)
			owner := seedFreshOwner(ctx, t, h)
			// An Operator assigns custodians, the fact the rule reads, and holds
			// neither device-groups.manage nor endpoint-secrets.manage.
			operator := seedGroupSession(ctx, t, h, "operator")
			member := seedGroupEndpoint(ctx, t, h, owner.UserID, "member")
			newcomer := seedGroupEndpoint(ctx, t, h, owner.UserID, "newcomer")
			service := newGroupService(h)

			created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Secret pool", IdempotencyDigest: testDigest("create-pool"), RequestFingerprint: testDigest("create-pool-body")})
			if err != nil {
				t.Fatal(err)
			}
			groupID := created.Group.ID
			if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: groupID, Rule: custodianRule("pool-a")}); err != nil {
				t.Fatal(err)
			}
			if codeOwned {
				receipt := seedOwnershipReceipt(t, h, owner.UserID, "0123456789abcdef0123456789abcdef01234567")
				tx, err := h.ApplicationPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if err := codeownership.RecordApplyTx(ctx, tx, receipt, []codeownership.Adoption{{Key: "pool", Class: "group", ID: uuid.MustParse(groupID), Desired: []byte(`{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"pool","desiredState":"present","spec":{"name":"Secret pool","rule":{"predicate":{"fact":"custodian","op":"equals","value":"pool-a"}}}}`)}}); err != nil {
					t.Fatal(err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				// The definition stays in code: a console evaluation is refused, so
				// the schedule is the only way this group's members move.
				var conflict *codeownership.Conflict
				if _, _, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: groupID, TriggerKind: "on-demand"}); !errors.As(err, &conflict) {
					t.Fatalf("console evaluation of a code-owned group = %v, want code-owned", err)
				}
			}
			schedule := func(stage string, want ...string) {
				t.Helper()
				if _, err := service.EvaluateScheduled(ctx); err != nil {
					t.Fatalf("%s: %v", stage, err)
				}
				if got := currentMembers(ctx, t, h, groupID); len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
					t.Fatalf("%s: members = %v, want %v", stage, got, want)
				}
			}
			targetSecretAt(ctx, t, newSecretTargetService(t, h), owner, "POOL_SECRET", groupID)
			// Every session goes stale, so nothing below can lean on a fresh one.
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-($1::double precision * interval '1 second')`, (authz.FreshnessWindow + time.Minute).Seconds()); err != nil {
				t.Fatal(err)
			}

			schedule("nobody matches")
			assignCustodian(ctx, t, h, operator, member, "pool-a")
			schedule("first device gained", member)
			assignCustodian(ctx, t, h, operator, newcomer, "pool-a")
			assignCustodian(ctx, t, h, operator, member, "pool-b")
			schedule("one gained and one lost", newcomer)
			schedule("unchanged", newcomer)
			assignCustodian(ctx, t, h, operator, newcomer, "pool-b")
			schedule("last device lost")
			// The evaluations are recorded as the schedule's own, with no user.
			var evaluations, attributed int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*),count(triggered_by_user_id) FROM device_group_rule_evaluations WHERE group_id=$1 AND trigger_kind='schedule'`, groupID).Scan(&evaluations, &attributed); err != nil || evaluations == 0 || attributed != 0 {
				t.Fatalf("schedule evaluations=%d attributed to a user=%d err=%v", evaluations, attributed, err)
			}
		})
	}
}

// A scheduled evaluation has no user of its own, so its revision names whoever
// wrote the rule that selected the members, not the rule's first author.
func TestScheduledEvaluationNamesTheRuleEditor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	admin := seedGroupSession(ctx, t, h, "admin")
	device := seedGroupEndpoint(ctx, t, h, owner.UserID, "device")
	assignCustodian(ctx, t, h, owner, device, "pool-b")
	service := newGroupService(h)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Edited pool", IdempotencyDigest: testDigest("create-edited"), RequestFingerprint: testDigest("create-edited-body")})
	if err != nil {
		t.Fatal(err)
	}
	groupID := created.Group.ID
	setRule := func(session auth.Session, label string) {
		t.Helper()
		if err := service.SetRule(ctx, SetRuleInput{UserID: session.UserID, SessionID: session.ID, GroupID: groupID, Rule: custodianRule(label)}); err != nil {
			t.Fatalf("set rule %s: %v", label, err)
		}
	}
	// An edit is a rule row with no resulting revision; its digest is the stored
	// rule's, as an evaluation records it.
	type edit struct{ editor, digest string }
	edits := func() []edit {
		t.Helper()
		rows, err := h.ApplicationPool().Query(ctx, `SELECT triggered_by_user_id::text,encode(rule_digest,'hex') FROM device_group_rule_evaluations WHERE group_id=$1 AND resulting_revision IS NULL ORDER BY evaluated_at`, groupID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var found []edit
		for rows.Next() {
			var next edit
			if err := rows.Scan(&next.editor, &next.digest); err != nil {
				t.Fatal(err)
			}
			found = append(found, next)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return found
	}
	storedDigest := func() string {
		t.Helper()
		var digest string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT encode(sha256(convert_to(rule::text,'UTF8')),'hex') FROM device_group_rules WHERE group_id=$1`, groupID).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	currentAuthor := func() string {
		t.Helper()
		var author string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT r.created_by_user_id::text FROM device_groups g JOIN device_group_revisions r ON r.group_id=g.id AND r.revision=g.current_revision WHERE g.id=$1`, groupID).Scan(&author); err != nil {
			t.Fatal(err)
		}
		return author
	}
	schedule := func(stage string, want ...string) {
		t.Helper()
		if _, err := service.EvaluateScheduled(ctx); err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		if got := currentMembers(ctx, t, h, groupID); len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
			t.Fatalf("%s: members = %v, want %v", stage, got, want)
		}
	}

	setRule(owner, "pool-a")
	before := storedDigest()
	if got := edits(); got != nil {
		t.Fatalf("the first save is recorded as an edit: %v", got)
	}
	targetSecretAt(ctx, t, newSecretTargetService(t, h), owner, "EDITED_SECRET", groupID)
	schedule("owner's rule")

	setRule(admin, "pool-b")
	after := storedDigest()
	want := []edit{{admin.UserID, after}}
	if before == after {
		t.Fatal("fixture: both rules have one digest")
	}
	if got := edits(); !reflect.DeepEqual(got, want) {
		t.Fatalf("recorded edits = %v, want %v", got, want)
	}
	// Saving the rule it already has is not an edit, and renaming the group
	// does not make the Owner the rule's editor.
	setRule(owner, "pool-b")
	if got := edits(); !reflect.DeepEqual(got, want) {
		t.Fatalf("recorded edits after an unchanged save = %v, want %v", got, want)
	}
	if _, err := service.Revise(ctx, ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: groupID, Name: "Renamed pool", EndpointIDs: []string{}, IdempotencyDigest: testDigest("rename-edited"), RequestFingerprint: testDigest("rename-edited-body")}); err != nil {
		t.Fatal(err)
	}
	schedule("admin's rule", device)
	if author := currentAuthor(); author != admin.UserID {
		t.Fatalf("delivered membership names %s, want the admin %s who wrote the rule (owner %s)", author, admin.UserID, owner.UserID)
	}
	// A fact change under the same rule is still the Admin's rule at work.
	assignCustodian(ctx, t, h, owner, device, "pool-c")
	schedule("fact moved")
	if author := currentAuthor(); author != admin.UserID {
		t.Fatalf("membership after a fact change names %s, want %s", author, admin.UserID)
	}
	// A rule saved before edits were recorded keeps its first author.
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM device_group_rule_evaluations WHERE group_id=$1`, groupID); err != nil {
		t.Fatal(err)
	}
	assignCustodian(ctx, t, h, owner, device, "pool-b")
	schedule("unrecorded edit", device)
	if author := currentAuthor(); author != owner.UserID {
		t.Fatalf("membership of an unrecorded rule names %s, want its first author %s", author, owner.UserID)
	}
}

// waitForBlockedBy waits until some backend is waiting on a lock held by the
// backend holder, so the test proves an actual lock wait, not a lucky order.
func waitForBlockedBy(ctx context.Context, t *testing.T, h *testdb.Harness, holder int32) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var blocked bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, holder).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no backend waited on the uncommitted target add")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// admitGroupAgent admits an agent grant for a group revision and returns its
// session and the context the router would give the service.
func admitGroupAgent(ctx context.Context, t *testing.T, h *testdb.Harness, owner auth.Session) (auth.Session, context.Context) {
	t.Helper()
	tokens, err := apitoken.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: "group agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := tokens.AdmitAgent(ctx, minted.Secret, "POST /api/v1/device-groups/{groupId}/revisions")
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{UserID: admitted.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(admitted.TokenID), UseID: admitted.UseID, Capability: authz.DeviceGroupsManage}}
	return session, audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), admitted.UseID)
}

func TestConcurrentSecretTargetAddCannotRaceGroupChanges(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"agent revise", "admin revise", "scheduled evaluation"} {
		t.Run(path, func(t *testing.T) {
			ctx := context.Background()
			h := startGroupSchema(t)
			owner := seedFreshOwner(ctx, t, h)
			admin := seedGroupSession(ctx, t, h, "admin")
			member := seedGroupEndpoint(ctx, t, h, owner.UserID, "member")
			newcomer := seedGroupEndpoint(ctx, t, h, owner.UserID, "newcomer")
			service := newGroupService(h)
			created, err := service.Create(ctx, CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: "Race", EndpointIDs: []string{member}, IdempotencyDigest: testDigest("race-create"), RequestFingerprint: testDigest("race-create-body")})
			if err != nil {
				t.Fatal(err)
			}
			groupID := created.Group.ID
			if path == "scheduled evaluation" {
				if err := service.SetRule(ctx, SetRuleInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: groupID, Rule: custodianRule("pool-a")}); err != nil {
					t.Fatal(err)
				}
				assignCustodian(ctx, t, h, owner, member, "pool-a")
				if _, err := service.EvaluateScheduled(ctx); err != nil {
					t.Fatal(err)
				}
				assignCustodian(ctx, t, h, owner, newcomer, "pool-a")
			}

			actor, actorCtx := admin, ctx
			if path == "agent revise" {
				actor, actorCtx = admitGroupAgent(ctx, t, h, owner)
			}
			// Not the actor, so the group row is the only row the two contend on.
			creator := seedGroupSession(ctx, t, h, "owner")

			// Hold a target add open exactly as endpointsecret.Service.Set
			// writes it: the secret row, then the group target, whose foreign
			// key takes a key-share lock on the group row.
			blocker, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(ctx) }()
			var holder int32
			if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
				t.Fatal(err)
			}
			secretID := uuid.NewString()
			if _, err := blocker.Exec(ctx, `INSERT INTO endpoint_secrets (id,display_name,environment_variable_name,created_by_user_id,created_at) VALUES ($1,'Race','RACE_SECRET',$2,clock_timestamp())`, secretID, creator.UserID); err != nil {
				t.Fatal(err)
			}
			if _, err := blocker.Exec(ctx, `INSERT INTO endpoint_secret_group_targets (secret_id,group_id) VALUES ($1,$2)`, secretID, groupID); err != nil {
				t.Fatal(err)
			}

			done := make(chan error, 1)
			go func() {
				if path != "scheduled evaluation" {
					_, err := service.Revise(actorCtx, ReviseInput{UserID: actor.UserID, SessionID: actor.ID, GroupID: groupID, Name: "Race", EndpointIDs: []string{member, newcomer}, IdempotencyDigest: testDigest("race-revise"), RequestFingerprint: testDigest("race-revise-body")})
					done <- err
					return
				}
				_, err := service.EvaluateScheduled(ctx)
				done <- err
			}()
			waitForBlockedBy(ctx, t, h, holder)
			if err := blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			err = <-done
			if err != nil {
				t.Fatalf("%s racing a target add: %v", path, err)
			}
			want := sortedStrings([]string{member, newcomer})
			if got := currentMembers(ctx, t, h, groupID); !reflect.DeepEqual(got, want) {
				t.Fatalf("members after %s raced a target add = %v, want %v", path, got, want)
			}
		})
	}
}

// A check-policy-targeted group still needs a fresh Owner or Admin. One whose
// sign-in goes stale while the revise waits, for the group row or for an
// endpoint row it is adding, is refused: freshness is judged after every wait,
// not when the request began.
func TestCheckPolicyFreshnessIsJudgedAfterTheGroupLockWait(t *testing.T) {
	t.Parallel()
	reviseWhileSignInGoesStale(t, func(groupID, _ string) (string, string) {
		return `SELECT id FROM device_groups WHERE id=$1 FOR UPDATE`, groupID
	})
}

func TestCheckPolicyFreshnessIsJudgedAfterTheEndpointLockWait(t *testing.T) {
	t.Parallel()
	reviseWhileSignInGoesStale(t, func(_, newcomer string) (string, string) {
		return `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, newcomer
	})
}

func reviseWhileSignInGoesStale(t *testing.T, hold func(groupID, newcomer string) (string, string)) {
	t.Helper()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	member := seedGroupEndpoint(ctx, t, h, owner.UserID, "member")
	newcomer := seedGroupEndpoint(ctx, t, h, owner.UserID, "newcomer")
	service := newGroupService(h)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Freshness", EndpointIDs: []string{member}, IdempotencyDigest: testDigest("fresh-create"), RequestFingerprint: testDigest("fresh-create-body")})
	if err != nil {
		t.Fatal(err)
	}
	groupID := created.Group.ID
	seedCheckPolicyTarget(ctx, t, h, owner, groupID)
	// Fresh now, stale three seconds from now.
	var staleAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-($2::double precision * interval '1 second') WHERE id=$1 RETURNING fresh_at+($3::double precision * interval '1 second')`, owner.ID, (authz.FreshnessWindow - 3*time.Second).Seconds(), authz.FreshnessWindow.Seconds()).Scan(&staleAt); err != nil {
		t.Fatal(err)
	}

	blocker, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	var holder int32
	if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	query, row := hold(groupID, newcomer)
	if _, err := blocker.Exec(ctx, query, row); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := service.Revise(ctx, ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: groupID, Name: "Freshness", EndpointIDs: []string{member, newcomer}, IdempotencyDigest: testDigest("fresh-revise"), RequestFingerprint: testDigest("fresh-revise-body")})
		done <- err
	}()
	waitForBlockedBy(ctx, t, h, holder)
	// Wait for the database clock to pass the freshness boundary, then release.
	for {
		var stale bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()>=$1`, staleAt).Scan(&stale); err != nil {
			t.Fatal(err)
		}
		if stale {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("revise returned before the held lock was released: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrForbidden) {
		t.Fatalf("revise after the sign-in went stale during the wait = %v, want forbidden", err)
	}
	if got := currentMembers(ctx, t, h, groupID); !reflect.DeepEqual(got, []string{member}) {
		t.Fatalf("members after the refused revise = %v, want only [%s]", got, member)
	}
}
