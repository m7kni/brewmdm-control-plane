package fleetbrewfilesuite

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

// A fleet configuration apply changes the members of a secret-targeted static
// group under its own token, as for any other group, and audits the change
// against the person who minted the token (#1547).
func TestFleetConfigApplyHTTPChangesASecretTargetedGroup(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	first, second := f.endpoint(), f.endpoint()
	apply := func(key string, members ...string) {
		t.Helper()
		bundle := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"pool"}}, applyResource{"StaticGroup", "pool", staticSpec("Pool", members...)})
		response := f.post("apply", f.apply.Secret, key, applyBody(bundle, f.planOf(bundle)), nil)
		if response.Code != 200 {
			t.Fatalf("%s=%d %s", key, response.Code, response.Body.String())
		}
	}
	apply("secret-group-create-0001", first)
	var groupID string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT id::text FROM device_groups WHERE name='Pool'`).Scan(&groupID); err != nil {
		t.Fatal(err)
	}
	secretID := uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO endpoint_secrets(id,display_name,environment_variable_name,created_by_user_id,created_at) VALUES($1,'Pool','POOL_SECRET',$2,clock_timestamp())`, []any{secretID, f.owner.UserID}},
		{`INSERT INTO endpoint_secret_group_targets(secret_id,group_id) VALUES($1,$2)`, []any{secretID, groupID}},
		{`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day'`, nil},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	apply("secret-group-revise-0001", second)
	var members string
	var audits int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT string_agg(m.endpoint_id::text,',') FROM device_group_memberships m JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision WHERE g.id=$1),(SELECT count(*) FROM device_group_revisions WHERE group_id=$1 AND created_by_user_id=$2)`, groupID, f.owner.UserID).Scan(&members, &audits); err != nil {
		t.Fatal(err)
	}
	if members != second || audits != 2 {
		t.Fatalf("members=%s revisions recorded against the minter=%d, want %s and 2", members, audits, second)
	}
}

// A fleet configuration apply edits the rule of a secret-targeted dynamic group
// under its own token. The apply audit names the token, the edit and the next
// scheduled revision name the person who minted it, and the members move on the
// group's normal schedule with no secrets session (#1547).
func TestFleetConfigApplyHTTPEditsASecretTargetedDynamicGroup(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	first, second := f.endpoint(), f.endpoint()
	apply := func(key, label string) string {
		t.Helper()
		spec := map[string]any{"name": "Dynamic pool", "rule": map[string]any{"predicate": map[string]any{"fact": "custodian", "op": "equals", "value": label}}}
		bundle := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"dynamic-pool"}}, applyResource{"DynamicGroup", "dynamic-pool", spec})
		response := f.post("apply", f.apply.Secret, key, applyBody(bundle, f.planOf(bundle)), nil)
		if response.Code != 200 {
			t.Fatalf("%s=%d %s", key, response.Code, response.Body.String())
		}
		var receipt fleetconfig.ApplyReceipt
		if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.ReceiptID == "" {
			t.Fatalf("%s receipt: %v %s", key, err, response.Body.String())
		}
		return receipt.ReceiptID
	}
	seed := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	custodian := func(endpointID, label string) {
		t.Helper()
		seed(`INSERT INTO device_custodian_assignments(id,device_id,label,effective_from,assigned_by_user_id,recorded_at) VALUES($1,$2,$3,clock_timestamp(),$4,clock_timestamp())`, uuid.New(), endpointID, label, f.owner.UserID)
	}
	custodian(first, "pool-a")
	custodian(second, "pool-b")
	apply("secret-dynamic-create-0001", "pool-a")
	var groupID string
	if err := pool.QueryRow(f.ctx, `SELECT id::text FROM device_groups WHERE name='Dynamic pool'`).Scan(&groupID); err != nil {
		t.Fatal(err)
	}
	// The rule's first author is somebody else, as when a console group is
	// adopted into code, so the minter below can only come from the apply.
	author := uuid.New()
	seed(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, author)
	seed(`UPDATE device_group_rules SET created_by_user_id=$2 WHERE group_id=$1`, groupID, author)
	secretID := uuid.New()
	seed(`INSERT INTO endpoint_secrets(id,display_name,environment_variable_name,created_by_user_id,created_at) VALUES($1,'Pool','POOL_SECRET',$2,clock_timestamp())`, secretID, f.owner.UserID)
	seed(`INSERT INTO endpoint_secret_group_targets(secret_id,group_id) VALUES($1,$2)`, secretID, groupID)
	seed(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day'`)

	evaluated := func(want string) string {
		t.Helper()
		if _, err := f.groups.EvaluateScheduled(f.ctx); err != nil {
			t.Fatal(err)
		}
		var members, revisionAuthor string
		if err := pool.QueryRow(f.ctx, `SELECT (SELECT string_agg(m.endpoint_id::text,',') FROM device_group_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision),r.created_by_user_id::text
			FROM device_groups g JOIN device_group_revisions r ON r.group_id=g.id AND r.revision=g.current_revision WHERE g.id=$1`, groupID).Scan(&members, &revisionAuthor); err != nil {
			t.Fatal(err)
		}
		if members != want {
			t.Fatalf("members=%s, want %s", members, want)
		}
		return revisionAuthor
	}
	evaluated(first)
	receiptID := apply("secret-dynamic-update-0001", "pool-b")
	if revisionAuthor := evaluated(second); revisionAuthor != f.owner.UserID {
		t.Fatalf("scheduled revision names %s, want the token's minter %s", revisionAuthor, f.owner.UserID)
	}
	var edits, audits int
	if err := pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM device_group_rule_evaluations e JOIN device_group_rules r ON r.group_id=e.group_id AND r.updated_at=e.evaluated_at AND sha256(convert_to(r.rule::text,'UTF8'))=e.rule_digest
			WHERE e.group_id=$1 AND e.resulting_revision IS NULL AND e.triggered_by_user_id=$2),
		(SELECT count(*) FROM audit_events WHERE event_type='fleet-config.resource.applied' AND subject_id=$1 AND actor_user_id=$2 AND data->>'tokenId'=$3 AND data->>'receiptId'=$4 AND data->>'action'='update')`,
		groupID, f.owner.UserID, f.apply.Token.ID, receiptID).Scan(&edits, &audits); err != nil {
		t.Fatal(err)
	}
	if edits != 1 || audits != 1 {
		t.Fatalf("rule edits recorded against the minter=%d, apply audits naming the token=%d, want 1 and 1", edits, audits)
	}
}

// An apply takes a fleet configuration token. An agent credential, which may
// export and plan, cannot change a group by applying one, so no protected group
// and no fact an offer's rule reads is reached this way.
func TestFleetConfigApplyHTTPRefusesAnAgentCredential(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	first, second := f.endpoint(), f.endpoint()
	bundle := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"pool"}}, applyResource{"StaticGroup", "pool", staticSpec("Pool", first)})
	if response := f.post("apply", f.apply.Secret, "agent-apply-create-0001", applyBody(bundle, f.planOf(bundle)), nil); response.Code != 200 {
		t.Fatalf("seed=%d %s", response.Code, response.Body.String())
	}
	agent, err := f.tokens.Mint(f.ctx, f.owner, apitoken.MintInput{Name: "agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	members := func() (n int) {
		t.Helper()
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM device_group_revisions`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := members()
	bundle = f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"pool"}}, applyResource{"StaticGroup", "pool", staticSpec("Pool", second)})
	body := applyBody(bundle, f.planOf(bundle))
	if response := f.post("apply", agent.Secret, "agent-apply-revise-0001", body, nil); response.Code != 403 || members() != before {
		t.Fatalf("agent apply=%d %s, revisions %d, want 403 and %d", response.Code, response.Body.String(), members(), before)
	}
	if response := f.post("apply", f.apply.Secret, "agent-apply-revise-0002", body, nil); response.Code != 200 || members() != before+1 {
		t.Fatalf("token apply=%d %s", response.Code, response.Body.String())
	}
}
