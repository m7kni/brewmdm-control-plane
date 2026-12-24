package groups

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// These tests cover the group half of #1573's target choice: a live self-service
// offer that needs no approval leaves its group under ordinary group management,
// for an agent grant as for a person.

// seedOfferedRevision is a catalogue item with one approved revision.
func seedOfferedRevision(ctx context.Context, t *testing.T, h *testdb.Harness, owner string) (item, revision string) {
	t.Helper()
	item, revision = uuid.NewString(), uuid.NewString()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at)
VALUES($1::uuid,'Offered','installer.'||$1::uuid,'ABCDE12345','bundle.'||$1::uuid,'CFBundleShortVersionString',$2,clock_timestamp())`, []any{item, owner}},
		{`INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,signer_leaf_sha256,
 toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at)
VALUES($1,$2,1,sha256('package'),1,'1','1','ABCDE12345','signer',sha256('leaf'),'sha256','1','1',clock_timestamp(),$3,clock_timestamp(),$3,clock_timestamp())`, []any{revision, item, owner}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed offered revision: %v", err)
		}
	}
	return item, revision
}

// insertOffer is the offer row pkgcatalogue.SetSelfServiceOffer writes.
const insertOffer = `INSERT INTO mdm_self_service_offers(id,source,item_id,group_id,version_policy,revision_id,approval,created_by_user_id,created_by_session_id,created_at)
VALUES($1,'signed-package',$2,$3,'fixed',$4,$5,$6,$7,clock_timestamp())`

const withdrawOffer = `UPDATE mdm_self_service_offers SET withdrawn_by_user_id=$2,withdrawn_at=clock_timestamp() WHERE id=$1`

type offerTargetFixture struct {
	ctx              context.Context
	t                *testing.T
	h                *testdb.Harness
	service          *Service
	owner, admin     auth.Session
	item, revision   string
	member, newcomer string
	static, dynamic  string
}

// startOfferTarget has a static group holding member and a dynamic group whose
// rule now matches newcomer too, though its last evaluation did not.
func startOfferTarget(t *testing.T) offerTargetFixture {
	t.Helper()
	ctx := context.Background()
	f := offerTargetFixture{ctx: ctx, t: t, h: startGroupSchema(t)}
	f.owner, f.admin, f.service = seedFreshOwner(ctx, t, f.h), seedGroupSession(ctx, t, f.h, "admin"), newGroupService(f.h)
	f.member, f.newcomer = seedGroupEndpoint(ctx, t, f.h, f.owner.UserID, "member"), seedGroupEndpoint(ctx, t, f.h, f.owner.UserID, "newcomer")
	f.item, f.revision = seedOfferedRevision(ctx, t, f.h, f.owner.UserID)
	create := func(name string) string {
		created, err := f.service.Create(ctx, CreateInput{UserID: f.admin.UserID, SessionID: f.admin.ID, Name: name, EndpointIDs: []string{f.member}, IdempotencyDigest: testDigest("create-" + name), RequestFingerprint: testDigest("create-body-" + name)})
		if err != nil {
			t.Fatal(err)
		}
		return created.Group.ID
	}
	f.static, f.dynamic = create("static"), create("dynamic")
	if err := f.service.SetRule(ctx, SetRuleInput{UserID: f.admin.UserID, SessionID: f.admin.ID, GroupID: f.dynamic, Rule: custodianRule("pool-a")}); err != nil {
		t.Fatal(err)
	}
	assignCustodian(ctx, t, f.h, f.owner, f.member, "pool-a")
	if _, err := f.service.EvaluateScheduled(ctx); err != nil {
		t.Fatal(err)
	}
	assignCustodian(ctx, t, f.h, f.owner, f.newcomer, "pool-a")
	return f
}

func (f offerTargetFixture) offer(group, approval string) string {
	f.t.Helper()
	id := uuid.NewString()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, insertOffer, id, f.item, group, f.revision, approval, f.owner.UserID, f.owner.ID); err != nil {
		f.t.Fatal(err)
	}
	return id
}

// changes is every way a caller changes who a group reaches.
func (f offerTargetFixture) changes() map[string]func(context.Context, auth.Session) error {
	return map[string]func(context.Context, auth.Session) error{
		"revise": func(ctx context.Context, actor auth.Session) error {
			_, err := f.service.Revise(ctx, ReviseInput{UserID: actor.UserID, SessionID: actor.ID, GroupID: f.static, Name: "static", EndpointIDs: []string{f.member, f.newcomer}, IdempotencyDigest: testDigest(uuid.NewString()), RequestFingerprint: testDigest("revise")})
			return err
		},
		"rule": func(ctx context.Context, actor auth.Session) error {
			return f.service.SetRule(ctx, SetRuleInput{UserID: actor.UserID, SessionID: actor.ID, GroupID: f.dynamic, Rule: Rule{Any: []Rule{custodianRule("pool-a"), custodianRule("pool-b")}}})
		},
		"evaluate": func(ctx context.Context, actor auth.Session) error {
			_, _, err := f.service.Evaluate(ctx, EvaluateInput{UserID: actor.UserID, SessionID: actor.ID, GroupID: f.dynamic, TriggerKind: "on-demand"})
			return err
		},
	}
}

func TestAgentGrantChangesAGroupWithAnUnattendedOffer(t *testing.T) {
	t.Parallel()
	f := startOfferTarget(t)
	f.offer(f.static, "not-required")
	f.offer(f.dynamic, "not-required")
	groups := map[string]string{"revise": f.static, "rule": f.dynamic, "evaluate": f.dynamic}

	// A use admitted for another capability changes nothing.
	before := membershipRows(f.ctx, t, f.h.ApplicationPool())
	for name, change := range f.changes() {
		agent, _ := admitGroupAgent(f.ctx, t, f.h, f.owner)
		agent.AgentGrant.Capability = authz.FleetRead
		if err := change(auth.WithAdmittedAgent(f.ctx, agent), agent); !errors.Is(err, ErrForbidden) {
			t.Errorf("agent %s without device-groups.manage = %v, want forbidden", name, err)
		}
	}
	if after := membershipRows(f.ctx, t, f.h.ApplicationPool()); !reflect.DeepEqual(before, after) {
		t.Fatal("agent refusal changed group rows")
	}

	for name, change := range f.changes() {
		// Each use of a grant names the one resource it changed.
		agent, agentCtx := admitGroupAgent(f.ctx, t, f.h, f.owner)
		if err := change(agentCtx, agent); err != nil {
			t.Errorf("agent %s = %v, want accepted", name, err)
			continue
		}
		var attributed bool
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM api_agent_resource_effects effect JOIN api_token_audit_events use ON use.id=effect.use_event_id
			WHERE use.id=$1 AND use.actor_token_id=$2 AND use.actor_user_id=$3 AND effect.resource_id=$4)`, agent.AgentGrant.UseID, agent.AgentGrant.TokenID, f.owner.UserID, groups[name]).Scan(&attributed); err != nil || !attributed {
			t.Errorf("agent %s names the credential and its Owner = %v (%v)", name, attributed, err)
		}
	}
	if got, want := currentMembers(f.ctx, t, f.h, f.static), sortedStrings([]string{f.member, f.newcomer}); !reflect.DeepEqual(got, want) {
		t.Fatalf("members after the agent's revision = %v, want %v", got, want)
	}

	// The schedule adds what the rule matches, as it does for every group.
	if _, err := f.service.EvaluateScheduled(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := currentMembers(f.ctx, t, f.h, f.dynamic), sortedStrings([]string{f.member, f.newcomer}); !reflect.DeepEqual(got, want) {
		t.Fatalf("members after the schedule = %v, want %v", got, want)
	}
	// An Admin and an Owner browser session manage the group too.
	for role, session := range map[string]auth.Session{"admin": f.admin, "owner": f.owner} {
		for name, change := range f.changes() {
			if err := change(f.ctx, session); err != nil {
				t.Errorf("%s %s = %v, want accepted", role, name, err)
			}
		}
	}
}

// An offer being made and a group change contend on the group row: the offer's
// foreign key waits for a change in flight, and a change waits for an offer in
// flight and is then made, by an agent grant as by an Admin.
func TestConcurrentOfferAndGroupChangeWaitForEachOther(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"revise", "rule", "evaluate"} {
		for _, role := range []string{"agent", "admin"} {
			t.Run(role+" "+change, func(t *testing.T) {
				f := startOfferTarget(t)
				group := f.dynamic
				if change == "revise" {
					group = f.static
				}
				actor, actorCtx := f.admin, f.ctx
				if role == "agent" {
					actor, actorCtx = admitGroupAgent(f.ctx, t, f.h, f.owner)
				}
				// Not the actor, so the group row is the only row the two contend on.
				creator := seedGroupSession(f.ctx, t, f.h, "owner")
				// Held open as pkgcatalogue.SetSelfServiceOffer writes it: the item
				// locked, then the offer, whose foreign key takes the group's key share.
				blocker, err := f.h.ApplicationPool().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = blocker.Rollback(f.ctx) }()
				var holder int32
				if err := blocker.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
					t.Fatal(err)
				}
				if _, err := blocker.Exec(f.ctx, `SELECT 1 FROM mdm_package_catalogue_items WHERE id=$1 FOR UPDATE`, f.item); err != nil {
					t.Fatal(err)
				}
				if _, err := blocker.Exec(f.ctx, insertOffer, uuid.NewString(), f.item, group, f.revision, "not-required", creator.UserID, creator.ID); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() { done <- f.changes()[change](actorCtx, actor) }()
				waitForBlockedBy(f.ctx, t, f.h, holder)
				if err := blocker.Commit(f.ctx); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err != nil {
					t.Fatalf("%s %s racing an offer = %v, want accepted", role, change, err)
				}
			})
		}
	}

	t.Run("offer waits for a change", func(t *testing.T) {
		f := startOfferTarget(t)
		blocker, err := f.h.ApplicationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = blocker.Rollback(f.ctx) }()
		var holder int32
		if err := blocker.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
			t.Fatal(err)
		}
		// The lock a change holds from its check to its commit.
		if err := lockBrowserGroup(f.ctx, blocker, uuid.MustParse(f.static)); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := f.h.ApplicationPool().Exec(f.ctx, insertOffer, uuid.NewString(), f.item, f.static, f.revision, "not-required", f.owner.UserID, f.owner.ID)
			done <- err
		}()
		waitForBlockedBy(f.ctx, t, f.h, holder)
		var offered bool
		if err := blocker.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_self_service_offers WHERE group_id=$1)`, f.static).Scan(&offered); err != nil || offered {
			t.Fatalf("the change saw an offer (%v) that had to wait for it: %v", offered, err)
		}
		if err := blocker.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

// A withdrawal takes no group lock, because it can only narrow delivery: a group
// change neither waits for it nor is refused, before it commits or after.
func TestConcurrentOfferWithdrawalDoesNotHoldUpAGroupChange(t *testing.T) {
	t.Parallel()
	f := startOfferTarget(t)
	agent, agentCtx := admitGroupAgent(f.ctx, t, f.h, f.owner)
	offer := f.offer(f.static, "not-required")
	revise := f.changes()["revise"]
	withdrawal, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = withdrawal.Rollback(f.ctx) }()
	creator := seedGroupSession(f.ctx, t, f.h, "owner")
	if _, err := withdrawal.Exec(f.ctx, `SELECT 1 FROM mdm_self_service_offers WHERE id=$1 FOR UPDATE`, offer); err != nil {
		t.Fatal(err)
	}
	if _, err := withdrawal.Exec(f.ctx, withdrawOffer, offer, creator.UserID); err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(agentCtx, 10*time.Second)
	defer cancel()
	if err := revise(waitCtx, agent); err != nil {
		t.Fatalf("agent revise during the withdrawal = %v, want accepted", err)
	}
	if err := withdrawal.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	agent, agentCtx = admitGroupAgent(f.ctx, t, f.h, f.owner)
	if err := revise(agentCtx, agent); err != nil {
		t.Fatalf("agent revise after the withdrawal = %v, want accepted", err)
	}
}
