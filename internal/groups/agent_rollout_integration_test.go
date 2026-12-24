package groups

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// These tests cover slice CP1 of automatic agent rollout (#4139): the group
// setting, who may save it, which target groups it accepts, and how it holds
// its target group against deletion.

// admitRolloutAgent admits an agent credential for the save route and returns
// its session and the context the router would give the service.
func admitRolloutAgent(ctx context.Context, t *testing.T, h *testdb.Harness, owner auth.Session) (auth.Session, context.Context) {
	t.Helper()
	tokens, err := apitoken.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: "rollout agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := tokens.AdmitAgent(ctx, minted.Secret, "PUT /api/v1/device-groups/{groupId}/agent-rollout")
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{UserID: admitted.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(admitted.TokenID), UseID: admitted.UseID, Capability: authz.ApproveDeviceEnrollment}}
	return session, audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), admitted.UseID)
}

func TestAgentRolloutSettingIsAnOwnerDecisionWithARevision(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	admin := seedGroupSession(ctx, t, h, "admin")
	// An Owner whose sign-in confirmation has aged out of the window.
	unconfirmed := seedFreshOwner(ctx, t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-($2::double precision * interval '1 second') WHERE id=$1`, unconfirmed.ID, (authz.FreshnessWindow + time.Minute).Seconds()); err != nil {
		t.Fatal(err)
	}
	service := newGroupService(h)
	secrets := newSecretTargetService(t, h)

	create := func(name string) string {
		t.Helper()
		created, err := service.Create(ctx, CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: name, IdempotencyDigest: testDigest("create-" + name), RequestFingerprint: testDigest("create-body-" + name)})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return created.Group.ID
	}
	source, target, other := create("Rollout source"), create("Rollout target"), create("Rollout other")
	dynamic, secret := create("Rollout dynamic"), create("Rollout secret")
	if err := service.SetRule(ctx, SetRuleInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: dynamic, Rule: custodianRule("pool-a")}); err != nil {
		t.Fatalf("make the dynamic group: %v", err)
	}
	targetSecretAt(ctx, t, secrets, owner, "ROLLOUT_SECRET", secret)
	key := runtimesettings.AgentRolloutKey(uuid.MustParse(source))
	changes := func() int {
		t.Helper()
		var n int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='settings.runtime.changed' AND data->>'key'=$1`, key).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// A group that never saved a setting is off at revision 0.
	view, err := service.ReadAgentRollout(ctx, admin, source)
	if err != nil {
		t.Fatalf("read a setting never saved: %v", err)
	}
	if view.GroupID != source || view.Enabled || view.TargetGroupID != nil || view.TargetGroupName != nil || view.Revision != 0 || view.UpdatedAt != nil || view.Install.HomebrewInstallerApproved {
		t.Fatalf("setting never saved = %+v, want off at revision 0 with no installer approved", view)
	}

	// Group management alone is not enough: an Admin, and an Owner who has not
	// just confirmed their sign-in, are refused and store nothing.
	for name, session := range map[string]auth.Session{"admin": admin, "unconfirmed owner": unconfirmed} {
		if _, err := service.SaveAgentRollout(ctx, session, source, true, &target, 0); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s saves the setting = %v, want forbidden", name, err)
		}
	}
	if changes() != 0 {
		t.Fatal("a refused save recorded a change")
	}

	// The target must be a static group no secret is delivered to, and exist.
	for name, refused := range map[string]string{"dynamic": dynamic, "secret-targeted": secret} {
		if _, err := service.SaveAgentRollout(ctx, owner, source, true, &refused, 0); !errors.Is(err, ErrAgentRolloutTarget) {
			t.Fatalf("save with a %s target = %v, want the target refusal", name, err)
		}
	}
	missing := uuid.NewString()
	if _, err := service.SaveAgentRollout(ctx, owner, source, true, &missing, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("save with a target that does not exist = %v, want not found", err)
	}
	if _, err := service.SaveAgentRollout(ctx, owner, missing, true, &target, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("save on a group that does not exist = %v, want not found", err)
	}
	// On needs a target and off takes none.
	if _, err := service.SaveAgentRollout(ctx, owner, source, true, nil, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("save on without a target = %v, want invalid", err)
	}
	if _, err := service.SaveAgentRollout(ctx, owner, source, false, &target, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("save off with a target = %v, want invalid", err)
	}
	if changes() != 0 {
		t.Fatal("a refused save recorded a change")
	}

	// A confirmed Owner turns it on.
	saved, err := service.SaveAgentRollout(ctx, owner, source, true, &target, 0)
	if err != nil {
		t.Fatalf("owner turns the rollout on: %v", err)
	}
	if !saved.Changed || !saved.Enabled || saved.Revision != 1 || saved.TargetGroupID == nil || *saved.TargetGroupID != target || saved.TargetGroupName == nil || *saved.TargetGroupName != "Rollout target" || saved.UpdatedAt == nil {
		t.Fatalf("first save = %+v, want on at revision 1 with the target named", saved)
	}
	if changes() != 1 {
		t.Fatalf("changes recorded after the first save = %d, want 1", changes())
	}
	// Asking for what is stored changes nothing, whatever revision it names.
	again, err := service.SaveAgentRollout(ctx, owner, source, true, &target, 7)
	if err != nil || again.Changed || again.Revision != 1 {
		t.Fatalf("repeat save = %+v, %v, want unchanged at revision 1", again, err)
	}
	// A change built on an old revision is refused.
	if _, err := service.SaveAgentRollout(ctx, owner, source, true, &other, 0); !errors.Is(err, ErrAgentRolloutChanged) {
		t.Fatalf("change on a stale revision = %v, want the changed refusal", err)
	}
	if changes() != 1 {
		t.Fatal("an unchanged or stale save recorded a change")
	}
	view, err = service.ReadAgentRollout(ctx, admin, source)
	if err != nil || !view.Enabled || view.Revision != 1 || view.TargetGroupID == nil || *view.TargetGroupID != target {
		t.Fatalf("read after the first save = %+v, %v", view, err)
	}

	// The target of an enabled setting cannot be deleted; the refusal is the
	// group-in-use one, with its own reason.
	if err := service.Delete(ctx, admin.UserID, admin.ID, target); !errors.Is(err, ErrGroupReceivesAgentRollout) || !errors.Is(err, ErrGroupInUse) {
		t.Fatalf("delete the target of an enabled setting = %v, want group in use", err)
	}

	// A credential admitted for another operation's authority is refused. One
	// admitted for this save acts with its issuing Owner's authority and skips
	// only the confirmation.
	groupAgent, groupAgentCtx := admitGroupAgent(ctx, t, h, owner)
	if _, err := service.SaveAgentRollout(groupAgentCtx, groupAgent, source, true, &other, 1); !errors.Is(err, ErrForbidden) {
		t.Fatalf("credential admitted for group management saves the setting = %v, want forbidden", err)
	}
	agent, agentCtx := admitRolloutAgent(ctx, t, h, owner)
	moved, err := service.SaveAgentRollout(agentCtx, agent, source, true, &other, 1)
	if err != nil || !moved.Changed || moved.Revision != 2 || moved.TargetGroupID == nil || *moved.TargetGroupID != other {
		t.Fatalf("agent credential changes the target = %+v, %v, want revision 2 on the other group", moved, err)
	}
	if changes() != 2 {
		t.Fatalf("changes recorded after the agent's save = %d, want 2", changes())
	}
	// The old target is free again, and the new one is held.
	if err := service.Delete(ctx, admin.UserID, admin.ID, target); err != nil {
		t.Fatalf("delete the former target: %v", err)
	}
	if err := service.Delete(ctx, admin.UserID, admin.ID, other); !errors.Is(err, ErrGroupReceivesAgentRollout) {
		t.Fatalf("delete the new target = %v, want group in use", err)
	}

	// Turning the setting off releases its target.
	off, err := service.SaveAgentRollout(ctx, owner, source, false, nil, 2)
	if err != nil || !off.Changed || off.Enabled || off.TargetGroupID != nil || off.Revision != 3 {
		t.Fatalf("owner turns the rollout off = %+v, %v, want off at revision 3", off, err)
	}
	if _, err := service.SaveAgentRollout(ctx, owner, source, true, &other, 3); err != nil {
		t.Fatalf("owner turns the rollout on again: %v", err)
	}

	// Deleting the group that has the setting succeeds. Its change history
	// stays, and the setting it leaves behind holds no group.
	if err := service.Delete(ctx, admin.UserID, admin.ID, source); err != nil {
		t.Fatalf("delete the group that has the setting: %v", err)
	}
	if changes() != 4 {
		t.Fatalf("changes kept after the group is deleted = %d, want 4", changes())
	}
	if err := service.Delete(ctx, admin.UserID, admin.ID, other); err != nil {
		t.Fatalf("delete the target once its rollout group is gone: %v", err)
	}
}

// Saving a rollout refuses a target group that a secret is delivered to. The
// other order is refused too: a secret cannot be delivered to a group that an
// enabled rollout adds agents to, or to one whose rule takes in that group
// (#4409).
func TestEndpointSecretRefusesAnAgentRolloutTarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	service := newGroupService(h)
	secrets := newSecretTargetService(t, h)
	create := func(name string) string {
		t.Helper()
		created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, IdempotencyDigest: testDigest("create-" + name), RequestFingerprint: testDigest("create-body-" + name)})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return created.Group.ID
	}
	save := func(source string, enabled bool, target *string, revision uint64) {
		t.Helper()
		if _, err := service.SaveAgentRollout(ctx, owner, source, enabled, target, revision); err != nil {
			t.Fatalf("save the rollout of %s: %v", source, err)
		}
	}
	source, target, dependent := create("Rollout source"), create("Rollout target"), create("Rollout dependent")
	itself, unrelated := create("Rollout itself"), create("Rollout unrelated")
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: dependent, Rule: predicateRule("device_group", "present", target)}); err != nil {
		t.Fatalf("make the dependent group: %v", err)
	}
	save(source, true, &target, 0)
	save(itself, true, &itself, 0)

	for _, test := range []struct {
		name, rollout string
		groups        []string
	}{
		{"the rollout target", "Rollout source", []string{target}},
		{"the rollout target beside an unrelated group", "Rollout source", []string{unrelated, target}},
		{"a group whose rule takes in the rollout target", "Rollout source", []string{dependent}},
		{"a group whose rollout targets itself", "Rollout itself", []string{itself}},
	} {
		_, err := secrets.Set(ctx, owner, endpointsecret.SetInput{DisplayName: "Refused", EnvironmentVariableName: "REFUSED", Value: "synthetic-value", Targets: endpointsecret.Target{GroupIDs: test.groups}})
		if !errors.Is(err, endpointsecret.ErrConflict) || !strings.Contains(err.Error(), test.rollout) {
			t.Errorf("deliver a secret to %s = %v, want a conflict naming %q", test.name, err, test.rollout)
		}
	}
	var stored int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM endpoint_secrets`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("secrets stored by refused deliveries = %d, %v, want none", stored, err)
	}

	// Only the group that receives agents is refused, not the group whose
	// rollout it is, and only while the rollout is on.
	targetSecretAt(ctx, t, secrets, owner, "ROLLOUT_SOURCE", source, unrelated)
	save(source, false, nil, 1)
	targetSecretAt(ctx, t, secrets, owner, "ROLLOUT_OFF", target, dependent)
	// A deleted group's setting stays in the store and holds nothing.
	former, released := create("Rollout former"), create("Rollout released")
	save(former, true, &released, 0)
	if err := service.Delete(ctx, owner.UserID, owner.ID, former); err != nil {
		t.Fatalf("delete the group that has the setting: %v", err)
	}
	targetSecretAt(ctx, t, secrets, owner, "ROLLOUT_RELEASED", released)
}

// The third way round: a rule edit cannot take a rollout's target group into a
// group that a secret is delivered to, directly or through another group.
func TestGroupRuleRefusesAnAgentRolloutTargetUnderASecret(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	service := newGroupService(h)
	create := func(name string) string {
		t.Helper()
		created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, IdempotencyDigest: testDigest("create-" + name), RequestFingerprint: testDigest("create-body-" + name)})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return created.Group.ID
	}
	takeIn := func(group, member string) error {
		return service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group, Rule: predicateRule("device_group", "present", member)})
	}
	source, target := create("Rollout source"), create("Rollout target")
	secret, middle, unrelated, free := create("Secret group"), create("Middle group"), create("Unrelated group"), create("Free group")
	if _, err := service.SaveAgentRollout(ctx, owner, source, true, &target, 0); err != nil {
		t.Fatal(err)
	}
	targetSecretAt(ctx, t, newSecretTargetService(t, h), owner, "RULE_SECRET", secret)
	if err := takeIn(secret, middle); err != nil {
		t.Fatalf("take in a group no rollout adds agents to: %v", err)
	}

	for name, group := range map[string]string{"the secret's group": secret, "a group the secret's group takes in": middle} {
		if err := takeIn(group, target); !errors.Is(err, ErrConflict) {
			t.Errorf("take the rollout target into %s = %v, want a conflict", name, err)
		}
	}
	// The refused edits changed nothing.
	if rule, err := service.ReadRule(ctx, owner.UserID, owner.ID, secret); err != nil || rule.Predicate == nil || rule.Predicate.Value != middle {
		t.Fatalf("rule after a refused edit = %+v, %v, want the one before it", rule, err)
	}
	if _, err := service.ReadRule(ctx, owner.UserID, owner.ID, middle); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rule of the middle group = %v, want none", err)
	}

	// Only the pair is refused: a group with no secret may take in the target,
	// and once the rollout is off so may the secret's group.
	if err := takeIn(free, target); err != nil {
		t.Fatalf("take the rollout target into a group with no secret: %v", err)
	}
	if err := takeIn(middle, unrelated); err != nil {
		t.Fatalf("take in an unrelated group: %v", err)
	}
	if _, err := service.SaveAgentRollout(ctx, owner, source, false, nil, 1); err != nil {
		t.Fatal(err)
	}
	if err := takeIn(secret, target); err != nil {
		t.Fatalf("take in the target once the rollout is off: %v", err)
	}
}

// A group may add its new agents to itself. Deleting it is deleting the group
// that has the setting, so its own setting does not hold it.
func TestAgentRolloutGroupMayTargetItself(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	service := newGroupService(h)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Rollout self", IdempotencyDigest: testDigest("create-self"), RequestFingerprint: testDigest("create-body-self")})
	if err != nil {
		t.Fatal(err)
	}
	group := created.Group.ID
	saved, err := service.SaveAgentRollout(ctx, owner, group, true, &group, 0)
	if err != nil || !saved.Changed || saved.TargetGroupID == nil || *saved.TargetGroupID != group {
		t.Fatalf("group targets itself = %+v, %v", saved, err)
	}
	if err := service.Delete(ctx, owner.UserID, owner.ID, group); err != nil {
		t.Fatalf("delete a group that targets itself: %v", err)
	}
}
