package groups

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestGroupReferenceUsesPublishedRoster(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	joined := seedGroupEndpoint(f.ctx, t, f.h, owner.UserID, "group-reference-member")
	outside := seedGroupEndpoint(f.ctx, t, f.h, owner.UserID, "group-reference-outside")
	mdm := newAgentlessFixture(f.ctx, t, f.h).device("ios", "iPad", "iOS").enrolment.String()
	create := func(name string, endpoints, enrolments []string) string {
		t.Helper()
		result, err := service.Create(f.ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name,
			EndpointIDs: endpoints, EnrolmentIDs: enrolments, IdempotencyDigest: testDigest(name), RequestFingerprint: testDigest("body-" + name)})
		if err != nil {
			t.Fatal(err)
		}
		return result.Group.ID
	}
	source := create("Reference source", []string{joined}, []string{mdm})
	target := create("Reference target", nil, nil)
	member := predicateRule("device_group", "present", source)
	preview := func(rule Rule, endpoints, enrolments []string) {
		t.Helper()
		p, err := service.Preview(f.ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: rule})
		if err != nil || !slices.Equal(p.EndpointIDs, endpoints) || !slices.Equal(p.AgentlessEnrolmentIDs, enrolments) || p.Counts.Unknown != 0 {
			t.Fatalf("preview = %+v, %v; want endpoints %v, enrolments %v", p, err, endpoints, enrolments)
		}
	}
	preview(member, []string{joined}, []string{mdm})
	preview(predicateRule("device_group", "absent", source), []string{outside}, nil)
	// The live-selector boundary has no registered MDM roster source. It
	// must hold the whole verdict rather than evaluating independent terms.
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rule := Rule{Any: []Rule{member, predicateRule("platform", "equals", "macos")}}
		for _, read := range []func() (bool, error){
			func() (bool, error) {
				_, ready, _, err := PreviewVerdictsUntilTx(f.ctx, tx, rule, time.Now())
				return ready, err
			},
			func() (bool, error) {
				_, ready, _, err := PreviewAgentlessVerdictsUntilTx(f.ctx, tx, rule, time.Now())
				return ready, err
			},
		} {
			if ready, err := read(); ready || err != nil {
				t.Errorf("a live selector treated an ordinary reference as ready: %t, %v", ready, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	unknown, err := service.Preview(f.ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID,
		Rule: not(predicateRule("device_group", "present", uuid.NewString()))})
	if err != nil || unknown.Counts != (PreviewCounts{Unknown: 3}) {
		t.Fatalf("missing group under negation = %+v, %v; want only unknown subjects", unknown, err)
	}
	groupsOnly := f.customRole(authz.DeviceGroupsRead)
	if p, err := service.Preview(f.ctx, PreviewInput{UserID: groupsOnly.UserID, SessionID: groupsOnly.ID, Rule: member}); err != nil || p.Counts.Matching != 2 {
		t.Fatalf("published roster reader = %+v, %v; want two matches with group read only", p, err)
	}
	agent, agentCtx := admitGroupAgent(f.ctx, t, f.h, seedFreshOwner(f.ctx, t, f.h))
	if err := service.SetRule(agentCtx, SetRuleInput{UserID: agent.UserID, GroupID: target, Rule: member}); err != nil {
		t.Fatalf("ordinary agent save = %v", err)
	}
	var auditCount int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM api_agent_domain_events link JOIN audit_events event ON event.id=link.event_id
		WHERE link.use_event_id=$1 AND event.event_type='device-group.rule.changed' AND event.subject_id=$2`, agent.AgentGrant.UseID, target).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("ordinary edit audit links = %d, %v; want one", auditCount, err)
	}
	evaluate := func(endpoints, enrolments []string) Revision {
		t.Helper()
		r, changed, err := service.Evaluate(f.ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: target, TriggerKind: "on-demand"})
		if err != nil || !changed || !slices.Equal(r.EndpointIDs, endpoints) || !slices.Equal(r.AgentlessEnrolmentIDs, enrolments) {
			t.Fatalf("evaluation = %+v, changed=%t, %v; want endpoints %v, enrolments %v", r, changed, err, endpoints, enrolments)
		}
		return r
	}
	first := evaluate([]string{joined}, []string{mdm})
	if _, err := service.ReviseAt(f.ctx, ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: source, Name: "Renamed source",
		EndpointIDs: []string{outside}, EnrolmentIDs: []string{}, IdempotencyDigest: testDigest("replace-reference"), RequestFingerprint: testDigest("replace-reference-body")}, 1); err != nil {
		t.Fatal(err)
	}
	preview(member, []string{outside}, nil)
	if r, err := service.Read(f.ctx, owner.UserID, owner.ID, target); err != nil || r.Revision.Revision != first.Revision {
		t.Fatalf("preview/source edit changed the dependent snapshot: %+v, %v", r.Revision, err)
	}
	evaluate([]string{outside}, nil)
	if old, err := service.ReadRevision(f.ctx, owner.UserID, owner.ID, target, first.Revision); err != nil || !slices.Equal(old.EndpointIDs, []string{joined}) || !slices.Equal(old.AgentlessEnrolmentIDs, []string{mdm}) {
		t.Fatalf("historical roster = %+v, %v; want original mixed roster", old, err)
	}
}

func TestGroupReferenceRejectsCyclesAcrossWriters(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	create := func(name string) uuid.UUID {
		t.Helper()
		created, err := service.Create(f.ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name,
			IdempotencyDigest: testDigest(name), RequestFingerprint: testDigest("body-" + name)})
		if err != nil {
			t.Fatal(err)
		}
		return uuid.MustParse(created.Group.ID)
	}
	a, b, c := create("Reference A"), create("Reference B"), create("Reference C")
	ref := func(source uuid.UUID) Rule { return predicateRule("device_group", "present", source.String()) }
	set := func(target uuid.UUID, rule Rule) error {
		return service.SetRule(f.ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: target.String(), Rule: rule})
	}
	if err := set(a, ref(a)); !errors.Is(err, ErrConflict) {
		t.Errorf("self-reference = %v; want conflict", err)
	}
	if err := set(a, ref(b)); err != nil {
		t.Fatalf("valid A-to-B edge = %v", err)
	}
	if err := set(b, not(ref(c))); err != nil {
		t.Fatalf("valid B-to-C edge under negation = %v", err)
	}
	if err := set(c, predicateRule("platform", "equals", "macos")); err != nil {
		t.Fatal(err)
	}
	cycle := Rule{Any: []Rule{predicateRule("platform", "equals", "macos"), not(ref(a))}}
	if err := set(c, cycle); !errors.Is(err, ErrConflict) {
		t.Errorf("cycle through a negated OR branch = %v; want conflict", err)
	}
	err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		return service.SetRuleTx(f.ctx, tx, c, uuid.MustParse(owner.UserID), cycle)
	})
	if !errors.Is(err, ErrInvalid) {
		t.Errorf("declarative writer accepting an unsupported reference = %v; want invalid input", err)
	}
	var fact string
	var auditCount int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT rule #>> '{predicate,fact}',
		(SELECT count(*) FROM audit_events WHERE event_type='device-group.rule.changed' AND subject_id=$1)
		FROM device_group_rules WHERE group_id=$1`, c).Scan(&fact, &auditCount); err != nil || fact != "platform" || auditCount != 1 {
		t.Fatalf("refusals changed the rule or audit: fact=%s audit=%d error=%v", fact, auditCount, err)
	}

	// Both inverse edges would be valid if checked against the same empty graph.
	// Neither serial order can commit both.
	x, y := create("Reference X"), create("Reference Y")
	for _, id := range []uuid.UUID{x, y} {
		if err := set(id, predicateRule("platform", "equals", "macos")); err != nil {
			t.Fatal(err)
		}
	}
	admin := seedGroupSession(f.ctx, t, f.h, "admin")
	start := make(chan struct{})
	results := make(chan error, 2)
	go func() {
		<-start
		results <- set(x, ref(y))
	}()
	go func() {
		<-start
		results <- service.SetRule(f.ctx, SetRuleInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: y.String(), Rule: ref(x)})
	}()
	close(start)
	errFirst, errSecond := <-results, <-results
	firstCommitted := errFirst == nil && errors.Is(errSecond, ErrConflict)
	secondCommitted := errSecond == nil && errors.Is(errFirst, ErrConflict)
	if !firstCommitted && !secondCommitted {
		t.Fatalf("concurrent inverse edges = %v and %v; want one commit and one conflict", errFirst, errSecond)
	}
}

func TestAgentGrantChangesWhatAProtectedGroupReferenceReads(t *testing.T) {
	t.Parallel()
	f, service, _ := startInventory(t)
	owner := seedFreshOwner(f.ctx, t, f.h)
	endpoint := seedGroupEndpoint(f.ctx, t, f.h, owner.UserID, "protected-reference-endpoint")
	create := func(name string, rule Rule) string {
		t.Helper()
		result, err := service.Create(f.ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name,
			IdempotencyDigest: testDigest(name), RequestFingerprint: testDigest("body-" + name)})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.SetRule(f.ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: result.Group.ID, Rule: rule}); err != nil {
			t.Fatalf("save %s: %v", name, err)
		}
		return result.Group.ID
	}
	source := create("Protected source", custodianRule("Synthetic custodian"))
	middle := create("Protected intermediary", predicateRule("device_group", "present", source))
	target := create("Protected dependant", predicateRule("device_group", "present", middle))
	targetSecretAt(f.ctx, t, newSecretTargetService(t, f.h), owner, "REFERENCE_TEST", target)
	agent, agentCtx := admitGroupAgent(f.ctx, t, f.h, owner)
	if err := service.SetRule(agentCtx, SetRuleInput{UserID: agent.UserID, GroupID: source, Rule: custodianRule("Agent custodian")}); err != nil {
		t.Fatalf("agent changes the rule a protected group reads indirectly: %v", err)
	}
	agent, agentCtx = admitGroupAgent(f.ctx, t, f.h, owner)
	agent.AgentGrant.Capability = authz.FleetMetadataManage
	assignCustodian(agentCtx, t, f.h, agent, endpoint, "Agent custodian")
	for _, id := range []string{source, middle, target} {
		r, changed, err := service.Evaluate(f.ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: id, TriggerKind: "on-demand"})
		if err != nil || !changed || !slices.Equal(r.EndpointIDs, []string{endpoint}) {
			t.Fatalf("authorised evaluation = %+v, changed=%t, %v; want the member", r, changed, err)
		}
	}
}
