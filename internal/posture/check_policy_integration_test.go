package posture

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func (p postureHarness) checkPolicy(name string, rules []string, groups ...uuid.UUID) CheckPolicy {
	p.t.Helper()
	ids := []string{}
	for _, group := range groups {
		ids = append(ids, group.String())
	}
	policy, err := p.service.CreateCheckPolicy(context.Background(), p.owner, CheckPolicyRequest{Name: name, Platform: "macos", RuleIDs: rules, GroupIDs: ids})
	if err != nil {
		p.t.Fatalf("create %s: %v", name, err)
	}
	return policy
}

func (p postureHarness) verdict(enrolment uuid.UUID) Verdict {
	p.t.Helper()
	view, err := p.service.Fleet(context.Background(), p.reader)
	if err != nil {
		p.t.Fatal(err)
	}
	return fleetDevice(p.t, view, enrolment).Verdict
}

func ruleIDs(verdict Verdict) []string {
	ids := []string{}
	for _, rule := range verdict.Rules {
		ids = append(ids, rule.RuleID)
	}
	return ids
}

func macSeed(fileVault string) deviceSeed {
	return deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts(fileVault)}
}

var laptopChecks = []string{"system-integrity-protection", "storage-encryption", "firewall"}

// A policy assigned to a static group changes the required checks of its
// members only; every other device keeps the platform default.
func TestCheckPolicyAssignmentScopesMembersAndLeavesOthersOnTheDefault(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	laptop := p.device(macSeed("true"))
	server := p.device(macSeed("true"))
	group := p.group("Laptops", []uuid.UUID{laptop})
	policy := p.checkPolicy("Laptop baseline", laptopChecks, group)

	member := p.verdict(laptop)
	if member.State != StateCompliant || !slices.Equal(ruleIDs(member), laptopChecks) {
		t.Fatalf("member verdict = %s/%s over %v", member.State, member.Reason, ruleIDs(member))
	}
	if len(member.AppliedPolicies) != 1 || member.AppliedPolicies[0] != (AppliedPolicy{ID: policy.ID, Name: "Laptop baseline", Revision: 1}) {
		t.Fatalf("applied policies = %+v", member.AppliedPolicies)
	}
	other := p.verdict(server)
	if other.State != StateUnknown || len(other.Rules) != len(MacOSPolicy.Rules) || len(other.AppliedPolicies) != 0 {
		t.Fatalf("an ungrouped device left the platform default: %s over %d rules, applied %+v", other.State, len(other.Rules), other.AppliedPolicies)
	}
	for _, rule := range other.Rules {
		if len(rule.Sources) != 0 {
			t.Fatalf("a default rule names a policy source: %+v", rule)
		}
	}
}

// A device in overlapping policies is held to the union, each check once, with
// every requiring policy named as the source.
func TestCheckPolicyOverlapShowsEachCheckOnceWithItsSources(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	device := p.device(macSeed("true"))
	missingFileVault := macSeed("true")
	delete(missingFileVault.facts, securityInfoFileVault)
	unproven := p.device(missingFileVault)
	members := []uuid.UUID{device, unproven}
	groupA := p.group("Group A", members)
	groupB := p.group("Group B", members)
	a := p.checkPolicy("Policy A", []string{"firewall", "storage-encryption"}, groupA)
	b := p.checkPolicy("Policy B", []string{"storage-encryption", "system-integrity-protection"}, groupB)

	verdict := p.verdict(device)
	wantChecks := []string{"system-integrity-protection", "storage-encryption", "firewall"}
	if !slices.Equal(ruleIDs(verdict), wantChecks) {
		t.Fatalf("effective checks = %v, want %v", ruleIDs(verdict), wantChecks)
	}
	sources := map[string][]string{}
	for _, rule := range verdict.Rules {
		sources[rule.RuleID] = rule.Sources
	}
	if !slices.Equal(sources["storage-encryption"], []string{a.ID, b.ID}) || !slices.Equal(sources["firewall"], []string{a.ID}) || !slices.Equal(sources["system-integrity-protection"], []string{b.ID}) {
		t.Fatalf("sources = %v", sources)
	}
	if len(verdict.AppliedPolicies) != 2 || verdict.State != StateCompliant {
		t.Fatalf("applied = %+v, state %s", verdict.AppliedPolicies, verdict.State)
	}
	observed := ruleResult(t, verdict, "storage-encryption")
	if observed.State != RuleCompliant || len(observed.Evidence) != 1 || observed.Evidence[0].Source != SourceSecurityInfo || observed.Evidence[0].Observed == nil || !*observed.Evidence[0].Observed {
		t.Fatalf("shared check with the FileVault fact = %+v", observed)
	}

	missing := p.verdict(unproven)
	if !slices.Equal(missing.AppliedPolicies, verdict.AppliedPolicies) || !slices.Equal(ruleIDs(missing), wantChecks) {
		t.Fatalf("without FileVault: applied = %+v, checks = %v", missing.AppliedPolicies, ruleIDs(missing))
	}
	shared := ruleResult(t, missing, "storage-encryption")
	if !slices.Equal(shared.Sources, []string{a.ID, b.ID}) || shared.State != RuleUnknown || shared.Reason != ReasonFactMissing || len(shared.Evidence) != 0 {
		t.Fatalf("shared check without the FileVault fact = %+v", shared)
	}
	for _, rule := range missing.Rules {
		if rule.RuleID != shared.RuleID && rule.State != RuleCompliant {
			t.Fatalf("unrelated check without the FileVault fact = %+v", rule)
		}
	}
	if missing.State != StateUnknown || missing.Reason != ReasonFactMissing {
		t.Fatalf("verdict without the FileVault fact = %s/%s, want unknown/fact-missing", missing.State, missing.Reason)
	}
}

// A membership change moves the device between the default and the policy's
// checks, and a policy change records its new revision in the verdict.
func TestCheckPolicyMembershipChangeChangesChecksAndRecordsRevision(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	first := p.device(macSeed("true"))
	second := p.device(macSeed("true"))
	group := p.group("Fleet slice", []uuid.UUID{first})
	policy := p.checkPolicy("Slice", laptopChecks, group)

	if got := p.verdict(first); len(got.Rules) != 3 || len(p.verdict(second).AppliedPolicies) != 0 {
		t.Fatalf("before the change: first %d rules", len(got.Rules))
	}
	p.revise(group, []uuid.UUID{second}, nil)
	if got := p.verdict(first); len(got.Rules) != len(MacOSPolicy.Rules) || len(got.AppliedPolicies) != 0 {
		t.Fatalf("a removed member kept the policy: %d rules, applied %+v", len(got.Rules), got.AppliedPolicies)
	}
	if got := p.verdict(second); len(got.Rules) != 3 || got.State != StateCompliant {
		t.Fatalf("an added member missed the policy: %d rules, %s", len(got.Rules), got.State)
	}

	updated, err := p.service.UpdateCheckPolicy(context.Background(), p.owner, policy.ID, CheckPolicyRequest{Name: "Slice", RuleIDs: []string{"firewall"}, GroupIDs: []string{group.String()}, ExpectedRevision: 1})
	if err != nil || updated.Revision != 2 {
		t.Fatalf("update = %+v, %v", updated, err)
	}
	got := p.verdict(second)
	if !slices.Equal(ruleIDs(got), []string{"firewall"}) || len(got.AppliedPolicies) != 1 || got.AppliedPolicies[0].Revision != 2 {
		t.Fatalf("verdict after the policy change: %v applied %+v", ruleIDs(got), got.AppliedPolicies)
	}
	detail, err := p.service.CheckPolicy(context.Background(), p.owner, policy.ID)
	if err != nil || len(detail.History) != 2 || detail.History[1].Revision != 1 || len(detail.History[1].RuleIDs) != 3 {
		t.Fatalf("history = %+v, %v", detail.History, err)
	}
	if _, err := p.service.UpdateCheckPolicy(context.Background(), p.owner, policy.ID, CheckPolicyRequest{Name: "Slice", RuleIDs: []string{"firewall"}, ExpectedRevision: 1}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a stale revision update = %v, want conflict", err)
	}

	retired, err := p.service.RetireCheckPolicy(context.Background(), p.owner, policy.ID, 2)
	if err != nil || !retired.Retired || len(retired.Groups) != 0 {
		t.Fatalf("retire = %+v, %v", retired, err)
	}
	if got := p.verdict(second); len(got.Rules) != len(MacOSPolicy.Rules) || len(got.AppliedPolicies) != 0 {
		t.Fatalf("a retired policy still applies: %d rules", len(got.Rules))
	}
}

// An exception keeps its expiry under a scoped policy: while it runs it sets
// the rule aside, and once it expires the verdict is the plain failure again.
func TestCheckPolicyExceptionKeepsItsExpiry(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	device := p.device(macSeed("false"))
	group := p.group("Unencrypted", []uuid.UUID{device})
	p.checkPolicy("Encryption", []string{"storage-encryption"}, group)

	if got := p.verdict(device); got.State != StateNonCompliant || got.Reason != ReasonValueMismatch {
		t.Fatalf("before the exception = %s/%s", got.State, got.Reason)
	}
	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	granted, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: device.String(), RuleID: "storage-encryption", ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	got := p.verdict(device)
	rule := ruleOf(t, Device{Verdict: got}, "storage-encryption")
	if got.State != StateCompliant || got.Reason != ReasonExcepted || rule.Exception == nil || !rule.Exception.ExpiresAt.Equal(expires) {
		t.Fatalf("with the exception = %s/%s, rule %+v", got.State, got.Reason, rule)
	}
	p.exec(`UPDATE posture_exceptions SET granted_at = granted_at - interval '4 days', expires_at = clock_timestamp() - interval '1 minute' WHERE id = $1`, granted.ID)
	if got := p.verdict(device); got.State != StateNonCompliant || got.Reason != ReasonValueMismatch {
		t.Fatalf("an expired exception still changes the verdict: %s/%s", got.State, got.Reason)
	}
}

func TestCheckPolicyScopesAgentOnlyMacByStaticMembership(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	mac, linux := uuid.New(), uuid.New()
	p.exec(`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		VALUES ($1,'Agent-only Mac','test','active',$3,clock_timestamp(),'macos','/opt/homebrew'),
		       ($2,'Agent-only Linux','test','active',$3,clock_timestamp(),'linux','/home/linuxbrew/.linuxbrew')`, mac, linux, p.owner.UserID)
	p.agentSeen(mac, time.Minute)
	p.agentSeen(linux, time.Minute)
	group := p.group("Agent endpoints", nil)
	p.revise(group, nil, []uuid.UUID{mac, linux})
	policy := p.checkPolicy("Agent Mac checks", []string{"firewall", "agent-reporting"}, group)
	want := []AppliedPolicy{{ID: policy.ID, Name: policy.Name, Revision: 1}}
	var snapshot []Device
	pool := p.h.ApplicationPool()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if err := VisitComplianceDevices(ctx, tx, now, func(device Device) error {
		snapshot = append(snapshot, device)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	checkMember := func(device Device) {
		t.Helper()
		if device.EnrolmentID != "" || !slices.Equal(device.Verdict.AppliedPolicies, want) ||
			!slices.Equal(ruleIDs(device.Verdict), []string{"firewall", "agent-reporting"}) ||
			device.Verdict.State != StateUnknown || device.Verdict.Reason != ReasonFactMissing {
			t.Fatalf("agent-only Mac missed its static policy or passed without MDM evidence: %+v", device)
		}
		firewall := ruleResult(t, device.Verdict, "firewall")
		if firewall.State != RuleUnknown || firewall.Reason != ReasonFactMissing || len(firewall.Evidence) != 0 ||
			!slices.Equal(firewall.Sources, []string{policy.ID}) {
			t.Fatalf("agent-only Mac lost the required but unobserved check: %+v", firewall)
		}
		reporting := ruleResult(t, device.Verdict, "agent-reporting")
		if reporting.State != RuleCompliant || reporting.Reason != ReasonSatisfied {
			t.Fatalf("agent-only Mac lost observed reporting evidence: %+v", reporting)
		}
	}
	seen := map[string]bool{}
	for _, device := range snapshot {
		if device.DeviceID == nil || seen[*device.DeviceID] {
			t.Fatalf("unexpected compliance population: %+v", snapshot)
		}
		seen[*device.DeviceID] = true
		switch *device.DeviceID {
		case mac.String():
			checkMember(device)
		}
	}
	// There are no Linux rules, so a Linux device has no verdict and is in no
	// compliance total.
	if len(seen) != 1 || !seen[mac.String()] {
		t.Fatalf("compliance population = %+v, want the Mac only", seen)
	}
	if view, err := p.service.Device(ctx, p.reader, linux.String()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Linux device posture = %+v, %v, want not found", view.Device, err)
	}
	view, err := p.service.Device(ctx, p.reader, mac.String())
	if err != nil {
		t.Fatal(err)
	}
	checkMember(view.Device)
	p.revise(group, nil, []uuid.UUID{linux})
	view, err = p.service.Device(ctx, p.reader, mac.String())
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Device.Verdict.AppliedPolicies) != 0 || len(view.Device.Verdict.Rules) != len(MacOSPolicy.Rules) ||
		ruleResult(t, view.Device.Verdict, "firewall").State != RuleNotApplicable {
		t.Fatalf("removed endpoint did not return to platform defaults: %+v", view.Device)
	}
}

func TestCheckPolicyWritesAreOwnerOnlyAndValidated(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	device := p.device(macSeed("true"))
	static := p.group("Static", []uuid.UUID{device})
	dynamic := p.group("Dynamic", []uuid.UUID{device})
	p.exec(`INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES ($1,'{}'::jsonb,$2,clock_timestamp(),clock_timestamp())`, dynamic, p.owner.UserID)
	request := CheckPolicyRequest{Name: "Baseline", Platform: "macos", RuleIDs: []string{"firewall"}, GroupIDs: []string{static.String()}}

	if _, err := p.service.CreateCheckPolicy(ctx, p.reader, request); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a non-Owner create = %v, want forbidden", err)
	}
	for name, mutate := range map[string]func(CheckPolicyRequest) CheckPolicyRequest{
		"empty name":       func(r CheckPolicyRequest) CheckPolicyRequest { r.Name = "  "; return r },
		"unknown check":    func(r CheckPolicyRequest) CheckPolicyRequest { r.RuleIDs = []string{"kernel-extensions"}; return r },
		"other platform":   func(r CheckPolicyRequest) CheckPolicyRequest { r.RuleIDs = []string{"passcode-required"}; return r },
		"no checks":        func(r CheckPolicyRequest) CheckPolicyRequest { r.RuleIDs = nil; return r },
		"duplicate check":  func(r CheckPolicyRequest) CheckPolicyRequest { r.RuleIDs = []string{"firewall", "firewall"}; return r },
		"bad group":        func(r CheckPolicyRequest) CheckPolicyRequest { r.GroupIDs = []string{"nope"}; return r },
		"unknown platform": func(r CheckPolicyRequest) CheckPolicyRequest { r.Platform = "linux"; return r },
	} {
		if _, err := p.service.CreateCheckPolicy(ctx, p.owner, mutate(request)); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s = %v, want invalid", name, err)
		}
	}
	dynamicRequest := request
	dynamicRequest.GroupIDs = []string{dynamic.String()}
	if _, err := p.service.CreateCheckPolicy(ctx, p.owner, dynamicRequest); !errors.Is(err, ErrConflict) {
		t.Fatalf("a dynamic group = %v, want conflict", err)
	}
	missing := request
	missing.GroupIDs = []string{uuid.NewString()}
	if _, err := p.service.CreateCheckPolicy(ctx, p.owner, missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown group = %v, want not found", err)
	}
	if _, err := p.service.CreateCheckPolicy(ctx, p.owner, request); err != nil {
		t.Fatal(err)
	}
	if _, err := p.service.CreateCheckPolicy(ctx, p.owner, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("a duplicate name = %v, want conflict", err)
	}
	list, err := p.service.ListCheckPolicies(ctx, p.owner)
	if err != nil || len(list.Policies) != 1 || len(list.Platforms) != 2 || len(list.Policies[0].Groups) != 1 || list.Policies[0].Groups[0].MemberCount == nil || *list.Policies[0].Groups[0].MemberCount != 1 {
		t.Fatalf("list = %+v, %v", list, err)
	}
}

// A reader holding fleet.read without device-groups.read still gets the policy
// list: group counts are withheld (null), never a 503.
func TestCheckPolicyListWithholdsCountsFromAReaderWithoutGroupRead(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	device := p.device(macSeed("true"))
	group := p.group("Counted", []uuid.UUID{device})
	p.checkPolicy("Counted policy", laptopChecks, group)

	creator, role, user, sid := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	p.exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, creator)
	p.exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Fleet readers',1,$2,clock_timestamp(),$2,clock_timestamp())`, role, creator)
	p.exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'fleet.read')`, role)
	p.exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,custom_role_id,limited) SELECT id,'custom',$2,false FROM person`, user, role)
	p.exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',sha256($3),sha256($4),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sid, user, []byte(sid.String()), []byte(user.String()))
	testdb.SignIn(ctx, t, p.h.ApplicationPool(), sid)
	reader := auth.Session{ID: sid.String(), UserID: user.String(), Scope: authz.GeneralSession}

	list, err := p.service.ListCheckPolicies(ctx, reader)
	if err != nil {
		t.Fatalf("list as a fleet.read reader without device-groups.read = %v, want the policies", err)
	}
	if len(list.Policies) != 1 || len(list.Policies[0].Groups) != 1 || list.Policies[0].Groups[0].MemberCount != nil {
		t.Fatalf("policies = %+v, want one group with no count", list.Policies)
	}
	full, err := p.service.ListCheckPolicies(ctx, p.owner)
	if err != nil || full.Policies[0].Groups[0].MemberCount == nil || *full.Policies[0].Groups[0].MemberCount != 1 {
		t.Fatalf("owner list = %+v, %v; want the count", full.Policies, err)
	}
}

// The check policy bounds come from the posture limits file: a creation past
// the live policy limit is refused with a conflict, a retirement frees a slot,
// the list shows every live policy and only the newest retired ones, and the
// name, check and group bounds are the file's.
func TestCheckPolicyBoundsComeFromTheLimitsFile(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	limits := p.service.limits
	limits.CheckPolicies, limits.CheckPolicyRetiredListed, limits.CheckPolicyNameMaxChars, limits.CheckPolicyChecks, limits.CheckPolicyGroups = 2, 1, 10, 2, 1
	service, err := NewService(p.h.ApplicationPool(), limits)
	if err != nil {
		t.Fatal(err)
	}
	p.service = service
	device := p.device(macSeed("true"))
	groupA, groupB := p.group("A", []uuid.UUID{device}), p.group("B", []uuid.UUID{device})
	create := func(name string, rules []string, groups ...uuid.UUID) (CheckPolicy, error) {
		ids := []string{}
		for _, group := range groups {
			ids = append(ids, group.String())
		}
		return p.service.CreateCheckPolicy(ctx, p.owner, CheckPolicyRequest{Name: name, Platform: "macos", RuleIDs: rules, GroupIDs: ids})
	}
	one := []string{"firewall"}

	if _, err := create("12345678901", one); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("a name over the file's bound = %v, want invalid", err)
	}
	if _, err := create("Too many", laptopChecks); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("more checks than the file's bound = %v, want invalid", err)
	}
	if _, err := create("Too many groups", one, groupA, groupB); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("more groups than the file's bound = %v, want invalid", err)
	}
	first, err := create("One", one)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := create("Two", one); err != nil {
		t.Fatal(err)
	}
	if _, err := create("Three", one); !errors.Is(err, ErrCheckPolicyLimit) || !errors.Is(err, ErrConflict) {
		t.Fatalf("a creation past the live limit = %v, want the limit conflict", err)
	}
	if _, err := p.service.RetireCheckPolicy(ctx, p.owner, first.ID, first.Revision); err != nil {
		t.Fatal(err)
	}
	third, err := create("Three", one)
	if err != nil {
		t.Fatalf("a creation after a retirement = %v", err)
	}
	if _, err := p.service.RetireCheckPolicy(ctx, p.owner, third.ID, third.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err := create("Four", one); err != nil {
		t.Fatal(err)
	}
	list, err := p.service.ListCheckPolicies(ctx, p.owner)
	if err != nil {
		t.Fatal(err)
	}
	live, retired := 0, 0
	for _, listed := range list.Policies {
		if listed.Retired {
			retired++
		} else {
			live++
		}
	}
	if live != 2 || retired != 1 || list.Limits.MaxPolicies != 2 || list.Limits.NameMaxChars != 10 || list.Limits.MaxChecks != 2 || list.Limits.MaxGroups != 1 {
		t.Fatalf("list shows %d live and %d retired with limits %+v; want 2 live, 1 retired (the newest), the file's limits", live, retired, list.Limits)
	}
}

// The storage CHECK constraints are structural ceilings that must not be
// narrower than the limits file: raising a bound in the file past them would
// make the database refuse what the service admits. The migration pins the
// file's current values, so a raise needs a schema step; this keeps the two
// from drifting silently.
func TestCheckPolicyStorageCeilingsCoverTheLimitsFile(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	limits := p.service.limits
	for table, wants := range map[string][]string{
		"compliance_check_policies":         {fmt.Sprintf("char_length(name) <= %d", limits.CheckPolicyNameMaxChars)},
		"compliance_check_policy_revisions": {fmt.Sprintf("char_length(name) <= %d", limits.CheckPolicyNameMaxChars), fmt.Sprintf("cardinality(rule_ids) <= %d", limits.CheckPolicyChecks), fmt.Sprintf("cardinality(group_ids) <= %d", limits.CheckPolicyGroups)},
	} {
		rows, err := p.h.MigrationPool().Query(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = $1::regclass AND contype = 'c'`, table)
		if err != nil {
			t.Fatal(err)
		}
		var definitions string
		for rows.Next() {
			var definition string
			if err := rows.Scan(&definition); err != nil {
				t.Fatal(err)
			}
			definitions += definition + "\n"
		}
		rows.Close()
		for _, want := range wants {
			if !strings.Contains(definitions, want) {
				t.Errorf("%s has no constraint %q (the limits file moved past its storage ceiling?): %s", table, want, definitions)
			}
		}
	}
}
