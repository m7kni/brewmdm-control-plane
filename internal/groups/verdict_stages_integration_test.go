package groups

import (
	"context"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// everyPredicate has one or two rules for each fact and operator that a rule
// can use, with values that some of the seeded devices have.
func everyPredicate(t *testing.T, group string) []Rule {
	t.Helper()
	values := []string{"26.1", "15", "com.example.app-07", "homebrew/core/package-001", "homebrew/cask/package-004", "Sales", "mac-7", "MAC7", "50",
		"3600", "10000000", "2026-01-01", "Mac15,6", "production", group, departmentID, "7$", "aa:bb"}
	parameters := map[string][]string{"installed_package": {"homebrew/core/package-001"}, "installed_cask": {"homebrew/cask/package-004"}, "posture_rule": {"rule-1"}}
	options := append(PredicateOptions(), PredicateOption{Fact: CustomAttributeFactPrefix + departmentID, Operators: customAttributeOperators("string"), ValueKind: "string"},
		PredicateOption{Fact: CustomAttributeFactPrefix + cyclesID, Operators: customAttributeOperators("integer"), ValueKind: "integer"})
	var rules []Rule
	for _, option := range options {
		for _, operator := range option.Operators {
			candidates := []string{""}
			for _, choice := range option.Choices {
				candidates = append(candidates, choice.Value)
			}
			candidates = append(candidates, "1.0")
			if option.ValueKind == "group" {
				candidates = []string{group, departmentID}
			}
			if option.Fact == "open_vulnerability" {
				candidates = []string{"high", "low"}
			}
			candidates = append(candidates, values...)
			found := 0
			for _, value := range candidates {
				rule, err := CanonicalizeRule(predicateRule(option.Fact, operator, value))
				if parameter := parameters[option.Fact]; err != nil && parameter != nil {
					rule, err = CanonicalizeRule(predicateRule(option.Fact, operator, value, parameter...))
				}
				if err != nil {
					continue
				}
				rules = append(rules, rule)
				if found++; found == 4 {
					break
				}
			}
			if found == 0 {
				t.Errorf("no value here is valid for %s %s", option.Fact, operator)
			}
		}
	}
	return rules
}

// seedUnevenFleet makes a small fleet in which each source of facts is
// missing, old or in conflict for some of the devices.
func seedUnevenFleet(ctx context.Context, t *testing.T) (*Service, string, time.Time, func(func(pgx.Tx))) {
	t.Helper()
	harness := startGroupSchema(t)
	session := seedGroupSession(ctx, t, harness, "owner")
	seedFleetScale(ctx, t, harness, session.UserID, 24)
	for _, statement := range []string{
		`UPDATE mdm_enrolments SET last_seen_at=(SELECT max(last_seen_at) FROM managed_endpoints)`,
		`UPDATE mdm_enrolments SET last_seen_at=last_seen_at-interval '40 days' WHERE device_channel_id IN ('mac-18','only-18')`,
		`UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE name IN ('mac-3','mac-4')`,
		`UPDATE managed_endpoints SET last_seen_at=last_seen_at-interval '40 days', created_at=created_at-interval '50 days', first_authoritative_activity_at=first_authoritative_activity_at-interval '45 days' WHERE name IN ('mac-5','mac-6')`,
		`DELETE FROM device_fact_heads WHERE device_id=(SELECT id FROM managed_endpoints WHERE name='mac-7')`,
		`DELETE FROM device_homebrew_inventory_current_packages WHERE device_id=(SELECT id FROM managed_endpoints WHERE name='mac-8')`,
		`DELETE FROM device_homebrew_inventory_heads WHERE device_id=(SELECT id FROM managed_endpoints WHERE name='mac-8')`,
		`DELETE FROM posture_rule_result_states WHERE enrolment_id IN (SELECT id FROM mdm_enrolments WHERE device_channel_id IN ('mac-9','only-9'))`,
		`UPDATE posture_verdict_states SET evaluated_at=evaluated_at-interval '40 days' WHERE enrolment_id IN (SELECT id FROM mdm_enrolments WHERE device_channel_id IN ('mac-10','only-10'))`,
		`DELETE FROM mdm_enrolment_device_facts WHERE enrolment_id IN (SELECT id FROM mdm_enrolments WHERE device_channel_id IN ('mac-11','only-11','only-15'))`,
		`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id IN ('mac-12','only-12')`,
		`DELETE FROM mdm_agent_device_correlations WHERE device_channel_id='mac-13'`,
		`DELETE FROM mdm_inventory_facts WHERE request_type='InstalledApplicationList' AND enrolment_id IN (SELECT id FROM mdm_enrolments WHERE device_channel_id IN ('only-14','only-20'))`,
		`UPDATE mdm_inventory_facts SET observed_at=observed_at-interval '40 days' WHERE enrolment_id IN (SELECT id FROM mdm_enrolments WHERE device_channel_id IN ('mac-16','only-16'))`,
		`UPDATE mdm_inventory_facts SET value='{"schemaVersion":1,"state":"invalid","observedCount":3}' WHERE path='InstalledApplicationList/InstalledApplicationList' AND enrolment_id=(SELECT id FROM mdm_enrolments WHERE device_channel_id='only-17')`,
		`UPDATE mdm_inventory_facts SET value='true' WHERE path LIKE '%/Installing' AND enrolment_id=(SELECT id FROM mdm_enrolments WHERE device_channel_id='only-5')`,
	} {
		if tag, err := harness.MigrationPool().Exec(ctx, statement); err != nil || tag.RowsAffected() == 0 {
			t.Fatalf("%s: %v, %s", statement, err, tag)
		}
	}
	service := NewService(harness.ApplicationPool(), Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 1 << 20})
	created, err := service.Create(ctx, CreateInput{UserID: session.UserID, SessionID: session.ID, Name: "named", IdempotencyDigest: testDigest("named"), RequestFingerprint: testDigest("named-request")})
	if err != nil {
		t.Fatal(err)
	}
	var now time.Time
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT max(last_seen_at)+interval '2 hours' FROM managed_endpoints`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return service, created.Group.ID, now, func(run func(pgx.Tx)) {
		t.Helper()
		tx, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		run(tx)
	}
}

func ruleReadOptions(ctx context.Context, t *testing.T, tx pgx.Tx, rule Rule) verdictReadOptions {
	t.Helper()
	rosters, err := groupRosters(ctx, tx, rule)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := readAssignedDirectory(ctx, tx, directoryPredicates(rule), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return verdictReadOptions{unknownReasons: &PreviewUnknownReasons{}, groupRosters: rosters, directory: directory}
}

func randomRule(random *rand.Rand, predicates []Rule, depth int) Rule {
	if depth == 0 || random.IntN(4) == 0 {
		return predicates[random.IntN(len(predicates))]
	}
	if random.IntN(5) == 0 {
		child := randomRule(random, predicates, depth-1)
		return Rule{Not: &child}
	}
	children := make([]Rule, 2+random.IntN(2))
	for index := range children {
		children[index] = randomRule(random, predicates, depth-1)
	}
	if random.IntN(2) == 0 {
		return Rule{Any: children}
	}
	return Rule{All: children}
}

// composedVerdict decides a rule from the verdict of each of its predicates.
func composedVerdict(rule Rule, single func(Predicate) Verdict) Verdict {
	if rule.Predicate != nil {
		return single(*rule.Predicate)
	}
	if rule.Not != nil {
		return map[Verdict]Verdict{VerdictTrue: VerdictFalse, VerdictFalse: VerdictTrue, VerdictUnknown: VerdictUnknown}[composedVerdict(*rule.Not, single)]
	}
	children, decisive, other := rule.All, VerdictFalse, VerdictTrue
	if rule.Any != nil {
		children, decisive, other = rule.Any, VerdictTrue, VerdictFalse
	}
	result := other
	for _, child := range children {
		switch composedVerdict(child, single) {
		case decisive:
			return decisive
		case VerdictUnknown:
			result = VerdictUnknown
		}
	}
	return result
}

// A rule gives each device the verdict that its predicates give one by one,
// whichever facts the service left out. Rules of one predicate read all of
// their facts, so they are the measure.
func TestVerdictsAreThoseOfTheirPredicatesForEveryOperator(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	service, group, now, read := seedUnevenFleet(ctx, t)
	predicates := everyPredicate(t, group)
	read(func(tx pgx.Tx) {
		type subjects struct{ endpoints, enrolments map[uuid.UUID]Verdict }
		verdictsOf := func(rule Rule, staged bool) (subjects, PreviewUnknownReasons) {
			t.Helper()
			opts := ruleReadOptions(ctx, t, tx, rule)
			endpoint, agentless := service.matchingEndpointVerdicts, service.matchingAgentlessVerdicts
			if !staged {
				endpoint = func(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time, options ...verdictReadOptions) (map[uuid.UUID]Verdict, bool, error) {
					return service.readEndpointVerdicts(ctx, tx, rule, now, options[0])
				}
				agentless = func(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time, options ...verdictReadOptions) (map[uuid.UUID]Verdict, bool, error) {
					return service.readAgentlessVerdicts(ctx, tx, rule, now, options[0])
				}
			}
			endpoints, ready, err := endpoint(ctx, tx, rule, now, opts)
			if err != nil || !ready {
				t.Fatalf("%+v: ready=%v err=%v", rule, ready, err)
			}
			enrolments, ready, err := agentless(ctx, tx, rule, now, opts)
			if err != nil || !ready {
				t.Fatalf("%+v: ready=%v err=%v", rule, ready, err)
			}
			return subjects{endpoints, enrolments}, *opts.unknownReasons
		}
		single := map[Predicate]subjects{}
		seen := map[Verdict]int{}
		for _, rule := range predicates {
			verdicts, _ := verdictsOf(rule, true)
			single[*rule.Predicate] = verdicts
			for _, verdict := range slices.Concat(slices.Collect(maps.Values(verdicts.endpoints)), slices.Collect(maps.Values(verdicts.enrolments))) {
				seen[verdict]++
			}
		}
		if min(seen[VerdictTrue], seen[VerdictFalse], seen[VerdictUnknown]) < 1000 {
			t.Fatalf("the fleet is too even: %v", seen)
		}
		random := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- a repeatable choice of rules.
		staged := 0
		for range 400 {
			rule := randomRule(random, predicates, 3)
			if ruleUsesFact(rule, func(p Predicate) bool { return costlyFact(p.Fact) }) && ruleUsesFact(rule, func(p Predicate) bool { return !costlyFact(p.Fact) }) {
				staged++
			}
			got, reasons := verdictsOf(rule, true)
			whole, wholeReasons := verdictsOf(rule, false)
			if reasons != wholeReasons || !maps.Equal(got.endpoints, whole.endpoints) || !maps.Equal(got.enrolments, whole.enrolments) {
				t.Fatalf("%+v: in stages %v, whole %v", rule, reasons, wholeReasons)
			}
			for id, verdict := range got.endpoints {
				if want := composedVerdict(rule, func(p Predicate) Verdict { return single[p].endpoints[id] }); verdict != want {
					t.Fatalf("%+v: Mac %s is %s, want %s", rule, id, verdict, want)
				}
			}
			for id, verdict := range got.enrolments {
				if want := composedVerdict(rule, func(p Predicate) Verdict { return single[p].enrolments[id] }); verdict != want {
					t.Fatalf("%+v: enrolment %s is %s, want %s", rule, id, verdict, want)
				}
			}
		}
		if staged < 200 {
			t.Fatalf("only %d of the rules are read in stages", staged)
		}
	})
}

// The costly facts are read for the undecided devices only.
func TestCostlyFactsAreReadForUndecidedDevicesOnly(t *testing.T) {
	t.Parallel()
	rule := Rule{All: []Rule{predicateRule("platform", "equals", "macos"), predicateRule("ddm.device.operating-system.version", "equals", "26.1")}}
	decided, open := uuid.New(), uuid.New()
	var reads [][]uuid.UUID
	read := func(rule Rule, opts verdictReadOptions) (map[uuid.UUID]Verdict, bool, error) {
		reads = append(reads, opts.subjects)
		if ruleUsesTypedFacts(rule) {
			return map[uuid.UUID]Verdict{open: VerdictTrue}, true, nil
		}
		return map[uuid.UUID]Verdict{decided: VerdictFalse, open: VerdictUnknown}, true, nil
	}
	verdicts, ready, err := verdictsInStages(rule, nil, read)
	if err != nil || !ready || !maps.Equal(verdicts, map[uuid.UUID]Verdict{decided: VerdictFalse, open: VerdictTrue}) {
		t.Fatalf("verdicts=%v ready=%v err=%v", verdicts, ready, err)
	}
	if len(reads) != 2 || reads[0] != nil || !slices.Equal(reads[1], []uuid.UUID{open}) {
		t.Fatalf("reads=%v", reads)
	}
	// A deadline depends on every fact, so nothing may be left out.
	reads = nil
	if _, _, err := verdictsInStages(rule, []verdictReadOptions{{validUntil: new(time.Time)}}, read); err != nil || len(reads) != 1 || reads[0] != nil {
		t.Fatalf("reads=%v err=%v", reads, err)
	}
}

func TestPackageVerdictCanRuleOutAStatusReportRead(t *testing.T) {
	t.Parallel()
	without, with := uuid.New(), uuid.New()
	rule := Rule{All: []Rule{
		predicateRule("platform", "equals", "macos"),
		predicateRule("installed_package", "present", "homebrew/core/example"),
		predicateRule("ddm.device.operating-system.version", "equals", "26.1"),
	}}
	var reports []uuid.UUID
	read := func(rule Rule, opts verdictReadOptions) (map[uuid.UUID]Verdict, bool, error) {
		if ruleUsesTypedFacts(rule) {
			reports = opts.subjects
			return map[uuid.UUID]Verdict{with: VerdictTrue}, true, nil
		}
		result := map[uuid.UUID]Verdict{with: VerdictUnknown, without: VerdictUnknown}
		if ruleUsesFact(rule, func(p Predicate) bool { return p.Fact == "installed_package" }) {
			result[without] = VerdictFalse
		}
		return result, true, nil
	}
	got, ready, err := verdictsInStages(rule, nil, read)
	if err != nil || !ready || !slices.Equal(reports, []uuid.UUID{with}) || !maps.Equal(got, map[uuid.UUID]Verdict{with: VerdictTrue, without: VerdictFalse}) {
		t.Fatalf("read %d status reports, want one for the Mac with the package, verdicts=%v ready=%v err=%v", len(reports), got, ready, err)
	}
}
