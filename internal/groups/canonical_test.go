package groups

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func TestCanonicalizeRuleRecursiveSetSemanticsAndImmutableClone(t *testing.T) {
	t.Parallel()
	age := Rule{Predicate: &Predicate{Fact: "last_seen_age", Op: "greater_than", Value: "00060"}}
	arch := Rule{Predicate: &Predicate{Fact: "architecture", Op: "equals", Value: "arm64"}}
	input := Rule{All: []Rule{age, {Not: &Rule{Any: []Rule{age, arch, arch}}}, arch, age}}
	before, _ := json.Marshal(input)
	got, err := CanonicalizeRule(input)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(got)
	want := `{"all":[{"not":{"any":[{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}},{"predicate":{"fact":"last_seen_age","op":"greater_than","value":"60"}}]}},{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}},{"predicate":{"fact":"last_seen_age","op":"greater_than","value":"60"}}]}`
	if string(raw) != want {
		t.Fatalf("canonical=%s; want %s", raw, want)
	}
	again, err := CanonicalizeRule(got)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatalf("not idempotent: %+v %v", again, err)
	}
	got.All[0].Not.Any[0].Predicate.Value = "x86_64"
	got.All[1].Predicate.Value = "x86_64"
	after, _ := json.Marshal(input)
	if string(before) != string(after) {
		t.Fatalf("input mutated: %s", after)
	}
}

func TestCanonicalizeRuleSortsUnescapedUTF8JSONBytes(t *testing.T) {
	t.Parallel()
	input := Rule{Any: []Rule{}}
	for _, value := range []string{"£", "A", ">", "<", "&", "\u2029", "a", "\\u2029", "\u2028", "\\u2028"} {
		input.Any = append(input.Any, Rule{Predicate: &Predicate{Fact: "ring", Op: "equals", Value: value}})
	}
	got, err := CanonicalizeRule(input)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"&", "<", ">", "A", "\\u2028", "\\u2029", "a", "£", "\u2028", "\u2029"}
	for i, value := range want {
		if got.Any[i].Predicate.Value != value {
			t.Fatalf("child %d = %q; want %q (unescaped canonical JSON byte order)", i, got.Any[i].Predicate.Value, value)
		}
	}
}

func TestCanonicalizeRuleNumericAndLiteralSemantics(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ fact, op, value, want string }{
		{"last_seen_age", "greater_than", "00060", "60"},
		{"enrolment_age", "less_than", "00000", "0"},
		{"ddm.security.lockdown-mode", "age_less_than", "00060", "60"},
		{"ddm.security.lockdown-mode", "equals", "true", "true"},
		{"ddm.app.managed.list", "contains_identifier", "org.example.app", "org.example.app"},
		{"os_version", "greater_than_or_equal", "015.002.000", "15.2"},
		{"os_version", "less_than", "000.00", "0"},
		{"os_version", "equals", "015.0", "015.0"},
		{"os_version", "not_equals", "15.beta", "15.beta"},
		{"installed_package", "version_equals", "001.0", "001.0"},
	} {
		t.Run(test.fact+"/"+test.op+"/"+test.value, func(t *testing.T) {
			p := Predicate{Fact: test.fact, Op: test.op, Value: test.value}
			if p.Fact == "installed_package" {
				p.Package = "homebrew/core/git"
			}
			got, err := CanonicalizeRule(Rule{Predicate: &p})
			if err != nil || got.Predicate.Value != test.want || got.Predicate.Package != p.Package {
				t.Fatalf("got=%+v err=%v", got, err)
			}
		})
	}
	// Normalization must preserve matching, while OS equality remains literal.
	for _, op := range []string{"equals", "greater_than_or_equal"} {
		matched, err := (Rule{Predicate: &Predicate{Fact: "os_version", Op: op, Value: "015.00"}}).Match(CurrentFacts{DeviceFactsKnown: true, OSVersion: "15"})
		if err != nil || matched != (op == "greater_than_or_equal") {
			t.Fatalf("%s match=%t err=%v", op, matched, err)
		}
	}
}

func TestCanonicalizeRuleBoundsBeforeDedupAndShapeValidation(t *testing.T) {
	t.Parallel()
	leaf := Rule{Predicate: &Predicate{Fact: "platform", Op: "equals", Value: "macos"}}
	chain := leaf
	for i := 1; i < 8; i++ {
		child := chain
		chain = Rule{Not: &child}
	}
	if _, err := CanonicalizeRule(chain); err != nil {
		t.Fatalf("depth8: %v", err)
	}
	tooDeep := Rule{Not: &chain}
	terms := Rule{Any: make([]Rule, 32)}
	for i := range terms.Any {
		terms.Any[i] = leaf
	}
	got, err := CanonicalizeRule(terms)
	if err != nil || len(got.Any) != 1 {
		t.Fatalf("32 terms: %+v %v", got, err)
	}
	terms.Any = append(terms.Any, leaf)
	for _, rule := range []Rule{tooDeep, terms, {}, {All: []Rule{}}, {All: []Rule{leaf}, Predicate: leaf.Predicate}, {Predicate: &Predicate{Fact: "unknown", Op: "equals", Value: "x"}}} {
		if _, err := CanonicalizeRule(rule); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid accepted: %+v err=%v", rule, err)
		}
		if _, err := rule.Match(CurrentFacts{}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Match invalid accepted: %+v err=%v", rule, err)
		}
	}
}

func TestCanonicalRuleStoredBySetRule(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Canonical", IdempotencyDigest: testDigest("canonical-create"), RequestFingerprint: testDigest("canonical-request")})
	if err != nil {
		t.Fatal(err)
	}
	leaf := Rule{Predicate: &Predicate{Fact: "last_seen_age", Op: "greater_than_or_equal", Value: "00060"}}
	input := Rule{All: []Rule{leaf, leaf}}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: input}); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT rule FROM device_group_rules WHERE group_id=$1`, created.Group.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored Rule
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	want := Rule{All: []Rule{{Predicate: &Predicate{Fact: "last_seen_age", Op: "greater_than_or_equal", Value: "60"}}}}
	if !reflect.DeepEqual(stored, want) {
		t.Fatalf("stored rule = %s; want canonical single-child all with age 60", raw)
	}
	if input.All[0].Predicate.Value != "00060" || len(input.All) != 2 {
		t.Fatal("SetRule mutated input")
	}
	read, err := service.ReadRule(ctx, owner.UserID, owner.ID, created.Group.ID)
	if err != nil || !reflect.DeepEqual(read, want) {
		t.Fatalf("read=%+v err=%v", read, err)
	}
	// Preview crosses the real projection reader but must not save its proposed rule.
	preview, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: input})
	if err != nil || len(preview.EndpointIDs) != 0 {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	invalid := Rule{All: make([]Rule, 33)}
	for i := range invalid.All {
		invalid.All[i] = leaf
	}
	if err := service.SetRule(ctx, SetRuleInput{Rule: invalid}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SetRule oversized=%v", err)
	}
	if _, err := service.Preview(ctx, PreviewInput{Rule: invalid}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Preview oversized=%v", err)
	}
}
