package groups

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

// A stored null is a report without a value. Whatever the type and operator,
// and however the predicate is nested, it must not decide a rule: each rule is
// compared against the value null would decode to, and against another one.
// The same rules over a real value must all decide, so the table cannot pass by
// finding everything unknown.
func TestCustomAttributeStoredNullDecidesNoRule(t *testing.T) {
	t.Parallel()
	published := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	collected := published.Add(time.Hour)
	fact := CustomAttributeFactPrefix + attributeID
	read := func(valueType, raw string) CurrentFacts {
		device := uuid.New()
		snapshot := customAttributeSnapshot{
			published:   true,
			definitions: map[string]customAttributeDefinition{attributeID: {valueType: valueType, publishedAt: published}},
			devices: map[uuid.UUID]*customAttributeDevice{device: {latestCollected: collected, latestAccepted: collected.Add(time.Minute), values: map[string]customAttributeValue{
				attributeID: {valueType: valueType, value: json.RawMessage(raw), collectedAt: collected},
			}}},
		}
		return attributeFacts(snapshot.readings(device, nil, nil))
	}
	for _, test := range []struct {
		valueType, real string
		operands        []string
	}{
		{"string", `"Engineering"`, []string{"null", "Engineering"}},
		{"integer", `7`, []string{"0", "7", "-1"}},
		{"boolean", `true`, []string{"false", "true"}},
		{"date-time", `"2026-01-01T00:00:00Z"`, []string{"0001-01-01T00:00:00Z", "2026-06-01T00:00:00Z"}},
	} {
		offered := customAttributeOperators(test.valueType)
		if len(offered) == 0 {
			t.Fatalf("%s offers no operators", test.valueType)
		}
		// An operator the type does not offer can still be in a stored rule.
		operators := slices.Clone(offered)
		for _, op := range []string{"equals", "not_equals", "contains", "not_contains"} {
			if !slices.Contains(operators, op) {
				operators = append(operators, op)
			}
		}
		for _, op := range operators {
			operands := test.operands
			if op == "present" || op == "absent" {
				operands = []string{""}
			}
			for _, operand := range operands {
				t.Run(fmt.Sprintf("%s %s %q", test.valueType, op, operand), func(t *testing.T) {
					rule := predicateRule(fact, op, operand)
					negated := Rule{Not: &rule}
					for form, rule := range map[string]Rule{
						"rule": rule, "not": negated, "not not": {Not: &negated},
						"any of rule and not": {Any: []Rule{rule, negated}}, "all of rule and not": {All: []Rule{rule, negated}},
					} {
						for _, stored := range []string{"null", ""} {
							if got := verdictOf(t, rule, read(test.valueType, stored)); got != VerdictUnknown {
								t.Errorf("%s over stored %q = %s, want unknown", form, stored, got)
							}
						}
					}
					if !slices.Contains(offered, op) {
						return
					}
					decided := verdictOf(t, rule, read(test.valueType, test.real))
					opposite := verdictOf(t, negated, read(test.valueType, test.real))
					if decided == VerdictUnknown || opposite == VerdictUnknown || decided == opposite {
						t.Errorf("over a real value: rule = %s, not = %s, want opposite decisions", decided, opposite)
					}
				})
			}
		}
	}
}
