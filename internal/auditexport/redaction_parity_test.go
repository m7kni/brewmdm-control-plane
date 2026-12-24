package auditexport

import (
	"strconv"
	"strings"
	"testing"
)

func TestKeptKeyVerdictsMatchTheRule(t *testing.T) {
	rules := sensitiveKeyRules
	keys := []string{"", "name", "maxPINAgeInMinutes", "access_token", "Pre-Shared-Key", strings.Repeat("a", maximumCachedKeyBytes) + "Password"}
	for _, names := range [][]string{rules.Fragments, rules.TailWords, rules.Exact, rules.NonSecret} {
		keys = append(keys, names...)
	}
	for _, names := range rules.NonSecretByKind {
		keys = append(keys, names...)
	}
	// Enough distinct keys to drop the table at least once.
	for i := range maximumCachedMembers {
		keys = append(keys, "setting"+strconv.Itoa(i))
	}
	for _, key := range keys {
		for _, kind := range []string{KindUnknown, KindString, KindBoolean, KindNumber, KindArray, KindObject, KindNull} {
			want := classifyMember(key, kind)
			if first, again := SensitiveMember(key, kind), SensitiveMember(key, kind); first != want || again != want {
				t.Fatalf("%q as %q: kept verdicts = %v then %v, rule = %v", key, kind, first, again, want)
			}
		}
	}
}
