package runtimesettings

import (
	"slices"
	"testing"
)

// Every registered setting is either admitted to Git or refused with a reason,
// so that a new one is decided on rather than inherited.
func TestEverySettingIsAdmittedToGitOrRefused(t *testing.T) {
	t.Parallel()
	registered := map[string]bool{}
	for _, definition := range Shipped.Definitions() {
		key := definition.Key
		registered[key] = true
		admitted, refused := slices.Contains(gitAdmitted, key), gitRefused[key] != ""
		if admitted == refused {
			t.Errorf("%s: admitted=%v refused=%v, want exactly one. Add it to gitAdmitted or gitRefused", key, admitted, refused)
		}
		if got, reason := GitDefinition(key); (got != nil) != admitted {
			t.Errorf("%s: GitDefinition = %v %q", key, got != nil, reason)
		}
	}
	for _, key := range gitAdmitted {
		if !registered[key] {
			t.Errorf("%s is admitted but not registered", key)
		}
	}
	for key := range gitRefused {
		if !registered[key] {
			t.Errorf("%s is refused but not registered", key)
		}
	}
}
