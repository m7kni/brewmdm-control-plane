package declarative

import (
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

func TestStandingRefusalNamesTheCauseAndStillMatchesTheSentinel(t *testing.T) {
	for _, test := range []struct {
		name, kind, identifier, origin, want string
	}{
		{"server owned", "com.apple.configuration.passcode.settings", "x", "server", "standing-not-operator"},
		{"update deadline", updateenforcement.DeclarationType, "x", "operator", "standing-update-deadline"},
		{"optional package", "com.apple.configuration.passcode.settings", OptionalPackagePrefix + "x", "operator", "standing-server-owned"},
		{"unreadable", "com.apple.configuration.passcode.settings", "x", "operator", "standing-unreadable-payload"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := standingRefusalCause(test.kind, test.identifier, test.origin, []byte("not json")); got != test.want {
				t.Fatalf("cause = %q, want %q", got, test.want)
			}
		})
	}
	var err error = &StandingRefusal{Cause: "standing-archived"}
	if !errors.Is(err, ErrStandingDeclarationRefused) {
		t.Fatal("a refusal with a cause no longer matches the sentinel")
	}
}
