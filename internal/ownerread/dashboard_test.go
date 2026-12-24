package ownerread

import "testing"

func TestDashboardVersionPrecedesUsesEndpointUpdatePrecedence(t *testing.T) {
	for _, test := range []struct {
		name      string
		candidate string
		release   string
		want      bool
	}{
		{name: "agent wave prerelease advances", candidate: "1.2.3-wave16.aaaa", release: "1.2.3-wave17.bbbb", want: true},
		{name: "prerelease is before release", candidate: "1.2.3-wave17.aaaa", release: "1.2.3", want: true},
		{name: "numeric prerelease is before text", candidate: "1.2.3-1", release: "1.2.3-wave1.aaaa", want: true},
		{name: "shorter prerelease is before its extension", candidate: "1.2.3-wave17", release: "1.2.3-wave17.aaaa", want: true},
		{name: "build metadata does not affect precedence", candidate: "1.2.3+one", release: "1.2.3+two", want: false},
		{name: "zero core extension is equal", candidate: "1.2", release: "1.2.0", want: false},
		{name: "newer agent is excluded", candidate: "1.2.4-wave18.aaaa", release: "1.2.3-wave17.bbbb", want: false},
		{name: "invalid candidate is excluded", candidate: "agent-next", release: "1.2.3-wave17.bbbb", want: false},
		{name: "invalid release is excluded", candidate: "1.2.3-wave16.aaaa", release: "agent-next", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := dashboardVersionPrecedes(test.candidate, test.release); got != test.want {
				t.Fatalf("dashboardVersionPrecedes(%q, %q) = %t, want %t", test.candidate, test.release, got, test.want)
			}
		})
	}
}
