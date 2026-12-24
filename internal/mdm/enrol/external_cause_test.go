package enrol

import "testing"

// The upstream outcomes are a closed set, each with one refusal cause.
func TestExternalUpstreamCausesAreAClosedSet(t *testing.T) {
	t.Parallel()
	for _, outcome := range []string{
		"dns", "connect", "tls", "timeout", "http-status", "not-scep", "capabilities", "ca-untrusted",
		"rejected", "pending", "bad-reply", "leaf-key", "leaf-chain", "leaf-validity", "leaf-shape",
	} {
		if cause, ok := ExternalUpstreamCause(outcome); !ok || string(cause) != "scep-upstream-"+outcome {
			t.Errorf("outcome %q has cause %q", outcome, cause)
		}
	}
	for _, outcome := range []string{"", "ok", "request", "interval", "DNS", "leaf", "scep-upstream-dns"} {
		if cause, ok := ExternalUpstreamCause(outcome); ok {
			t.Errorf("outcome %q has cause %q", outcome, cause)
		}
	}
}
