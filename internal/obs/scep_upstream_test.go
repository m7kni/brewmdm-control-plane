package obs

import "testing"

// Each upstream outcome has a refusal cause that is valid on the SCEP surface
// and nowhere else.
func TestSCEPUpstreamCausesAreAClosedSCEPVocabulary(t *testing.T) {
	t.Parallel()
	for _, outcome := range []string{
		"dns", "connect", "tls", "timeout", "http-status", "not-scep", "capabilities", "ca-untrusted",
		"rejected", "pending", "bad-reply", "leaf-key", "leaf-chain", "leaf-validity", "leaf-shape",
	} {
		cause := Cause("scep-upstream-" + outcome)
		if !validDeviceCause(SurfaceSCEP, cause) || validDeviceCause(SurfaceMDMAsset, cause) || validDeviceCause(SurfaceMDMServiceConfig, cause) {
			t.Errorf("cause %q is not a SCEP-only cause", cause)
		}
	}
	for _, cause := range []Cause{CauseSCEPExternalRequest, CauseSCEPExternalInterval} {
		if !validDeviceCause(SurfaceSCEP, cause) || validDeviceCause(SurfaceMDMAsset, cause) {
			t.Errorf("cause %q is not a SCEP-only cause", cause)
		}
	}
	if validDeviceCause(SurfaceSCEP, Cause("scep-upstream-unknown")) {
		t.Error("an unknown upstream cause is accepted")
	}
}
