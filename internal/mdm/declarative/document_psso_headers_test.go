package declarative

import "testing"

// #1106. The Owner document read returns a stored payload unmasked, so it must
// never admit a type that can carry PlatformSSO.AdditionalHTTPHeaders.
func TestProductivityDocumentNeverAdmitsPlatformSSOTypes(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"com.apple.configuration.extensible-sso", "com.apple.extensiblesso"} {
		if admittedProductivityType(kind) {
			t.Errorf("%s is admitted to the unmasked document read", kind)
		}
	}
}
