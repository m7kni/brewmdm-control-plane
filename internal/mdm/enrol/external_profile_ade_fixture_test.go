//go:build brewmdm_ade_fixture

package enrol

import "testing"

// With an external issuer active, a profile delivered by Automated Device
// Enrolment carries the external shape. TestADEIssuerFixtureDeliveredCMS is the
// same request with no issuer active, which stays on the built-in CA.
func TestADEIssuerFixtureCarriesTheExternalShape(t *testing.T) {
	f := newIssuerFixture(t)
	issuer := seedActiveIssuer(t, &identityFixture{h: f.h, ctx: f.ctx})
	bindActiveIssuer(t, issuer)
	profile, _, err := f.issuer.Issue(f.ctx, f.claims(t, "valid.cms"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(profile.Payload)
	defer clear(profile.Signed)
	token := requireExternalShape(t, signedContent(t, profile.Signed))
	requireExternalReservation(f.ctx, t, f.pool, token, issuer)
}
