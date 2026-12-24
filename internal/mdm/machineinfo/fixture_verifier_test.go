//go:build brewmdm_ade_fixture

package machineinfo

import (
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/tools/adefixture"
)

func fixtureSet(t *testing.T) *adefixture.Set {
	t.Helper()
	var limits budgets
	if err := json.Unmarshal(limitsJSON, &limits); err != nil {
		t.Fatal(err)
	}
	set, err := adefixture.Generate(time.Now(), limits.PlistBytes)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func fixtureFile(t *testing.T, set *adefixture.Set, name string) []byte {
	t.Helper()
	b, ok := set.File(name)
	if !ok {
		t.Fatalf("fixture %s not generated", name)
	}
	return b
}

// The seam trusts only the synthetic root it is given; the production pin
// refuses every generated document, and each generated refusal names the
// stage it was built to break.
func TestFixtureVerifierTrustsOnlyTheSyntheticRoot(t *testing.T) {
	t.Setenv(FixtureClockVariable, "")
	set := fixtureSet(t)
	ctx := t.Context()
	if _, err := NewFixtureVerifier(publicRoot); err == nil {
		t.Fatal("fixture verifier accepted Apple's pinned root")
	}
	v, err := NewFixtureVerifier(set.RootPEM)
	if err != nil {
		t.Fatal(err)
	}
	if v.PolicyID() != policyID {
		t.Fatalf("fixture verifier policy %q, want %q so the ADE bridge accepts it", v.PolicyID(), policyID)
	}
	valid := fixtureFile(t, set, "valid.cms")
	claims, err := v.Verify(ctx, valid)
	if err != nil {
		t.Fatalf("fixture verifier refused the synthetic positive: %v", err)
	}
	if claims.Serial() != adefixture.Serial || claims.UDID() != adefixture.UDID || claims.Metadata().Product != adefixture.Product {
		t.Fatalf("claims %q %q %q", claims.Serial(), claims.UDID(), claims.Metadata().Product)
	}
	if claims.Evidence().AnchorDigest == productionAnchor(t) {
		t.Fatal("synthetic claims carry the production anchor")
	}
	production, err := NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := production.Verify(ctx, valid); !hasCause(err, obs.CauseADEEnrolMachineInfoChain) {
		t.Fatalf("production pin did not refuse the synthetic positive at the chain: %v", err)
	}
	if err := production.Recheck(ctx, claims); err == nil {
		t.Fatal("production verifier rechecked fixture claims")
	}
	other, err := NewFixtureVerifier(set.RootPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Recheck(ctx, claims); err == nil {
		t.Fatal("a second fixture verifier rechecked claims it did not verify")
	}
	for name, cause := range map[string]obs.Cause{
		"refusal-signer-shape.cms": obs.CauseADEEnrolMachineInfoCMSStructure,
		"refusal-algorithm.cms":    obs.CauseADEEnrolMachineInfoAlgorithm,
		"refusal-chain.cms":        obs.CauseADEEnrolMachineInfoChain,
		"refusal-signature.cms":    obs.CauseADEEnrolMachineInfoSignature,
		"refusal-plist.cms":        obs.CauseADEEnrolMachineInfoDocument,
		"refusal-budget.cms":       obs.CauseADEEnrolMachineInfoBudget,
	} {
		if _, err := v.Verify(ctx, fixtureFile(t, set, name)); !hasCause(err, cause) {
			t.Errorf("%s: got %v, want cause %s", name, err, cause)
		}
	}
	leaf, err := x509.ParseCertificate(fixtureFile(t, set, "refusal-valid-leaf.der"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(FixtureClockVariable, leaf.NotAfter.Add(time.Second).Format(time.RFC3339))
	if err := v.Recheck(ctx, claims); !hasCause(err, obs.CauseADEEnrolMachineInfoChain) {
		t.Fatalf("recheck after the leaf expired: %v", err)
	}
	t.Setenv(FixtureClockVariable, "")
	if err := v.Recheck(ctx, claims); err != nil {
		t.Fatalf("recheck on the real clock: %v", err)
	}
	short, shortLeaf, err := set.Short(time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(ctx, short); err != nil {
		t.Fatalf("short-lived positive refused: %v", err)
	}
	if c, err := x509.ParseCertificate(shortLeaf); err != nil || c.NotAfter.After(time.Now().Add(time.Minute)) {
		t.Fatalf("short leaf validity %v", err)
	}
}

func productionAnchor(t *testing.T) [32]byte {
	t.Helper()
	v, err := NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	return v.anchor
}

func hasCause(err error, want obs.Cause) bool {
	got, ok := obs.CauseOf(err)
	return err != nil && ok && got == want
}
