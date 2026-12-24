package adefixture

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"testing"
	"time"

	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// The generator's own contract, checked without the fixture verifier: every
// named file exists, the positive document is a real attached signature by a
// leaf under RootPEM over the claims plist, and each fault changes only what
// it names. The tagged machineinfo test checks the verifier's verdicts.
func TestGenerateSignsTheClaimsUnderTheSyntheticRoot(t *testing.T) {
	now := time.Now()
	set, err := Generate(now, 64)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"refusal-algorithm.cms", "refusal-budget.cms", "refusal-chain.cms", "refusal-plist.cms", "refusal-signature.cms", "refusal-signer-shape.cms", "refusal-valid-leaf.der", "valid.cms"}
	if got := set.Names(); !slices.Equal(got, want) {
		t.Fatalf("files %v, want %v", got, want)
	}
	block, _ := pem.Decode(set.RootPEM)
	if block == nil {
		t.Fatal("root PEM")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !root.IsCA {
		t.Fatalf("root %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	file := func(name string) []byte {
		b, ok := set.File(name)
		if !ok {
			t.Fatalf("%s missing", name)
		}
		return b
	}
	valid, err := pkcs7.Parse(file("valid.cms"))
	if err != nil {
		t.Fatal(err)
	}
	if err = valid.VerifyWithChainAtTime(roots, now); err != nil {
		t.Fatalf("positive document does not verify under the synthetic root: %v", err)
	}
	var claims struct {
		Serial  string `plist:"SERIAL"`
		UDID    string `plist:"UDID"`
		Product string `plist:"PRODUCT"`
	}
	if err = plist.Unmarshal(valid.Content, &claims); err != nil || claims.Serial != Serial || claims.UDID != UDID || claims.Product != Product {
		t.Fatalf("claims %+v %v", claims, err)
	}
	leaf, err := x509.ParseCertificate(file("refusal-valid-leaf.der"))
	if err != nil || leaf.Subject.CommonName != LeafName || !bytes.Equal(valid.Certificates[0].Raw, leaf.Raw) {
		t.Fatalf("positive leaf %v", err)
	}
	if chain, err := pkcs7.Parse(file("refusal-chain.cms")); err != nil || chain.VerifyWithChainAtTime(roots, now) == nil {
		t.Fatalf("chain refusal verifies under the synthetic root: %v", err)
	}
	if signature, err := pkcs7.Parse(file("refusal-signature.cms")); err != nil || signature.VerifyWithChainAtTime(roots, now) == nil {
		t.Fatalf("signature refusal verifies: %v", err)
	}
	if budget, err := pkcs7.Parse(file("refusal-budget.cms")); err != nil || len(budget.Content) != 65 {
		t.Fatalf("budget refusal content is not one byte over the budget: %v", err)
	}
	if doc, err := pkcs7.Parse(file("refusal-plist.cms")); err != nil || string(doc.Content) != PlistBody {
		t.Fatalf("plist refusal content: %v", err)
	}
	for _, name := range []string{"refusal-algorithm.cms", "refusal-signer-shape.cms"} {
		if bytes.Equal(file(name), file("valid.cms")) || len(file(name)) == 0 {
			t.Fatalf("%s is not a distinct document", name)
		}
	}
	short, shortLeaf, err := set.Short(now, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := pkcs7.Parse(short)
	if err != nil || doc.VerifyWithChainAtTime(roots, now) != nil {
		t.Fatalf("short document: %v", err)
	}
	if c, err := x509.ParseCertificate(shortLeaf); err != nil || c.NotAfter.After(now.Add(5*time.Second)) || doc.VerifyWithChainAtTime(roots, now.Add(10*time.Second)) == nil {
		t.Fatalf("short leaf outlives its lifetime: %v", err)
	}
	if _, err := Generate(now, 0); err == nil {
		t.Fatal("zero plist budget accepted")
	}
}
