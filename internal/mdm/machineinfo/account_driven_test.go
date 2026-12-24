package machineinfo

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestVerifyAccountDrivenSignedPlist(t *testing.T) {
	rootKey := newKey(t, "p256")
	root := issue(t, rootKey, nil, nil, 1, true, x509.ECDSAWithSHA256)
	leafKey := newKey(t, "p256")
	leaf := issue(t, leafKey, root, rootKey, 2, false, x509.ECDSAWithSHA256)
	verifier := testVerifier(t, root, func() time.Time { return fixtureTime })
	otherRoot := issue(t, newKey(t, "p256"), nil, nil, 3, true, x509.ECDSAWithSHA256)
	otherVerifier := testVerifier(t, otherRoot, func() time.Time { return fixtureTime })
	plist := func(product string) string {
		return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>LANGUAGE</key><string>en-GB</string>
<key>PRODUCT</key><string>` + product + `</string>
<key>VERSION</key><string>23A300</string>
</dict></plist>`
	}
	sign := func(body string) []byte {
		t.Helper()
		return makeCMS(t, []byte(body), leaf, leafKey, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	}
	for _, tc := range []struct {
		product string
		family  string
	}{
		{product: "Mac15,3", family: "Mac"},
		{product: "iPhone17,2", family: "iPhone"},
		{product: "iPad15,3", family: "iPad"},
	} {
		t.Run(tc.family, func(t *testing.T) {
			claims, err := verifier.VerifyAccountDriven(context.Background(), sign(plist(tc.product)))
			if err != nil {
				t.Fatal(err)
			}
			if claims.Family != tc.family || claims.SignerSHA256 != sha256.Sum256(leaf.Raw) || claims.AnchorSHA256 != sha256.Sum256(root.Raw) {
				t.Fatal("verified family or certificate binding does not match fixture")
			}
		})
	}
	body := plist("iPhone17,2")
	signed := sign(body)
	tampered := bytes.Replace(signed, []byte("iPhone17,2"), []byte("iPhone17,3"), 1)
	if bytes.Equal(tampered, signed) {
		t.Fatal("fixture CMS has no attached product")
	}
	for _, tc := range []struct {
		name     string
		verifier *Verifier
		input    []byte
		want     error
	}{
		{name: "unsigned plist", verifier: verifier, input: []byte(body)},
		{name: "wrong trust anchor", verifier: otherVerifier, input: signed, want: ErrInvalidSignature},
		{name: "changed signed product", verifier: verifier, input: tampered, want: ErrInvalidSignature},
		{name: "missing language", verifier: verifier, input: sign(strings.Replace(body, "<key>LANGUAGE</key><string>en-GB</string>", "", 1)), want: ErrInvalidDocument},
		{name: "duplicate product", verifier: verifier, input: sign(strings.Replace(body, "</dict>", "<key>PRODUCT</key><string>iPhone17,3</string></dict>", 1)), want: ErrInvalidDocument},
		{name: "ADE identifiers", verifier: verifier, input: sign(strings.Replace(body, "</dict>", "<key>SERIAL</key><string>FIXTURE</string><key>UDID</key><string>FIXTURE-DEVICE</string></dict>", 1)), want: ErrInvalidDocument},
		{name: "unsupported product", verifier: verifier, input: sign(plist("Watch7,1")), want: ErrAccountDrivenFamily},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := tc.verifier.VerifyAccountDriven(context.Background(), tc.input)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("refusal = %v, expected %v", err, tc.want)
			}
			if claims != (AccountDrivenClaims{}) {
				t.Fatal("refusal returned claims")
			}
		})
	}
}
