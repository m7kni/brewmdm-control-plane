package machineinfo

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Every refusal Verify and Recheck return names the closed stage that refused,
// without changing which sentinel matches or the public message. The cause is
// one of the ADE enrolment vocabulary, never text from the document.
func TestRefusalsNameTheStageThatRefused(t *testing.T) {
	v, leaf, key, root, rk := testSetup(t)
	valid := makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	if _, err := v.Verify(context.Background(), valid); err != nil {
		t.Fatal(err)
	}
	change := func(path []int, replacement []byte) []byte {
		return rewrite(t, valid, path, func([]byte) []byte { return replacement })
	}
	otherRootKey := newKey(t, "p256")
	otherRoot := issue(t, otherRootKey, nil, nil, 9, true, x509.ECDSAWithSHA256)
	otherKey := newKey(t, "p256")
	foreignLeaf := issue(t, otherKey, otherRoot, otherRootKey, 10, false, x509.ECDSAWithSHA256)
	badDocument := []byte(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>UDID</key><string>udid-only</string></dict></plist>`)
	tampered := bytes.Clone(valid)
	tampered[len(tampered)-3] ^= 0xff // inside the signature value
	ca := issue(t, key, root, rk, 3, true, x509.ECDSAWithSHA256)
	for _, tc := range []struct {
		name  string
		input []byte
		cause obs.Cause
	}{
		{"indefinite length with no content is not CMS", []byte{0x30, 0x80, 0, 0}, obs.CauseADEEnrolMachineInfoCMSStructure},
		{"non-minimal length", []byte{0x30, 0x81, 0}, obs.CauseADEEnrolMachineInfoEncoding},
		{"trailing bytes", append(bytes.Clone(valid), 0), obs.CauseADEEnrolMachineInfoEncoding},
		{"empty sequence is not CMS", []byte{0x30, 0x00}, obs.CauseADEEnrolMachineInfoCMSStructure},
		{"outer content type", change([]int{0}, enc(t, testOIDData)), obs.CauseADEEnrolMachineInfoCMSStructure},
		{"SignedData version", change([]int{1, 0, 0}, enc(t, 3)), obs.CauseADEEnrolMachineInfoCMSStructure},
		{"SignerInfo version", change([]int{1, 0, 4, 0, 0}, enc(t, 3)), obs.CauseADEEnrolMachineInfoCMSStructure},
		{"detached content", change([]int{1, 0, 2}, sequence(t, enc(t, testOIDData))), obs.CauseADEEnrolMachineInfoCMSStructure},
		{"signer digest differs from the declared digest", change([]int{1, 0, 4, 0, 2}, alg(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2})), obs.CauseADEEnrolMachineInfoAlgorithm},
		{"signature algorithm does not match the digest", change([]int{1, 0, 4, 0, 4}, alg(t, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3})), obs.CauseADEEnrolMachineInfoAlgorithm},
		{"illegal digest parameters", change([]int{1, 0, 1}, set(t, sequence(t, enc(t, testOIDSHA256), enc(t, 1)))), obs.CauseADEEnrolMachineInfoAlgorithm},
		{"signer chains to another root", makeCMS(t, fixtureXML, foreignLeaf, otherKey, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA), obs.CauseADEEnrolMachineInfoChain},
		{"signer is a CA", makeCMS(t, fixtureXML, ca, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA), obs.CauseADEEnrolMachineInfoChain},
		{"tampered signature", tampered, obs.CauseADEEnrolMachineInfoSignature},
		{"document lacks SERIAL", makeCMS(t, badDocument, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA), obs.CauseADEEnrolMachineInfoDocument},
		{"document is not a plist", makeCMS(t, []byte("not xml"), leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA), obs.CauseADEEnrolMachineInfoDocument},
		{"body over the verifier's budget", bytes.Repeat([]byte{0x30}, v.limits.BodyBytes+1), obs.CauseADEEnrolMachineInfoBudget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), tc.input)
			if err == nil {
				t.Fatal("refusal expected")
			}
			if !errors.Is(err, ErrInvalidDocument) && !errors.Is(err, ErrUnsupported) && !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("a public sentinel no longer matches: %v", err)
			}
			if err.Error() != "MachineInfo refused" {
				t.Fatalf("public message changed: %q", err)
			}
			if cause, ok := RefusalCause(err); !ok || cause != tc.cause {
				t.Fatalf("cause %q (named=%t), want %q", cause, ok, tc.cause)
			}
		})
	}

	t.Run("unavailable verifier or context", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		for name, err := range map[string]error{
			"zero verifier":     func() error { _, e := (&Verifier{}).Verify(context.Background(), valid); return e }(),
			"cancelled context": func() error { _, e := v.Verify(cancelled, valid); return e }(),
		} {
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("%s: %v", name, err)
			}
			if cause, ok := RefusalCause(err); !ok || cause != obs.CauseADEEnrolMachineInfoUnavailable {
				t.Fatalf("%s: cause %q (named=%t)", name, cause, ok)
			}
		}
	})

	t.Run("recheck", func(t *testing.T) {
		claims, err := v.Verify(context.Background(), valid)
		if err != nil {
			t.Fatal(err)
		}
		// Claims that this verifier did not issue are a proof failure.
		other, _, _, _, _ := testSetup(t)
		if err = other.Recheck(context.Background(), claims); err == nil {
			t.Fatal("foreign claims rechecked")
		} else if cause, ok := RefusalCause(err); !ok || cause != obs.CauseADEEnrolMachineInfoClaimsProof {
			t.Fatalf("foreign claims cause %q (named=%t)", cause, ok)
		}
		if err = v.Recheck(context.Background(), VerifiedClaims{}); err == nil {
			t.Fatal("zero claims rechecked")
		} else if cause, ok := RefusalCause(err); !ok || cause != obs.CauseADEEnrolMachineInfoClaimsProof {
			t.Fatalf("zero claims cause %q (named=%t)", cause, ok)
		}
		// The chain expiring after the original check is a chain refusal.
		expired := *v
		expired.now = func() time.Time { return fixtureTime.AddDate(100, 0, 0) }
		claims2, err := v.Verify(context.Background(), valid)
		if err != nil {
			t.Fatal(err)
		}
		claims2.proof.owner = &expired
		if err = expired.Recheck(context.Background(), claims2); err == nil {
			t.Fatal("expired chain rechecked")
		} else if cause, ok := RefusalCause(err); !ok || cause != obs.CauseADEEnrolMachineInfoChain {
			t.Fatalf("expired chain cause %q (named=%t): %v", cause, ok, err)
		}
	})
}

// Every cause the verifier can return is a member of the closed vocabulary, and
// an undeclared cause is never admitted.
func TestVerifierCausesAreInsideTheVocabulary(t *testing.T) {
	for _, err := range []error{errBudget(), refusedAs(obs.CauseADEEnrolMachineInfoEncoding, ErrInvalidDocument), refusedAs(obs.CauseADEEnrolMachineInfoChain, ErrUnavailable)} {
		if _, ok := RefusalCause(err); !ok {
			t.Fatalf("%v carries a cause outside the vocabulary", err)
		}
	}
	if cause, ok := RefusalCause(refusedAs(obs.Cause("verify.go:99"), ErrInvalidDocument)); ok {
		t.Fatalf("a file:line value was admitted as %q", cause)
	}
	// A stage never overwrites a more specific inner cause, and an unavailable
	// verifier is never reported as a verdict on the document.
	if cause, _ := RefusalCause(refusedAs(obs.CauseADEEnrolMachineInfoCMSStructure, errBudget())); cause != obs.CauseADEEnrolMachineInfoBudget {
		t.Fatalf("inner budget cause overwritten by %q", cause)
	}
	if cause, _ := RefusalCause(refusedAs(obs.CauseADEEnrolMachineInfoChain, ErrUnavailable)); cause != obs.CauseADEEnrolMachineInfoUnavailable {
		t.Fatalf("unavailable reported as %q", cause)
	}
}

// A SignerInfo without signed attributes (RFC 5652 5.3, five elements) names
// the refusing stage exactly as the six-element form does.
func TestUnattributedSignerRefusalsNameTheStage(t *testing.T) {
	v, leaf, key, _, _ := testSetup(t)
	good := makeUnattributedCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, nil)
	if _, err := v.Verify(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	change := func(path []int, replacement []byte) []byte {
		return rewrite(t, good, path, func([]byte) []byte { return replacement })
	}
	other := bytes.Replace(fixtureXML, []byte("serialEXACT"), []byte("serialOTHER"), 1)
	mismatch := makeUnattributedCMS(t, other, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, nil)
	mismatch = bytes.Replace(mismatch, other, fixtureXML, 1)
	unsigned := wrap(t, 0xa1, attr(t, asn1.ObjectIdentifier{1, 2, 3, 4}, enc(t, "x")))
	for _, tc := range []struct {
		name  string
		input []byte
		cause obs.Cause
	}{
		{"SignerInfo version", change([]int{1, 0, 4, 0, 0}, enc(t, 3)), obs.CauseADEEnrolMachineInfoCMSStructure},
		{"unsigned attributes", makeUnattributedCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, unsigned), obs.CauseADEEnrolMachineInfoCMSStructure},
		{"signer digest differs from the declared digest", change([]int{1, 0, 4, 0, 2}, alg(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2})), obs.CauseADEEnrolMachineInfoAlgorithm},
		{"signature algorithm does not match the digest", change([]int{1, 0, 4, 0, 3}, alg(t, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3})), obs.CauseADEEnrolMachineInfoAlgorithm},
		{"signature over other content", mismatch, obs.CauseADEEnrolMachineInfoSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), tc.input)
			if err == nil {
				t.Fatal("refusal expected")
			}
			if err.Error() != "MachineInfo refused" {
				t.Fatalf("public message changed: %q", err)
			}
			if cause, ok := RefusalCause(err); !ok || cause != tc.cause {
				t.Fatalf("cause %q (named=%t), want %q", cause, ok, tc.cause)
			}
		})
	}
}
