package enrol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"
	"time"
)

func TestSyntheticACMELabRequiresFreshnessBeforeIssuance(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	ca := newSyntheticACMECA(t, now)
	order := syntheticACMEOrder{
		binding:  syntheticACMEBinding{enrolment: "synthetic-enrolment", challenge: "synthetic-challenge"},
		deadline: now.Add(time.Minute),
	}
	key, _ := syntheticACMEKey(t)
	otherKey, _ := syntheticACMEKey(t)
	freshness := sha256.Sum256([]byte(order.binding.challenge))
	proof := syntheticACMEClaims{enrolment: order.binding.enrolment, key: key, freshness: freshness[:]}

	t.Run("valid and single use", func(t *testing.T) {
		pending := order
		issued, err := ca.issue(&pending, proof, key, now)
		if err != nil {
			t.Fatalf("fresh matching claims refused: %v", err)
		}
		leaf, err := ca.trust.verify(pending.binding, issued, now)
		if err != nil {
			t.Fatalf("issued certificate and receipt refused: %v", err)
		}
		if leafKey, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || !bytes.Equal(leafKey, key) {
			t.Fatal("issued leaf does not carry the attested key")
		}
		again, err := ca.issue(&pending, proof, key, now)
		if !errors.Is(err, errSyntheticACMEFreshness) || len(again.der) != 0 || len(again.receipt) != 0 {
			t.Fatalf("consumed order returned an artefact or wrong refusal: %v", err)
		}
	})

	stale := sha256.Sum256([]byte("a-different-synthetic-challenge"))
	for _, scenario := range []struct {
		name   string
		mutate func(*syntheticACMEOrder, *syntheticACMEClaims, *ed25519.PublicKey)
		want   error
	}{
		{"missing freshness", func(_ *syntheticACMEOrder, p *syntheticACMEClaims, _ *ed25519.PublicKey) {
			p.freshness = nil
		}, errSyntheticACMEFreshness},
		{"freshness from another challenge", func(_ *syntheticACMEOrder, p *syntheticACMEClaims, _ *ed25519.PublicKey) {
			p.freshness = stale[:]
		}, errSyntheticACMEFreshness},
		{"deadline reached", func(o *syntheticACMEOrder, _ *syntheticACMEClaims, _ *ed25519.PublicKey) {
			o.deadline = now
		}, errSyntheticACMEFreshness},
		{"wrong enrolment", func(_ *syntheticACMEOrder, p *syntheticACMEClaims, _ *ed25519.PublicKey) {
			p.enrolment = "another-synthetic-enrolment"
		}, errSyntheticACMEClaims},
		{"different requested key", func(_ *syntheticACMEOrder, _ *syntheticACMEClaims, k *ed25519.PublicKey) {
			*k = otherKey
		}, errSyntheticACMEClaims},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			pending, claims, requested := order, proof, key
			scenario.mutate(&pending, &claims, &requested)
			issued, err := ca.issue(&pending, claims, requested, now)
			if !errors.Is(err, scenario.want) || len(issued.der) != 0 || len(issued.receipt) != 0 {
				t.Fatalf("refused issuance returned an artefact or wrong refusal: %v", err)
			}
		})
	}
}

func TestSyntheticACMELabRequiresReceiptForExactIssuance(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	ca, foreign := newSyntheticACMECA(t, now), newSyntheticACMECA(t, now)
	key, _ := syntheticACMEKey(t)
	bind := syntheticACMEBinding{enrolment: "synthetic-enrolment", challenge: "synthetic-challenge"}
	issue := func(t *testing.T, binding syntheticACMEBinding) syntheticACMEIssuance {
		t.Helper()
		freshness := sha256.Sum256([]byte(binding.challenge))
		pending := syntheticACMEOrder{binding: binding, deadline: now.Add(time.Minute)}
		claims := syntheticACMEClaims{enrolment: binding.enrolment, key: key, freshness: freshness[:]}
		issued, err := ca.issue(&pending, claims, key, now)
		if err != nil {
			t.Fatalf("fixture issuance refused: %v", err)
		}
		return issued
	}
	issued := issue(t, bind)
	if _, err := ca.trust.verify(bind, issued, now); err != nil {
		t.Fatalf("exact issuance refused: %v", err)
	}

	otherOrder := bind
	otherOrder.challenge = "another-synthetic-challenge"
	otherEnrolment := bind
	otherEnrolment.enrolment = "another-synthetic-enrolment"
	otherLeaf := issue(t, otherOrder).der // Same CA and key, but not the certificate on the receipt.
	tampered := bytes.Clone(issued.receipt)
	tampered[0] ^= 1
	for _, scenario := range []struct {
		name    string
		trust   syntheticACMETrust
		binding syntheticACMEBinding
		der     []byte
		receipt []byte
		want    error
	}{
		{"missing receipt", ca.trust, bind, issued.der, nil, errSyntheticACMEReceipt},
		{"altered signature", ca.trust, bind, issued.der, tampered, errSyntheticACMEReceipt},
		{"different certificate with same key", ca.trust, bind, otherLeaf, issued.receipt, errSyntheticACMEReceipt},
		{"different challenge", ca.trust, otherOrder, issued.der, issued.receipt, errSyntheticACMEReceipt},
		{"different enrolment", ca.trust, otherEnrolment, issued.der, issued.receipt, errSyntheticACMEReceipt},
		{"foreign receipt signer", syntheticACMETrust{ca.trust.root, foreign.trust.receiptKey}, bind, issued.der, issued.receipt, errSyntheticACMEReceipt},
		{"foreign CA root", syntheticACMETrust{foreign.trust.root, ca.trust.receiptKey}, bind, issued.der, issued.receipt, errSyntheticACMECertificate},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			leaf, err := scenario.trust.verify(scenario.binding, syntheticACMEIssuance{der: scenario.der, receipt: scenario.receipt}, now)
			if !errors.Is(err, scenario.want) || leaf != nil {
				t.Fatalf("refused receipt returned a certificate or wrong refusal: %v", err)
			}
		})
	}

	// Even the positive fixture produces no usable TLS client identity.
	leaf, err := x509.ParseCertificate(issued.der)
	if err != nil {
		t.Fatalf("parse fixture leaf: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.trust.root)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("fixture leaf is a TLS client identity")
	}
}
