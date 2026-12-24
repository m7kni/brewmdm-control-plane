package machineinfo

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"math/big"
	"sort"
	"testing"
	"time"
)

var fixtureTime = time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
var fixtureXML = []byte(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>SERIAL</key><string>serialEXACT</string><key>UDID</key><string>udid-EXACT</string><key>PRODUCT</key><string>product</string><key>VERSION</key><string>build</string></dict></plist>`)
var testOIDData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
var testOIDSigned = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
var testOIDSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
var testOIDRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
var testOIDECDSA = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}

func enc(t *testing.T, v any) []byte {
	t.Helper()
	b, e := asn1.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func wrap(t *testing.T, tag int, items ...[]byte) []byte {
	t.Helper()
	return enc(t, asn1.RawValue{Class: tag >> 6, Tag: tag & 31, IsCompound: tag&32 != 0, Bytes: bytes.Join(items, nil)})
}
func sequence(t *testing.T, items ...[]byte) []byte { return wrap(t, 0x30, items...) }
func set(t *testing.T, items ...[]byte) []byte {
	sort.Slice(items, func(i, j int) bool { return bytes.Compare(items[i], items[j]) < 0 })
	return wrap(t, 0x31, items...)
}
func alg(t *testing.T, oid asn1.ObjectIdentifier) []byte { return sequence(t, enc(t, oid)) }
func attr(t *testing.T, oid asn1.ObjectIdentifier, value []byte) []byte {
	return sequence(t, enc(t, oid), set(t, value))
}
func makeCMS(t *testing.T, body []byte, leaf *x509.Certificate, key crypto.Signer, chain []*x509.Certificate, h crypto.Hash, digestOID, sigOID asn1.ObjectIdentifier, extras ...[]byte) []byte {
	t.Helper()
	hash := h.New()
	hash.Write(body)
	attrs := [][]byte{attr(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}, enc(t, testOIDData)), attr(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}, enc(t, hash.Sum(nil)))}
	attrs = append(attrs, extras...)
	signed := set(t, attrs...)
	hash.Reset()
	hash.Write(signed)
	signature, e := key.Sign(rand.Reader, hash.Sum(nil), h)
	if e != nil {
		t.Fatal(e)
	}
	signed[0] = 0xa0
	sid := sequence(t, leaf.RawIssuer, enc(t, leaf.SerialNumber))
	si := sequence(t, enc(t, 1), sid, alg(t, digestOID), signed, alg(t, sigOID), enc(t, signature))
	certs := [][]byte{leaf.Raw}
	for _, c := range chain {
		certs = append(certs, c.Raw)
	}
	sort.Slice(certs, func(i, j int) bool { return bytes.Compare(certs[i], certs[j]) < 0 })
	sd := sequence(t, enc(t, 1), set(t, alg(t, digestOID)), sequence(t, enc(t, testOIDData), wrap(t, 0xa0, enc(t, body))), wrap(t, 0xa0, certs...), set(t, si))
	return sequence(t, enc(t, testOIDSigned), wrap(t, 0xa0, sd))
}
func newKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var k crypto.Signer
	var e error
	switch kind {
	case "rsa2048":
		k, e = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa3072":
		k, e = rsa.GenerateKey(rand.Reader, 3072)
	case "rsa4096":
		k, e = rsa.GenerateKey(rand.Reader, 4096)
	case "p384":
		k, e = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "p521":
		k, e = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	default:
		k, e = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if e != nil {
		t.Fatal(e)
	}
	return k
}
func issue(t *testing.T, key crypto.Signer, parent *x509.Certificate, signer crypto.Signer, n int64, ca bool, sa x509.SignatureAlgorithm) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: "synthetic"}, NotBefore: fixtureTime.Add(-time.Hour), NotAfter: fixtureTime.Add(time.Hour), BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature, SignatureAlgorithm: sa}
	if ca {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	if parent == nil {
		parent = tmpl
		signer = key
	}
	b, e := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	if e != nil {
		t.Fatal(e)
	}
	c, e := x509.ParseCertificate(b)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func TestPublicVerifyConstructed(t *testing.T) {
	rootKey := newKey(t, "p256")
	root := issue(t, rootKey, nil, nil, 1, true, x509.ECDSAWithSHA256)
	leafKey := newKey(t, "p256")
	leaf := issue(t, leafKey, root, rootKey, 2, false, x509.ECDSAWithSHA256)
	// A private fixture constructor never changes the production pinned factory.
	v := testVerifier(t, root, func() time.Time { return fixtureTime })
	raw := makeCMS(t, fixtureXML, leaf, leafKey, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	claims, e := v.Verify(context.Background(), raw)
	if e != nil {
		t.Fatalf("public Verify rejected real signed valid claims: %v", e)
	}
	if claims.Serial() != "serialEXACT" || claims.UDID() != "udid-EXACT" {
		t.Fatal("lost exact signed identity")
	}
	if claims.Metadata().Product != "product" || claims.Metadata().OSVersionApplicability != OSVersionApplicabilityUnknown {
		t.Fatal("metadata provenance/applicability")
	}
	if claims.Evidence().CMSDigest != sha256.Sum256(raw) {
		t.Fatal("CMS evidence")
	}
	if e = v.Recheck(context.Background(), claims); e != nil {
		t.Fatal(e)
	}
}

// Context lifecycle is verifier availability, not signed input validity. A
// private fixture clock cancels after the initial guard but before the final
// guard, while the real CMS/chain/document pipeline remains valid.
func TestContextLifecycleRefusalPartition(t *testing.T) {
	v, leaf, key, _, _ := testSetup(t)
	raw := makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	claims, e := v.Verify(context.Background(), raw)
	if e != nil {
		t.Fatalf("valid claims setup: %v", e)
	}
	for _, api := range []string{"Verify", "Recheck"} {
		for _, stage := range []string{"nil", "already-canceled", "during-run"} {
			t.Run(api+"/"+stage, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				switch stage {
				case "nil":
					ctx = nil
				case "already-canceled":
					cancel()
				}
				clockCalled := false
				v.now = func() time.Time {
					clockCalled = true
					if stage == "during-run" {
						if ctx.Err() != nil {
							t.Fatal("cancellation must happen after initial guard")
						}
						cancel()
					}
					return fixtureTime
				}
				defer func() { v.now = func() time.Time { return fixtureTime } }()
				var got VerifiedClaims
				var err error
				if api == "Verify" {
					got, err = v.Verify(ctx, raw)
				} else {
					err = v.Recheck(ctx, claims)
				}
				if clockCalled != (stage == "during-run") {
					t.Fatal("wrong cancellation stage")
				}
				if stage == "during-run" && ctx.Err() != context.Canceled {
					t.Fatal("private clock did not cancel current context")
				}
				if !errors.Is(err, ErrUnavailable) {
					t.Fatalf("%s lifecycle refusal must be ErrUnavailable, got %v", api, err)
				}
				if got != (VerifiedClaims{}) {
					t.Fatal("unavailable Verify published claims")
				}
			})
		}
	}
	t.Run("normal-refusals", func(t *testing.T) {
		damaged := bytes.Clone(raw)
		damaged[len(damaged)-1] ^= 1
		if _, e := v.Verify(context.Background(), damaged); !errors.Is(e, ErrInvalidSignature) {
			t.Fatalf("normal signature classification: %v", e)
		}
		invalidXML := bytes.Replace(fixtureXML, []byte("<string>serialEXACT</string>"), []byte("<string/>"), 1)
		signedInvalid := makeCMS(t, invalidXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
		if _, e := v.Verify(context.Background(), signedInvalid); !errors.Is(e, ErrInvalidDocument) {
			t.Fatalf("normal document classification: %v", e)
		}
		if e := v.Recheck(context.Background(), VerifiedClaims{}); !errors.Is(e, ErrInvalidSignature) {
			t.Fatalf("zero claims classification: %v", e)
		}
		copiedOwner := *v
		if e := copiedOwner.Recheck(context.Background(), claims); !errors.Is(e, ErrInvalidSignature) {
			t.Fatalf("owner classification: %v", e)
		}
		badPolicy := *claims.proof
		badPolicy.policy = "other-policy"
		if e := v.Recheck(context.Background(), VerifiedClaims{proof: &badPolicy}); !errors.Is(e, ErrInvalidSignature) {
			t.Fatalf("policy classification: %v", e)
		}
		badChain := *claims.proof
		badChain.chain = [][]byte{{1}}
		if e := v.Recheck(context.Background(), VerifiedClaims{proof: &badChain}); !errors.Is(e, ErrInvalidSignature) {
			t.Fatalf("chain classification: %v", e)
		}
		var unready Verifier
		if got, e := unready.Verify(context.Background(), raw); got != (VerifiedClaims{}) || !errors.Is(e, ErrUnavailable) {
			t.Fatalf("unready Verify classification: %v", e)
		}
		if e := unready.Recheck(context.Background(), claims); !errors.Is(e, ErrUnavailable) {
			t.Fatalf("unready Recheck classification: %v", e)
		}
	})
}

// Exercise the signed CMS boundary, not an unsigned second parse. VERSION is
// deliberately a build string and must never populate OS_VERSION.
func TestSignedSetupObservationProbe(t *testing.T) {
	v, leaf, key, _, _ := testSetup(t)
	ctx := context.Background()
	bodyWith := func(fields string) []byte {
		return bytes.Replace(fixtureXML, []byte("</dict>"), []byte(fields+"</dict>"), 1)
	}
	sign := func(body []byte) []byte {
		return makeCMS(t, body, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	}
	for _, tc := range []struct {
		name, fields string
		want         SetupObservations
	}{
		{name: "absent"},
		{
			name:   "watch-pairing-data",
			fields: `<key>PAIRING_TOKEN</key><data>YWJj</data>`,
			want:   SetupObservations{WatchPairingTokenPresent: true, WatchPairingTokenDigest: sha256.Sum256([]byte("abc"))},
		},
		{
			name:   "independent-presence-and-values",
			fields: `<key>MDM_CAN_REQUEST_SOFTWARE_UPDATE</key><true/><key>SOFTWARE_UPDATE_DEVICE_ID</key><string> model exact </string><key>MANDATORY_SOFTWARE_UPDATE_REQUIRED</key><false/>`,
			want: SetupObservations{
				CanRequestSoftwareUpdate:        OptionalBool{true, true},
				SoftwareUpdateDeviceID:          OptionalString{true, " model exact "},
				MandatorySoftwareUpdateRequired: OptionalBool{true, false},
				CanRequestPSSOConfig:            OptionalBool{},
			},
		},
		{
			name:   "true-and-model",
			fields: `<key>MDM_CAN_REQUEST_SOFTWARE_UPDATE</key><true/><key>SOFTWARE_UPDATE_DEVICE_ID</key><string>modelEXACT</string><key>MANDATORY_SOFTWARE_UPDATE_REQUIRED</key><true/><key>MDM_CAN_REQUEST_PSSO_CONFIG</key><true/>`,
			want: SetupObservations{
				CanRequestSoftwareUpdate:        OptionalBool{true, true},
				SoftwareUpdateDeviceID:          OptionalString{true, "modelEXACT"},
				MandatorySoftwareUpdateRequired: OptionalBool{true, true},
				CanRequestPSSOConfig:            OptionalBool{true, true},
			},
		},
		{
			name:   "false-and-present-empty-model",
			fields: `<key>MDM_CAN_REQUEST_SOFTWARE_UPDATE</key><false/><key>SOFTWARE_UPDATE_DEVICE_ID</key><string/><key>MANDATORY_SOFTWARE_UPDATE_REQUIRED</key><false/><key>MDM_CAN_REQUEST_PSSO_CONFIG</key><false/>`,
			want: SetupObservations{
				CanRequestSoftwareUpdate:        OptionalBool{true, false},
				SoftwareUpdateDeviceID:          OptionalString{true, ""},
				MandatorySoftwareUpdateRequired: OptionalBool{true, false},
				CanRequestPSSOConfig:            OptionalBool{true, false},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := bodyWith(tc.fields)
			raw := sign(body)
			claims, err := v.Verify(ctx, raw)
			if err != nil {
				t.Fatal(err)
			}
			if got := claims.SetupObservations(); got != tc.want {
				t.Fatalf("signed observations lost: got %+v want %+v", got, tc.want)
			}
			// This exact JSON is the existing immutable provenance contract: no
			// setup keys, and no OS_VERSION inferred from VERSION or capability.
			metadataJSON, err := json.Marshal(claims.Metadata())
			if err != nil {
				t.Fatal(err)
			}
			if string(metadataJSON) != `{"Product":"product","Version":"build","OSVersion":"","OSVersionApplicability":"unknown","Source":"MachineInfo"}` {
				t.Fatalf("Metadata provenance expanded or reinterpreted: %s", metadataJSON)
			}
			observedCopy := claims.SetupObservations()
			observedCopy.CanRequestSoftwareUpdate = OptionalBool{true, !tc.want.CanRequestSoftwareUpdate.Value}
			observedCopy.SoftwareUpdateDeviceID = OptionalString{true, "caller replacement"}
			observedCopy.MandatorySoftwareUpdateRequired = OptionalBool{true, !tc.want.MandatorySoftwareUpdateRequired.Value}
			observedCopy.CanRequestPSSOConfig = OptionalBool{true, !tc.want.CanRequestPSSOConfig.Value}
			clear(raw)
			clear(body)
			if claims.SetupObservations() != tc.want {
				t.Fatal("caller mutation reached retained proof")
			}
			if err := v.Recheck(ctx, claims); err != nil {
				t.Fatal(err)
			}
			otherVerifier := *v
			if err := otherVerifier.Recheck(ctx, claims); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("different verifier accepted observations: %v", err)
			}
		})
	}
	var zero VerifiedClaims
	if zero.SetupObservations() != (SetupObservations{}) {
		t.Fatal("zero claims have observations")
	}
	if err := v.Recheck(ctx, zero); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("zero claims accepted: %v", err)
	}

	// Each setup field keeps its existing strict scalar type and duplicate-key
	// refusal even though it now survives the authenticated parse.
	for _, field := range []struct{ key, valid, wrong string }{
		{"MDM_CAN_REQUEST_SOFTWARE_UPDATE", "<true/>", "<string>true</string>"},
		{"SOFTWARE_UPDATE_DEVICE_ID", "<string>modelEXACT</string>", "<true/>"},
		{"MANDATORY_SOFTWARE_UPDATE_REQUIRED", "<false/>", "<integer>0</integer>"},
		{"MDM_CAN_REQUEST_PSSO_CONFIG", "<true/>", "<string>true</string>"},
	} {
		t.Run(field.key, func(t *testing.T) {
			prefix := "<key>" + field.key + "</key>"
			for _, fields := range []string{prefix + field.wrong, prefix + field.valid + prefix + field.valid} {
				got, err := v.Verify(ctx, sign(bodyWith(fields)))
				if !errors.Is(err, ErrInvalidDocument) || got != (VerifiedClaims{}) {
					t.Fatalf("invalid setup published claims: %v", err)
				}
			}
		})
	}
	raw := sign(bodyWith(`<key>SOFTWARE_UPDATE_DEVICE_ID</key><string>modelEXACT</string>`))
	tampered := bytes.Replace(raw, []byte("modelEXACT"), []byte("modelOTHER"), 1)
	if bytes.Equal(raw, tampered) {
		t.Fatal("tamper did not reach signed content")
	}
	if got, err := v.Verify(ctx, tampered); !errors.Is(err, ErrInvalidSignature) || got != (VerifiedClaims{}) {
		t.Fatalf("tampered observations accepted: %v", err)
	}
}

func testVerifier(t *testing.T, root *x509.Certificate, now func() time.Time) *Verifier {
	t.Helper()
	b, e := loadLimits()
	if e != nil {
		t.Fatal(e)
	}
	return &Verifier{rootDER: bytes.Clone(root.Raw), anchor: sha256.Sum256(root.Raw), limits: b, now: now}
}
