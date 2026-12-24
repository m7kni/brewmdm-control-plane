package ade

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"testing"
	"time"
)

func cmsFixtureWrap(tag byte, raw []byte) []byte {
	out := []byte{tag}
	n := len(raw)
	if n < 128 {
		out = append(out, byte(n))
	} else if n <= 255 {
		out = append(out, 0x81, byte(n))
	} else if n <= 65535 {
		out = append(out, 0x82, byte((n>>8)&255), byte(n&255))
	} else {
		out = append(out, 0x83, byte((n>>16)&255), byte((n>>8)&255), byte(n&255))
	}
	return append(out, raw...)
}
func cmsFixtureJoin(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
func cmsFixtureOID(t testing.TB, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	raw, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type cmsFixtureOptions struct {
	issuer, iv, ciphertext, encryptedKey []byte
	algorithm                            asn1.ObjectIdentifier
	contentTag                           byte
	recipients                           int
}

func constructedOnboardingCMS(t testing.TB, cert *x509.Certificate, plain []byte, o cmsFixtureOptions) []byte {
	t.Helper()
	cek := make([]byte, 16)
	if _, err := rand.Read(cek); err != nil {
		t.Fatal(err)
	}
	defer clear(cek)
	iv := bytes.Repeat([]byte{7}, 16)
	if o.iv != nil {
		iv = o.iv
	}
	ciphertext := o.ciphertext
	if ciphertext == nil {
		padding := 16 - len(plain)%16
		padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(padding)}, padding)...)
		defer clear(padded)
		block, err := aes.NewCipher(cek)
		if err != nil {
			t.Fatal(err)
		}
		ciphertext = make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	}
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("RSA fixture required")
	}
	//nolint:staticcheck // SA1019: constructed fixture for the frozen ADE RSA-v1.5 CMS profile.
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, public, cek)
	if err != nil {
		t.Fatal(err)
	}
	if o.encryptedKey != nil {
		encrypted = o.encryptedKey
	}
	issuer := cert.RawIssuer
	if o.issuer != nil {
		issuer = o.issuer
	}
	serial, err := asn1.Marshal(cert.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	zero := []byte{2, 1, 0}
	transport := cmsFixtureWrap(0x30, cmsFixtureJoin(cmsFixtureOID(t, cmsRSAOID), []byte{5, 0}))
	recipient := cmsFixtureWrap(0x30, cmsFixtureJoin(zero, cmsFixtureWrap(0x30, cmsFixtureJoin(issuer, serial)), transport, cmsFixtureWrap(4, encrypted)))
	recipients := recipient
	if o.recipients == 2 {
		recipients = append(append([]byte(nil), recipient...), recipient...)
	}
	algorithm := o.algorithm
	if algorithm == nil {
		algorithm = cmsAES128OID
	}
	alg := cmsFixtureWrap(0x30, cmsFixtureJoin(cmsFixtureOID(t, algorithm), cmsFixtureWrap(4, iv)))
	tag := byte(0x80)
	if o.contentTag != 0 {
		tag = o.contentTag
	}
	content := cmsFixtureWrap(0x30, cmsFixtureJoin(cmsFixtureOID(t, cmsDataOID), alg, cmsFixtureWrap(tag, ciphertext)))
	envelope := cmsFixtureWrap(0x30, cmsFixtureJoin(zero, cmsFixtureWrap(0x31, recipients), content))
	return cmsFixtureWrap(0x30, cmsFixtureJoin(cmsFixtureOID(t, cmsEnvelopedOID), cmsFixtureWrap(0xa0, envelope)))
}
func cmsSyntheticKey(t testing.TB) (onboardingKeyPayload, *rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	p, err := generateOnboardingKey("01000000-0000-4000-8000-000000000001", "02000000-0000-4000-8000-000000000001", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(p) // #nosec G117 -- synthetic key payload stays in memory for custody authentication; no export or logging.
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	opened, key, cert, err := authenticateOnboardingKey(raw, p.InstanceID, p.KeyID)
	clear(opened.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return p, key, cert
}
func TestADECMSClosedProfile(t *testing.T) {
	t.Parallel()
	p, key, cert := cmsSyntheticKey(t)
	defer clear(p.PrivateKey)
	token := constructedADEToken(t, time.Now().UTC().Add(time.Hour))
	defer clear(token)
	valid := constructedOnboardingCMS(t, cert, token, cmsFixtureOptions{})
	defer clear(valid)
	plain, err := decryptADEUpload(valid, key, cert)
	if err != nil || !bytes.Equal(plain, token) {
		t.Fatal("real CMS valid token refused")
	}
	clear(plain)
	limits, _ := OnboardingLimitsV1()
	deep := cmsFixtureWrap(0x30, []byte{5, 0})
	for n := 0; n < limits.CMSDepth+2; n++ {
		deep = cmsFixtureWrap(0x30, deep)
	}
	cases := map[string][]byte{
		"empty": nil, "trailing": append(append([]byte(nil), valid...), 0), "BER": {0x30, 0x80, 0, 0},
		"CBC-empty":                   constructedOnboardingCMS(t, cert, nil, cmsFixtureOptions{ciphertext: []byte{}}),
		"CBC-nonaligned":              constructedOnboardingCMS(t, cert, nil, cmsFixtureOptions{ciphertext: []byte{1}}),
		"IV-short":                    constructedOnboardingCMS(t, cert, nil, cmsFixtureOptions{iv: []byte{1}, ciphertext: make([]byte, 16)}),
		"constructed-content":         constructedOnboardingCMS(t, cert, nil, cmsFixtureOptions{contentTag: 0xa0, ciphertext: make([]byte, 16)}),
		"multiple-recipients":         constructedOnboardingCMS(t, cert, token, cmsFixtureOptions{recipients: 2}),
		"AES192":                      constructedOnboardingCMS(t, cert, token, cmsFixtureOptions{algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}}),
		"invalid-RSA":                 constructedOnboardingCMS(t, cert, token, cmsFixtureOptions{encryptedKey: make([]byte, key.Size())}),
		"valid-RSA-invalid-plaintext": constructedOnboardingCMS(t, cert, []byte("not a token"), cmsFixtureOptions{}),
		"deep-leaf":                   constructedOnboardingCMS(t, cert, token, cmsFixtureOptions{issuer: deep}),
		"oversize":                    make([]byte, limits.CMSBytes+1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			plain, err := decryptADEUpload(raw, key, cert)
			defer clear(plain)
			//nolint:errorlint // Require the exact sentinel, not a wrapped stage-specific error.
			if err != ErrOnboardingUploadInvalid || plain != nil {
				t.Fatal("malformed CMS escaped fixed failure boundary")
			}
		})
	}
	// Make recipient match the adversarial Name: refusal must observe the depth
	// bound, not merely issuer inequality. No private operation is reached.
	altered := *cert
	altered.RawIssuer = deep
	//nolint:errorlint // Fixed parser failure sentinel must not carry stage details.
	if _, err := parseADECMSEnvelope(cases["deep-leaf"], &altered, key); err != ErrOnboardingUploadInvalid {
		t.Fatal("deep matching issuer leaf admitted")
	}
}
func TestADECMSPaddingDefects(t *testing.T) {
	t.Parallel()
	for _, padding := range []int{0, 17, 32, 255} {
		t.Run(string(rune('a'+padding)), func(t *testing.T) { // #nosec G115 -- padding comes from the fixed bounded 0/17/32/255 table.
			raw := bytes.Repeat([]byte{byte(padding)}, 16) // #nosec G115 -- table values are all within one byte.
			if plain, ok := unpadADEContent(raw); ok || plain != nil {
				t.Fatal("padding defect accepted")
			}
		})
	}
	raw := bytes.Repeat([]byte{2}, 16)
	raw[14] = 3
	if _, ok := unpadADEContent(raw); ok {
		t.Fatal("inconsistent padding accepted")
	}
	for _, size := range []int{0, 1, 15, 17} {
		if _, ok := unpadADEContent(make([]byte, size)); ok {
			t.Fatal("truncated padding accepted")
		}
	}
	raw = bytes.Repeat([]byte{16}, 16)
	if plain, ok := unpadADEContent(raw); !ok || len(plain) != 0 {
		t.Fatal("valid full-block padding refused")
	}
}
func FuzzADECMSGrammar(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x80, 0, 0})
	f.Add([]byte{0x30, 0})
	p, key, cert := cmsSyntheticKey(f)
	defer clear(p.PrivateKey)
	f.Fuzz(func(t *testing.T, raw []byte) {
		plain, err := decryptADEUpload(raw, key, cert)
		defer clear(plain)
		//nolint:errorlint // Every rejection must be the exact fixed sentinel.
		if err != nil && err != ErrOnboardingUploadInvalid {
			t.Fatal("nonuniform failure")
		}
	})
}
