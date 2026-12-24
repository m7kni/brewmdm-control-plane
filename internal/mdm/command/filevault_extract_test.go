package command

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestExtractFileVaultSecretsBeforeRedaction(t *testing.T) {
	raw := []byte(`<plist><dict><key>SecurityInfo</key><dict><key>FDE_PersonalRecoveryKeyCMS</key><data>YWJj</data><key>FDE_PersonalRecoveryKeyDeviceKey</key><string>serial</string><key>FDE_Enabled</key><true/><key>FDE_HasPersonalRecoveryKey</key><true/></dict></dict></plist>`)
	redacted, secret := RedactAndExtractFileVaultResult(raw, "SecurityInfo")
	if !secret.CMSPresent || !bytes.Equal(secret.CMS, []byte("abc")) || secret.DeviceKey != "serial" || !secret.FDEEnabled || !secret.HasPersonalRecoveryKey || secret.EmptyRawCMS || secret.UnexpectedSecretKey {
		t.Fatal("wrong FileVault extraction")
	}
	if bytes.Contains(redacted, []byte("abc")) || bytes.Contains(redacted, []byte("YWJj")) || bytes.Contains(redacted, []byte("FDE_PersonalRecoveryKeyCMS")) {
		t.Fatal("persisted result contains secret")
	}
	whitespaceEndTag := bytes.Replace(raw, []byte("<key>FDE_PersonalRecoveryKeyCMS</key>"), []byte("<key>FDE_PersonalRecoveryKeyCMS</key >"), 1)
	if bytes.Equal(whitespaceEndTag, raw) {
		t.Fatal("secret key closing-tag fixture was not changed")
	}
	whitespaceRedacted, whitespaceSecret := RedactAndExtractFileVaultResult(whitespaceEndTag, "SecurityInfo")
	if !whitespaceSecret.CMSPresent || !bytes.Equal(whitespaceSecret.CMS, []byte("abc")) || whitespaceSecret.EmptyRawCMS || whitespaceSecret.UnexpectedSecretKey {
		t.Fatal("whitespace in literal secret key end tag changed extraction")
	}
	if bytes.Contains(whitespaceRedacted, []byte("YWJj")) || bytes.Contains(whitespaceRedacted, []byte("FDE_PersonalRecoveryKeyCMS")) {
		t.Fatal("whitespace secret key escaped redaction")
	}
	_, unexpected := RedactAndExtractFileVaultResult(raw, "ProfileList")
	if !unexpected.UnexpectedSecretKey || unexpected.CMSPresent || len(unexpected.CMS) != 0 || unexpected.EmptyRawCMS {
		t.Fatal("foreign command extracted a secret")
	}
}

func TestExtractFileVaultSecretsDistinguishesEmptyAbsentEncodedAndMixedCMS(t *testing.T) {
	wrongPathSecret := []byte("secret")
	cases := []struct {
		name            string
		raw             []byte
		wantCMS         []byte
		wantPresent     bool
		wantEmptyRawCMS bool
		wantUnexpected  bool
		secretSpellings [][]byte
		secretPayloads  [][]byte
	}{
		{
			name:            "empty literal CMS",
			raw:             []byte(`<plist><dict><key>SecurityInfo</key><dict><key>FDE_PersonalRecoveryKeyCMS</key><data/></dict></dict></plist>`),
			wantPresent:     true,
			wantEmptyRawCMS: true,
			secretSpellings: [][]byte{[]byte("FDE_PersonalRecoveryKeyCMS")},
		},
		{
			name: "absent CMS",
			raw:  []byte(`<plist><dict><key>SecurityInfo</key><dict><key>FDE_Enabled</key><true/></dict></dict></plist>`),
		},
		{
			name:            "entity-encoded raw CMS key",
			raw:             []byte(`<plist><dict><key>SecurityInfo</key><dict><key>FDE_&#80;ersonalRecoveryKeyCMS</key><data>YWJj</data></dict></dict></plist>`),
			wantUnexpected:  true,
			secretSpellings: [][]byte{[]byte("FDE_&#80;ersonalRecoveryKeyCMS"), []byte("FDE_PersonalRecoveryKeyCMS")},
			secretPayloads:  [][]byte{[]byte("YWJj"), []byte("abc")},
		},
		{
			name:            "empty allowed path with wrong-path secret",
			raw:             []byte(`<plist><dict><key>SecurityInfo</key><dict><key>FDE_PersonalRecoveryKeyCMS</key><data/></dict><key>Other</key><dict><key>FDE_PersonalRecoveryKeyCMS</key><data>c2VjcmV0</data></dict></dict></plist>`),
			wantPresent:     true,
			wantEmptyRawCMS: true,
			wantUnexpected:  true,
			secretSpellings: [][]byte{[]byte("FDE_PersonalRecoveryKeyCMS")},
			secretPayloads:  [][]byte{[]byte("c2VjcmV0"), wrongPathSecret},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			redacted, secret := RedactAndExtractFileVaultResult(tc.raw, "SecurityInfo")
			if secret.CMSPresent != tc.wantPresent || secret.EmptyRawCMS != tc.wantEmptyRawCMS || secret.UnexpectedSecretKey != tc.wantUnexpected || !bytes.Equal(secret.CMS, tc.wantCMS) {
				t.Fatalf("extracted presence=%t empty_raw=%t unexpected=%t cms=%q", secret.CMSPresent, secret.EmptyRawCMS, secret.UnexpectedSecretKey, secret.CMS)
			}
			for _, spelling := range tc.secretSpellings {
				if bytes.Contains(redacted, spelling) {
					t.Fatalf("redacted result contains secret key spelling %q", spelling)
				}
			}
			for _, payload := range tc.secretPayloads {
				if bytes.Contains(redacted, payload) {
					t.Fatalf("redacted result contains secret payload %q", payload)
				}
			}
		})
	}
}

func TestExtractFileVaultSecretsRejectsArrayNestedKey(t *testing.T) {
	parsed := map[string]any{
		"SecurityInfo": []any{map[string]any{
			"FDE_PersonalRecoveryKeyCMS": []byte("nested-secret"),
		}},
	}
	secret := ExtractFileVaultSecrets(parsed, "SecurityInfo")
	if !secret.UnexpectedSecretKey || len(secret.CMS) != 0 {
		t.Fatalf("array-nested secret accepted: unexpected=%t cms_bytes=%d", secret.UnexpectedSecretKey, len(secret.CMS))
	}
}

func commandSyntheticCMS(t *testing.T, cert *x509.Certificate, plaintext []byte) []byte {
	t.Helper()
	key, iv := make([]byte, 16), make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	pad := 16 - len(plaintext)%16
	padded := append(append([]byte(nil), plaintext...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("missing RSA key")
	}
	//nolint:staticcheck // SA1019: fixture matches Apple's PKCS #1 v1.5 CMS transport.
	encryptedKey, err := rsa.EncryptPKCS1v15(rand.Reader, public, key)
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(tag byte, body []byte) []byte {
		if len(body) < 128 {
			return append([]byte{tag, byte(len(body))}, body...)
		} // #nosec G115 -- length is below 128.
		return append([]byte{tag, 0x82, byte(len(body) >> 8), byte(len(body))}, body...) // #nosec G115 -- synthetic CMS is below 64 KiB.
	}
	encoded := func(value any) []byte {
		result, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	issuerSerial := wrap(0x30, append(append([]byte{}, cert.RawIssuer...), encoded(cert.SerialNumber)...))
	transport := wrap(0x30, append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}), 0x05, 0x00))
	recipient := wrap(0x30, append(append(append(encoded(0), issuerSerial...), transport...), encoded(encryptedKey)...))
	algorithm := wrap(0x30, append(encoded(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}), encoded(iv)...))
	content := wrap(0x30, append(append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}), algorithm...), wrap(0x80, ciphertext)...))
	enveloped := wrap(0x30, append(append(encoded(0), wrap(0x31, recipient)...), content...))
	return wrap(0x30, append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}), wrap(0xa0, enveloped)...))
}
