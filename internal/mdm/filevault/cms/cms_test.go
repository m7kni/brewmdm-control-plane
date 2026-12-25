package cms

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"
)

func TestParseAndDecryptWithAlarm(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := asn1.Marshal(struct{ Name string }{"issuer"})
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
	contentKey := make([]byte, 16)
	iv := make([]byte, 16)
	if _, err := rand.Read(contentKey); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(contentKey)
	if err != nil {
		t.Fatal(err)
	}
	pad := 16 - len(plaintext)%16
	cleartext := append(append([]byte{}, plaintext...), make([]byte, pad)...)
	for i := len(cleartext) - pad; i < len(cleartext); i++ {
		cleartext[i] = byte(pad)
	}
	ciphertext := make([]byte, len(cleartext))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, cleartext)
	//nolint:staticcheck // SA1019: synthetic fixture matches Apple's PKCS #1 v1.5 CMS transport.
	encryptedKey, err := rsa.EncryptPKCS1v15(rand.Reader, &key.PublicKey, contentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{RawIssuer: issuer, SerialNumber: big.NewInt(7)}
	for _, tc := range []struct {
		name       string
		indefinite bool
	}{
		{name: "definite DER", indefinite: false},
		{name: "indefinite BER", indefinite: true},
	} {
		fixture := buildFixture(t, issuer, big.NewInt(7), encryptedKey, iv, ciphertext, tc.indefinite)
		env, reason, panicked := ParseEnvelopeWithAlarm(fixture)
		if panicked || reason != "" {
			t.Fatalf("%s parse: reason=%q panicked=%t", tc.name, reason, panicked)
		}
		if !env.Matches(cert) {
			t.Fatalf("%s did not match recipient cert", tc.name)
		}
		got, reason, panicked := env.DecryptWithAlarm(key)
		if panicked || reason != "" || string(got) != string(plaintext) {
			t.Fatalf("%s decrypt: %q %q panicked=%t", tc.name, got, reason, panicked)
		}
	}
}

func TestMalformedAndBounded(t *testing.T) {
	for _, input := range [][]byte{nil, make([]byte, 16385), {0x30, 0x80, 0, 0}, {0x30, 0x83, 0xff, 0xff, 0xff}} {
		_, reason, _ := ParseEnvelopeWithAlarm(input)
		if reason == "" {
			t.Fatalf("accepted malformed input of length %d", len(input))
		}
	}
	for _, pad := range []byte{0, 17, 255} {
		data := make([]byte, 16)
		data[15] = pad
		if _, ok := unpad(data, 16); ok {
			t.Fatalf("accepted pad %d", pad)
		}
	}
}

func TestDecryptPanicHasSeparateInternalSignal(t *testing.T) {
	// A structurally impossible envelope exercises the recovery boundary. A
	// device cannot construct it after ParseEnvelope's checks, but future parser
	// mistakes must still raise the internal alarm while keeping one reason.
	_, reason, alarm := (Envelope{keyBytes: 16, blockBytes: 0, EncryptedContent: []byte{1}}).DecryptWithAlarm(&rsa.PrivateKey{})
	if reason != "decrypt_failed" || !alarm {
		t.Fatalf("DecryptWithAlarm panic outcome = %q, alarm=%t", reason, alarm)
	}
	_, reason, alarm = (Envelope{keyBytes: 16, blockBytes: 0, EncryptedContent: []byte{1}}).DecryptRecoveryKey(&rsa.PrivateKey{})
	if reason != "decrypt_failed" || !alarm {
		t.Fatalf("DecryptRecoveryKey panic outcome = %q, alarm=%t", reason, alarm)
	}
}

func FuzzEnvelopedData(f *testing.F) {
	f.Add([]byte{0x30, 0x80, 0, 0})
	f.Add([]byte{0x30, 0x82, 0xff, 0xff})
	f.Fuzz(func(_ *testing.T, input []byte) {
		if len(input) > 20000 {
			return
		}
		e, reason, _ := ParseEnvelopeWithAlarm(input)
		if reason == "" {
			_, _, _ = e.DecryptWithAlarm(nil)
		}
	})
}

func buildFixture(t *testing.T, issuer []byte, serial *big.Int, encryptedKey, iv, ciphertext []byte, indefinite bool) []byte {
	t.Helper()
	wrap := func(tag byte, content []byte) []byte {
		length := len(content)
		if length < 128 {
			return append([]byte{tag, byte(length)}, content...)
		}
		return append([]byte{tag, 0x82, byte(length >> 8), byte(length)}, content...) // #nosec G115 -- fixture length is bounded below 64 KiB.
	}
	encoded := func(value any) []byte {
		out, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	issuerSerial := wrap(0x30, append(append([]byte{}, issuer...), encoded(serial)...))
	keyAlg := wrap(0x30, append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}), 0x05, 0x00))
	recipient := wrap(0x30, append(append(append(encoded(0), issuerSerial...), keyAlg...), encoded(encryptedKey)...))
	contentAlg := wrap(0x30, append(encoded(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}), encoded(iv)...))
	contentInfo := wrap(0x30, append(append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}), contentAlg...), wrap(0x80, ciphertext)...))
	enveloped := wrap(0x30, append(append(encoded(0), wrap(0x31, recipient)...), contentInfo...))
	outer := wrap(0x30, append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}), wrap(0xa0, enveloped)...))
	if indefinite {
		return append(append([]byte{0x30, 0x80}, outer[4:]...), 0, 0)
	}
	return outer
}
