// Package cms decodes only the CMS EnvelopedData shape used for FileVault PRK escrow.
// Device bytes are bounded and normalised before encoding/asn1 sees them.
package cms

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" // #nosec G502 -- Apple's pre-M3 CMS allow-list includes 3DES-CBC.
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
)

const maxCMSBytes = 16384
const maxNesting = 32
const maxElements = 1024

var (
	envelopedOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	dataOID      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	rsaOID       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	tripleDESOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	aes128OID    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	aes192OID    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	aes256OID    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

type Envelope struct {
	Issuer           []byte
	Serial           *big.Int
	EncryptedKey     []byte
	IV               []byte
	EncryptedContent []byte
	contentOID       asn1.ObjectIdentifier
	keyBytes         int
	blockBytes       int
}

// ParseEnvelope returns a neutral reason code. It never invokes RSA, even for
// unsupported algorithms or recipients, and rejects all trailing ASN.1 data.
func ParseEnvelope(input []byte) (out Envelope, reason string) {
	out, reason, _ = ParseEnvelopeWithAlarm(input)
	return out, reason
}

// ParseEnvelopeWithAlarm preserves an internal panic signal for ingestion.
func ParseEnvelopeWithAlarm(input []byte) (out Envelope, reason string, panicked bool) {
	defer func() {
		if recover() != nil {
			out = Envelope{}
			reason = "decrypt_failed"
			panicked = true
		}
	}()
	out, reason = parseEnvelope(input)
	return out, reason, false
}

func parseEnvelope(input []byte) (out Envelope, reason string) {
	if len(input) == 0 || len(input) > maxCMSBytes {
		return Envelope{}, "oversize"
	}
	der, err := normalizeBER(input)
	if err != nil {
		return Envelope{}, "malformed_cms"
	}
	outer, err := one(der)
	if err != nil || outer.Tag != 16 || outer.Class != 0 || !outer.IsCompound {
		return Envelope{}, "malformed_cms"
	}
	parts, err := children(outer.Bytes)
	if err != nil || len(parts) != 2 {
		return Envelope{}, "malformed_cms"
	}
	var oid asn1.ObjectIdentifier
	if _, err = asn1.Unmarshal(parts[0].FullBytes, &oid); err != nil || !oid.Equal(envelopedOID) {
		return Envelope{}, "malformed_cms"
	}
	if parts[1].Class != 2 || parts[1].Tag != 0 || !parts[1].IsCompound {
		return Envelope{}, "malformed_cms"
	}
	enveloped, err := one(parts[1].Bytes)
	if err != nil || enveloped.Tag != 16 {
		return Envelope{}, "malformed_cms"
	}
	parts, err = children(enveloped.Bytes)
	if err != nil || len(parts) != 3 {
		return Envelope{}, "malformed_cms"
	}
	var version int
	if _, err = asn1.Unmarshal(parts[0].FullBytes, &version); err != nil || version != 0 {
		return Envelope{}, "malformed_cms"
	}
	if parts[1].Tag != 17 || parts[1].Class != 0 {
		return Envelope{}, "malformed_cms"
	}
	recipients, err := children(parts[1].Bytes)
	if err != nil || len(recipients) != 1 || recipients[0].Tag != 16 {
		return Envelope{}, "malformed_cms"
	}
	recipient, err := children(recipients[0].Bytes)
	if err != nil || len(recipient) != 4 {
		return Envelope{}, "malformed_cms"
	}
	if _, err = asn1.Unmarshal(recipient[0].FullBytes, &version); err != nil || version != 0 {
		return Envelope{}, "malformed_cms"
	}
	if recipient[1].Class != 0 || recipient[1].Tag != 16 {
		return Envelope{}, "malformed_cms"
	} // SKI is forbidden.
	issuerSerial, err := children(recipient[1].Bytes)
	if err != nil || len(issuerSerial) != 2 {
		return Envelope{}, "malformed_cms"
	}
	var serial *big.Int
	if _, err = asn1.Unmarshal(issuerSerial[1].FullBytes, &serial); err != nil || serial == nil || serial.Sign() <= 0 {
		return Envelope{}, "malformed_cms"
	}
	transport, err := algorithm(recipient[2])
	if err != nil {
		return Envelope{}, "malformed_cms"
	}
	if !transport.oid.Equal(rsaOID) {
		return Envelope{}, "algorithm_refused"
	}
	if transport.params.Class != 0 || transport.params.Tag != 5 || len(transport.params.Bytes) != 0 {
		return Envelope{}, "malformed_cms"
	}
	if recipient[3].Tag != 4 || recipient[3].Class != 0 || len(recipient[3].Bytes) == 0 {
		return Envelope{}, "malformed_cms"
	}
	if parts[2].Tag != 16 || parts[2].Class != 0 {
		return Envelope{}, "malformed_cms"
	}
	content, err := children(parts[2].Bytes)
	if err != nil || len(content) != 3 {
		return Envelope{}, "malformed_cms"
	}
	if _, err = asn1.Unmarshal(content[0].FullBytes, &oid); err != nil || !oid.Equal(dataOID) {
		return Envelope{}, "malformed_cms"
	}
	encAlg, err := algorithm(content[1])
	if err != nil {
		return Envelope{}, "malformed_cms"
	}
	var keyBytes, blockBytes int
	switch {
	case encAlg.oid.Equal(tripleDESOID):
		keyBytes, blockBytes = 24, 8
	case encAlg.oid.Equal(aes128OID):
		keyBytes, blockBytes = 16, 16
	case encAlg.oid.Equal(aes192OID):
		keyBytes, blockBytes = 24, 16
	case encAlg.oid.Equal(aes256OID):
		keyBytes, blockBytes = 32, 16
	default:
		return Envelope{}, "algorithm_refused"
	}
	var iv []byte
	if _, err = asn1.Unmarshal(encAlg.params.FullBytes, &iv); err != nil || len(iv) != blockBytes {
		return Envelope{}, "malformed_cms"
	}
	if content[2].Class != 2 || content[2].Tag != 0 || content[2].IsCompound || len(content[2].Bytes) == 0 || len(content[2].Bytes)%blockBytes != 0 {
		return Envelope{}, "malformed_cms"
	}
	return Envelope{Issuer: append([]byte(nil), issuerSerial[0].FullBytes...), Serial: serial,
		EncryptedKey: append([]byte(nil), recipient[3].Bytes...), IV: iv,
		EncryptedContent: append([]byte(nil), content[2].Bytes...), contentOID: encAlg.oid,
		keyBytes: keyBytes, blockBytes: blockBytes}, ""
}

func (e Envelope) Matches(cert x509.Certificate) bool {
	return e.Serial != nil && cert.SerialNumber != nil && e.Serial.Cmp(cert.SerialNumber) == 0 && bytes.Equal(e.Issuer, cert.RawIssuer)
}

// Decrypt uses implicit PKCS#1 v1.5 rejection; callers must never distinguish
// wrong padding, wrong session key, or wrong plaintext shape to the device.
func (e Envelope) Decrypt(key *rsa.PrivateKey) (out []byte, reason string) {
	out, reason, _ = e.DecryptWithAlarm(key)
	return out, reason
}

// DecryptWithAlarm maps a parser or decrypt panic to the uniform device result
// while letting ingestion write the separate internal decrypt_panic alarm.
func (e Envelope) DecryptWithAlarm(key *rsa.PrivateKey) (out []byte, reason string, panicked bool) {
	defer func() {
		if recover() != nil {
			out = nil
			reason = "decrypt_failed"
			panicked = true
		}
	}()
	out, reason = e.decrypt(key)
	return out, reason, false
}

// DecryptRecoveryKey keeps key transport, CBC unpadding and the recovery key's
// plaintext shape under one panic boundary. The caller audits panicked=true
// separately; every device-visible outcome is decrypt_failed.
func (e Envelope) DecryptRecoveryKey(key *rsa.PrivateKey) (out []byte, reason string, panicked bool) {
	defer func() {
		if recover() != nil {
			clear(out)
			out = nil
			reason = "decrypt_failed"
			panicked = true
		}
	}()
	plain, reason := e.decrypt(key)
	if reason != "" {
		return nil, reason, false
	}
	defer clear(plain)
	prk, ok := parseRecoveryKey(plain)
	if !ok {
		return nil, "decrypt_failed", false
	}
	return prk, "", false
}

func (e Envelope) decrypt(key *rsa.PrivateKey) (out []byte, reason string) {
	if key == nil || e.keyBytes < 16 || len(e.EncryptedContent) == 0 || len(e.EncryptedContent)%e.blockBytes != 0 {
		return nil, "decrypt_failed"
	}
	session := make([]byte, e.keyBytes)
	defer clear(session)
	if _, err := rand.Read(session); err != nil {
		return nil, "decrypt_failed"
	}
	//nolint:staticcheck // SA1019: Apple FileVault CMS requires RSA PKCS#1 v1.5 transport; implicit rejection is required.
	if err := rsa.DecryptPKCS1v15SessionKey(nil, key, e.EncryptedKey, session); err != nil {
		return nil, "decrypt_failed"
	}
	var block cipher.Block
	var err error
	if e.contentOID.Equal(tripleDESOID) {
		block, err = des.NewTripleDESCipher(session) // #nosec G405 -- required by the bounded Apple CMS allow-list.
	} else {
		block, err = aes.NewCipher(session)
	}
	if err != nil || len(e.IV) != block.BlockSize() {
		return nil, "decrypt_failed"
	}
	plaintext := make([]byte, len(e.EncryptedContent))
	defer clear(plaintext)
	cipher.NewCBCDecrypter(block, e.IV).CryptBlocks(plaintext, e.EncryptedContent)
	unwrapped, ok := unpad(plaintext, block.BlockSize())
	if !ok || len(unwrapped) == 0 || len(unwrapped) > 4096 {
		return nil, "decrypt_failed"
	}
	return append([]byte(nil), unwrapped...), ""
}

func DecryptEnvelopedData(input []byte, key *rsa.PrivateKey, cert x509.Certificate) ([]byte, string) {
	plain, reason, _ := DecryptEnvelopedDataWithAlarm(input, key, cert)
	return plain, reason
}

func DecryptEnvelopedDataWithAlarm(input []byte, key *rsa.PrivateKey, cert x509.Certificate) ([]byte, string, bool) {
	e, reason, panicked := ParseEnvelopeWithAlarm(input)
	if reason != "" {
		return nil, reason, panicked
	}
	if !e.Matches(cert) {
		return nil, "unknown_recipient", false
	}
	return e.DecryptWithAlarm(key)
}

func unpad(data []byte, blockSize int) ([]byte, bool) {
	if blockSize <= 0 || len(data) == 0 || len(data)%blockSize != 0 {
		return nil, false
	}
	pad := int(data[len(data)-1])
	valid := subtle.ConstantTimeLessOrEq(1, pad) & subtle.ConstantTimeLessOrEq(pad, blockSize)
	for i := 0; i < blockSize; i++ {
		mask := subtle.ConstantTimeLessOrEq(i+1, pad)
		valid &= subtle.ConstantTimeByteEq(data[len(data)-1-i], byte(pad)) | (1 - mask) // #nosec G115 -- pad originated from one byte.
	}
	if valid != 1 {
		return nil, false
	}
	return data[:len(data)-pad], true
}

type algID struct {
	oid    asn1.ObjectIdentifier
	params asn1.RawValue
}

func algorithm(raw asn1.RawValue) (algID, error) {
	if raw.Class != 0 || raw.Tag != 16 {
		return algID{}, errors.New("algorithm sequence expected")
	}
	parts, err := children(raw.Bytes)
	if err != nil || len(parts) != 2 {
		return algID{}, errors.New("algorithm fields invalid")
	}
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(parts[0].FullBytes, &oid); err != nil {
		return algID{}, err
	}
	return algID{oid, parts[1]}, nil
}

func one(input []byte) (asn1.RawValue, error) {
	var value asn1.RawValue
	rest, err := asn1.Unmarshal(input, &value)
	if err != nil || len(rest) != 0 {
		return value, errors.New("ASN.1 element invalid")
	}
	return value, nil
}
func children(input []byte) ([]asn1.RawValue, error) {
	var result []asn1.RawValue
	for len(input) > 0 {
		if len(result) >= maxElements {
			return nil, errors.New("too many ASN.1 elements")
		}
		var child asn1.RawValue
		rest, err := asn1.Unmarshal(input, &child)
		if err != nil || len(rest) >= len(input) {
			return nil, errors.New("ASN.1 child invalid")
		}
		result = append(result, child)
		input = rest
	}
	return result, nil
}
