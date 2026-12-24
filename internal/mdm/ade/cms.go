package ade

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"time"
)

var cmsEnvelopedOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
var cmsDataOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
var cmsRSAOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
var cmsAES128OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
var cmsAES256OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}

type cmsElement struct {
	tag        byte
	body, full []byte
}
type adeCMSEnvelope struct {
	issuer                    []byte
	serial                    *big.Int
	encryptedKey, iv, content []byte
	keyBytes                  int
}

// cmsOne never normalizes BER. It recognizes only low-tag, definite,
// minimally encoded DER TLVs and consumes exactly one element.
func cmsOne(raw []byte) (cmsElement, error) {
	var out cmsElement
	if len(raw) < 2 || raw[0]&31 == 31 {
		return out, ErrOnboardingUploadInvalid
	}
	header := 2
	n := int(raw[1])
	if n&128 != 0 {
		width := n & 127
		if width == 0 || width > 3 || len(raw) < 2+width || raw[2] == 0 {
			return out, ErrOnboardingUploadInvalid
		}
		n = 0
		for _, b := range raw[2 : 2+width] {
			n = (n << 8) | int(b)
		}
		if n < 128 {
			return out, ErrOnboardingUploadInvalid
		}
		header += width
	}
	if n > len(raw)-header || header+n != len(raw) {
		return out, ErrOnboardingUploadInvalid
	}
	return cmsElement{raw[0], raw[header:], raw}, nil
}
func cmsChildren(raw []byte, maxChildren int) ([]cmsElement, error) {
	out := make([]cmsElement, 0, maxChildren)
	for len(raw) > 0 {
		if len(out) >= maxChildren || len(raw) < 2 || raw[0]&31 == 31 {
			return nil, ErrOnboardingUploadInvalid
		}
		header := 2
		n := int(raw[1])
		if n&128 != 0 {
			width := n & 127
			if width == 0 || width > 3 || len(raw) < 2+width || raw[2] == 0 {
				return nil, ErrOnboardingUploadInvalid
			}
			n = 0
			for _, b := range raw[2 : 2+width] {
				n = (n << 8) | int(b)
			}
			if n < 128 {
				return nil, ErrOnboardingUploadInvalid
			}
			header += width
		}
		if n > len(raw)-header {
			return nil, ErrOnboardingUploadInvalid
		}
		element, err := cmsOne(raw[:header+n])
		if err != nil {
			return nil, err
		}
		out = append(out, element)
		raw = raw[header+n:]
	}
	return out, nil
}
func cmsOID(e cmsElement, want asn1.ObjectIdentifier) bool {
	if e.tag != 6 {
		return false
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(e.full, &oid)
	return err == nil && len(rest) == 0 && oid.Equal(want)
}
func cmsZero(e cmsElement) bool { return e.tag == 2 && bytes.Equal(e.body, []byte{0}) }

// The fixed ContentInfo/EnvelopedData/RecipientInfo scaffolding is explicitly
// parsed below, not accepted via a recursive generic ASN.1 decoder. depth4
// bounds variable Name/algorithm leaves only (root-approved interpretation).
func validateCMSLeaf(e cmsElement, depth, maxDepth int) bool {
	if depth > maxDepth {
		return false
	}
	switch e.tag {
	case 0x30, 0x31:
		children, err := cmsChildren(e.body, 64)
		if err != nil || len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !validateCMSLeaf(child, depth+1, maxDepth) {
				return false
			}
		}
		return true
	case 6:
		var oid asn1.ObjectIdentifier
		rest, err := asn1.Unmarshal(e.full, &oid)
		return err == nil && len(rest) == 0
	case 5:
		return len(e.body) == 0
	case 4, 12, 19, 22:
		// Name bytes must additionally equal the retained certificate issuer.
		return true
	default:
		return false
	}
}
func parseADECMSEnvelope(raw []byte, cert *x509.Certificate, key *rsa.PrivateKey) (adeCMSEnvelope, error) {
	var out adeCMSEnvelope
	limits, err := OnboardingLimitsV1()
	if err != nil || len(raw) == 0 || len(raw) > limits.CMSBytes || cert == nil || key == nil || key.N.BitLen() != 2048 {
		return out, ErrOnboardingUploadInvalid
	}
	outer, err := cmsOne(raw)
	if err != nil || outer.tag != 0x30 {
		return out, ErrOnboardingUploadInvalid
	}
	fields, err := cmsChildren(outer.body, 2)
	if err != nil || len(fields) != 2 || !cmsOID(fields[0], cmsEnvelopedOID) || fields[1].tag != 0xa0 {
		return out, ErrOnboardingUploadInvalid
	}
	enveloped, err := cmsOne(fields[1].body)
	if err != nil || enveloped.tag != 0x30 {
		return out, ErrOnboardingUploadInvalid
	}
	fields, err = cmsChildren(enveloped.body, 3)
	if err != nil || len(fields) != 3 || !cmsZero(fields[0]) || fields[1].tag != 0x31 || fields[2].tag != 0x30 {
		return out, ErrOnboardingUploadInvalid
	}
	recipients, err := cmsChildren(fields[1].body, limits.Recipients)
	if err != nil || len(recipients) != 1 || recipients[0].tag != 0x30 {
		return out, ErrOnboardingUploadInvalid
	}
	recipient, err := cmsChildren(recipients[0].body, 4)
	if err != nil || len(recipient) != 4 || !cmsZero(recipient[0]) || recipient[1].tag != 0x30 || recipient[2].tag != 0x30 || recipient[3].tag != 4 || len(recipient[3].body) != key.Size() {
		return out, ErrOnboardingUploadInvalid
	}
	issuerSerial, err := cmsChildren(recipient[1].body, 2)
	if err != nil || len(issuerSerial) != 2 || issuerSerial[0].tag != 0x30 || !validateCMSLeaf(issuerSerial[0], 0, limits.CMSDepth) || issuerSerial[1].tag != 2 {
		return out, ErrOnboardingUploadInvalid
	}
	var serial *big.Int
	rest, err := asn1.Unmarshal(issuerSerial[1].full, &serial)
	if err != nil || len(rest) != 0 || serial == nil || serial.Sign() <= 0 || cert.SerialNumber == nil || serial.Cmp(cert.SerialNumber) != 0 || !bytes.Equal(issuerSerial[0].full, cert.RawIssuer) {
		return out, ErrOnboardingUploadInvalid
	}
	transport, err := cmsChildren(recipient[2].body, 2)
	if err != nil || len(transport) != 2 || !validateCMSLeaf(recipient[2], 0, limits.CMSDepth) || !cmsOID(transport[0], cmsRSAOID) || transport[1].tag != 5 || len(transport[1].body) != 0 {
		return out, ErrOnboardingUploadInvalid
	}
	content, err := cmsChildren(fields[2].body, 3)
	if err != nil || len(content) != 3 || !cmsOID(content[0], cmsDataOID) || content[1].tag != 0x30 || content[2].tag != 0x80 || len(content[2].body) == 0 || len(content[2].body)%aes.BlockSize != 0 {
		return out, ErrOnboardingUploadInvalid
	}
	algorithm, err := cmsChildren(content[1].body, 2)
	if err != nil || len(algorithm) != 2 || !validateCMSLeaf(content[1], 0, limits.CMSDepth) || algorithm[1].tag != 4 || len(algorithm[1].body) != aes.BlockSize {
		return out, ErrOnboardingUploadInvalid
	}
	switch {
	case cmsOID(algorithm[0], cmsAES128OID):
		out.keyBytes = 16
	case cmsOID(algorithm[0], cmsAES256OID):
		out.keyBytes = 32
	default:
		return out, ErrOnboardingUploadInvalid
	}
	out.issuer = issuerSerial[0].full
	out.serial = serial
	out.encryptedKey = recipient[3].body
	out.iv = algorithm[1].body
	out.content = content[2].body
	return out, nil
}

func unpadADEContent(raw []byte) ([]byte, bool) {
	if len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return nil, false
	}
	pad := int(raw[len(raw)-1])
	valid := subtle.ConstantTimeLessOrEq(1, pad) & subtle.ConstantTimeLessOrEq(pad, aes.BlockSize)
	for i := 0; i < aes.BlockSize; i++ {
		mask := subtle.ConstantTimeLessOrEq(i+1, pad)
		valid &= subtle.ConstantTimeByteEq(raw[len(raw)-1-i], byte(pad)) | (1 - mask)
	} // #nosec G115 -- pad is one byte.
	if valid != 1 {
		return nil, false
	}
	return raw[:len(raw)-pad], true
}

// decryptADEUpload returns only a complete structurally valid token. No RSA or
// CBC padding predicate escapes independently; only whole-token acceptance may
// schedule provider validation. This is not a claim of full-protocol oracle
// resistance: independent security acceptance is mandatory before exposure.
func decryptADEUpload(raw []byte, key *rsa.PrivateKey, cert *x509.Certificate) (plain []byte, err error) {
	var session, decrypted []byte
	defer func() {
		clear(session)
		clear(decrypted)
		if recover() != nil {
			clear(plain)
			plain = nil
			err = ErrOnboardingUploadInvalid
		}
	}()
	e, err := parseADECMSEnvelope(raw, cert, key)
	if err != nil {
		return nil, ErrOnboardingUploadInvalid
	}
	session = make([]byte, e.keyBytes)
	if _, err = rand.Read(session); err != nil {
		return nil, ErrOnboardingUploadInvalid
	}
	// The random fallback is retained for every invalid RSA encoding, including
	// out-of-range ciphertext. Never branch on the RSA padding/error predicate.
	//nolint:staticcheck // SA1019: frozen ADE CMS profile requires RSA-v1.5 implicit rejection.
	_ = rsa.DecryptPKCS1v15SessionKey(nil, key, e.encryptedKey, session)
	block, err := aes.NewCipher(session)
	if err != nil {
		return nil, ErrOnboardingUploadInvalid
	}
	decrypted = make([]byte, len(e.content))
	cipher.NewCBCDecrypter(block, e.iv).CryptBlocks(decrypted, e.content)
	tokenBytes, ok := unpadADEContent(decrypted)
	if !ok || len(tokenBytes) == 0 || len(tokenBytes) > maxTokenBytes {
		return nil, ErrOnboardingUploadInvalid
	}
	// Structurally authenticate the exact expiry before any provider work. The
	// service separately checks usability against fresh database time.
	fields, err := object(tokenBytes)
	if err != nil {
		return nil, ErrOnboardingUploadInvalid
	}
	var expiryText string
	if json.Unmarshal(fields["access_token_expiry"], &expiryText) != nil {
		return nil, ErrOnboardingUploadInvalid
	}
	expiry, err := timestamp(expiryText)
	if err != nil {
		return nil, ErrOnboardingUploadInvalid
	}
	token, err := ParseServerToken(tokenBytes, CredentialCoordinates{TokenCustodyReference, "cms-candidate"}, expiry.Add(-time.Nanosecond))
	if err != nil {
		return nil, ErrOnboardingUploadInvalid
	}
	token.Clear()
	return append([]byte(nil), tokenBytes...), nil
}
