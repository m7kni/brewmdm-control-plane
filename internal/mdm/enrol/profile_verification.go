package enrol

import (
	"bytes"
	"crypto/x509"
	"time"

	"github.com/smallstep/pkcs7"
)

// VerifyProfile binds delivered CMS content and its complete embedded certificate
// set to the configured instance authority, signer first and trust anchor last.
// This is the native issuance check shared by owned issuance paths. It performs
// no I/O, material lookup or callback and grants no transaction/delivery authority.
func VerifyProfile(profile Profile, chain []*x509.Certificate, now time.Time) bool {
	if len(chain) == 0 {
		return false
	}
	for _, c := range chain {
		if c == nil || now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
			return false
		}
	}
	// ASN.1 content may alias the parsed input. Clear a disposable copy, never
	// the successful response whose exact bytes are delivered by its owner.
	raw := bytes.Clone(profile.Signed)
	defer clear(raw)
	signed, err := pkcs7.Parse(raw)
	if err != nil {
		return false
	}
	defer clear(signed.Content)
	if !bytes.Equal(signed.Content, profile.Payload) {
		return false
	}
	signer := signed.GetOnlySigner()
	if signer == nil || !signer.Equal(chain[0]) {
		return false
	}
	expected := make(map[string]bool, len(chain))
	for i, certificate := range chain {
		expected[string(certificate.Raw)] = false
		if i+1 < len(chain) && certificate.CheckSignatureFrom(chain[i+1]) != nil {
			return false
		}
	}
	for _, certificate := range signed.Certificates {
		key := string(certificate.Raw)
		if _, exists := expected[key]; !exists {
			return false
		}
		expected[key] = true
	}
	for _, present := range expected {
		if !present {
			return false
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(chain[len(chain)-1])
	return signed.VerifyWithChainAtTime(roots, now) == nil
}
