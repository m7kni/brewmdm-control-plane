package serviceca

import (
	"crypto"
	"crypto/x509"
	"io"
	"math/big"
	"time"
)

// RFC 5280 section 5.3.1 reason codes this CA records.
const (
	// ReasonUnspecified omits the reasonCode extension.
	ReasonUnspecified   = 0
	ReasonKeyCompromise = 1
	// ReasonSuperseded marks a certificate a renewal replaced.
	ReasonSuperseded = 4
	// ReasonCessationOfOperation marks a certificate of a removed device.
	ReasonCessationOfOperation = 5
)

// Revocation is one revoked leaf of this issuing CA.
type Revocation struct {
	Serial    *big.Int
	RevokedAt time.Time
	Reason    int
}

// CRL signs the issuing CA's revocation list. number must grow with every
// list this CA publishes; nextUpdate must follow thisUpdate.
func (authority Authority) CRL(random io.Reader, number *big.Int, thisUpdate, nextUpdate time.Time, revoked []Revocation) ([]byte, error) {
	if authority.Issuer == nil || authority.Signer == nil || authority.Issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, ErrHierarchy
	}
	// x509.CreateRevocationList does not check that the signer holds the
	// issuing key; a list signed by another key names this CA but no relying
	// party can verify it.
	issuerKey, ok := authority.Issuer.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !issuerKey.Equal(authority.Signer.Public()) {
		return nil, ErrHierarchy
	}
	if number == nil || number.Sign() < 0 || !nextUpdate.After(thisUpdate) {
		return nil, ErrRequest
	}
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, entry := range revoked {
		if entry.Serial == nil || entry.Serial.Sign() <= 0 || entry.RevokedAt.IsZero() || !knownReason(entry.Reason) {
			return nil, ErrRequest
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: entry.Serial, RevocationTime: entry.RevokedAt.UTC(), ReasonCode: entry.Reason})
	}
	der, err := x509.CreateRevocationList(random, &x509.RevocationList{
		Number:                    number,
		ThisUpdate:                thisUpdate.UTC(),
		NextUpdate:                nextUpdate.UTC(),
		RevokedCertificateEntries: entries,
	}, authority.Issuer, authority.Signer)
	if err != nil {
		return nil, ErrRequest
	}
	return der, nil
}

func knownReason(reason int) bool {
	switch reason {
	case ReasonUnspecified, ReasonKeyCompromise, ReasonSuperseded, ReasonCessationOfOperation:
		return true
	default:
		return false
	}
}
