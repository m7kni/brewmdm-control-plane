package sbom

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

type EpochMetadata struct {
	Epoch          uint64     `json:"epoch"`
	State          string     `json:"state"`
	ActivatedAt    time.Time  `json:"activatedAt"`
	RetiredAt      *time.Time `json:"retiredAt"`
	PublicKey      string     `json:"publicKey"`
	KeyFingerprint string     `json:"keyFingerprint"`
}
type VerifierMetadata struct {
	SchemaVersion           int             `json:"schemaVersion"`
	Type                    string          `json:"type"`
	InstanceID              string          `json:"instanceId"`
	AuthorityID             string          `json:"authorityId"`
	GeneratedAt             time.Time       `json:"generatedAt"`
	SignatureAlgorithm      string          `json:"signatureAlgorithm"`
	SignatureEncoding       string          `json:"signatureEncoding"`
	KeyFingerprintAlgorithm string          `json:"keyFingerprintAlgorithm"`
	Epochs                  []EpochMetadata `json:"epochs"`
}

func NewVerifierMetadata(instanceID, authorityID uuid.UUID, generatedAt time.Time, epochs []EpochMetadata) (VerifierMetadata, error) {
	m := VerifierMetadata{1, "brewmdm.sbom-verifier-metadata", instanceID.String(), authorityID.String(), generatedAt.UTC(), SignatureAlgorithm, SignatureEncoding, "SHA-256-SEC1-uncompressed", append([]EpochMetadata(nil), epochs...)}
	return m, m.Validate()
}
func (m VerifierMetadata) Validate() error {
	if m.SchemaVersion != 1 || m.Type != "brewmdm.sbom-verifier-metadata" || !canonicalid.Valid(m.InstanceID) || !canonicalid.Valid(m.AuthorityID) || m.GeneratedAt.Location() != time.UTC || m.SignatureAlgorithm != SignatureAlgorithm || m.SignatureEncoding != SignatureEncoding || m.KeyFingerprintAlgorithm != "SHA-256-SEC1-uncompressed" || len(m.Epochs) == 0 {
		return errors.New("invalid verifier metadata")
	}
	for i, e := range m.Epochs {
		if e.Epoch != uint64(i+1) || e.ActivatedAt.Location() != time.UTC || (e.State != "active" && e.State != "retired") || (e.State == "active" && (i != len(m.Epochs)-1 || e.RetiredAt != nil)) || (e.State == "retired" && (e.RetiredAt == nil || !e.RetiredAt.After(e.ActivatedAt))) {
			return errors.New("invalid verifier metadata")
		}
		pub, err := base64.RawURLEncoding.DecodeString(e.PublicKey)
		if err != nil || len(pub) != 65 {
			return errors.New("invalid verifier metadata")
		}
		fp := sha256.Sum256(pub)
		if e.KeyFingerprint != hex.EncodeToString(fp[:]) {
			return errors.New("invalid verifier metadata")
		}
	}
	return nil
}
