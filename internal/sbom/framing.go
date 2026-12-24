package sbom

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"time"

	"github.com/google/uuid"
)

const (
	SignatureAlgorithm = "ECDSA-P256-SHA256"
	SignatureEncoding  = "P1363-base64url"
)

// SignedFields is the complete, ordered v1 signature preimage.
type SignedFields struct {
	InstanceID, AuthorityID, ArtifactID    uuid.UUID
	Format                                 string
	SigningEpoch                           uint64
	SourceAt, GeneratedAt                  time.Time
	MaximumComponents, ComponentCount      uint64
	Truncated                              bool
	DocumentLength                         uint64
	DocumentSHA256, VerifierMetadataSHA256 []byte
}

func FrameLP32(fields ...[]byte) []byte {
	var result bytes.Buffer
	for _, field := range fields {
		length := len(field)
		if uint64(length) > uint64(math.MaxUint32) {
			panic("SBOM LP32 field exceeds uint32 length")
		}
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(length)) //nolint:gosec // The explicit range check above makes this conversion exact.
		result.Write(n[:])
		result.Write(field)
	}
	return result.Bytes()
}
func uint64Bytes(v uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, v); return b }
func uint32Bytes(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }

func (f SignedFields) Bytes() ([]byte, error) {
	if f.InstanceID == uuid.Nil || f.AuthorityID == uuid.Nil || f.ArtifactID == uuid.Nil || (f.Format != "cyclonedx-1.7-json" && f.Format != "spdx-3.0.1-jsonld") || f.SigningEpoch == 0 || f.SourceAt.Location() != time.UTC || f.GeneratedAt.Location() != time.UTC || f.SourceAt.Unix() < 0 || f.GeneratedAt.Unix() < 0 || len(f.DocumentSHA256) != sha256.Size || len(f.VerifierMetadataSHA256) != sha256.Size {
		return nil, errors.New("invalid attestation signed fields")
	}
	flag := byte(0)
	if f.Truncated {
		flag = 1
	}
	sourceSeconds, generatedSeconds := f.SourceAt.Unix(), f.GeneratedAt.Unix()
	sourceNanoseconds, generatedNanoseconds := f.SourceAt.Nanosecond(), f.GeneratedAt.Nanosecond()
	if sourceSeconds < 0 || generatedSeconds < 0 || sourceNanoseconds < 0 || sourceNanoseconds >= int(time.Second) || generatedNanoseconds < 0 || generatedNanoseconds >= int(time.Second) {
		return nil, errors.New("invalid attestation signed fields")
	}
	return FrameLP32([]byte("brewmdm.sbom-attestation"), []byte{1}, f.InstanceID[:], f.AuthorityID[:], f.ArtifactID[:], []byte(f.Format), uint64Bytes(f.SigningEpoch), uint64Bytes(uint64(sourceSeconds)), uint32Bytes(uint32(sourceNanoseconds)), uint64Bytes(uint64(generatedSeconds)), uint32Bytes(uint32(generatedNanoseconds)), uint64Bytes(f.MaximumComponents), uint64Bytes(f.ComponentCount), []byte{flag}, uint64Bytes(f.DocumentLength), f.DocumentSHA256, f.VerifierMetadataSHA256), nil //nolint:gosec // Seconds are non-negative int64s and nanoseconds are explicitly bounded above.
}

func SignP1363(privateKey *ecdsa.PrivateKey, signed []byte) ([]byte, error) {
	if privateKey == nil || privateKey.Curve != elliptic.P256() || len(signed) == 0 {
		return nil, ErrAttestationUnavailable
	}
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
	if err != nil {
		return nil, ErrAttestationUnavailable
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(privateKey.Curve.Params().N), 1)) > 0 {
		s.Sub(privateKey.Curve.Params().N, s)
	}
	result := make([]byte, 64)
	r.FillBytes(result[:32])
	s.FillBytes(result[32:])
	return result, nil
}
func VerifyP1363(publicKey []byte, signed, signature []byte) error {
	if len(publicKey) != 65 || len(signature) != 64 || len(signed) == 0 || publicKey[0] != 4 {
		return errors.New("invalid attestation signature")
	}
	parsed, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), publicKey)
	if err != nil {
		return errors.New("invalid attestation signature")
	}
	r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
	n := elliptic.P256().Params().N
	if r.Sign() <= 0 || r.Cmp(n) >= 0 || s.Sign() <= 0 || s.Cmp(n) >= 0 || s.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
		return errors.New("invalid attestation signature")
	}
	digest := sha256.Sum256(signed)
	if !ecdsa.Verify(parsed, digest[:], r, s) {
		return errors.New("invalid attestation signature")
	}
	return nil
}
