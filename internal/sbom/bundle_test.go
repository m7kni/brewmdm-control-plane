package sbom

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestBundleRoundTripAndOfflineVerification(t *testing.T) {
	bundle, trusted := signedBundleFixture(t)
	reader, err := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range reader.File {
		if len(file.Extra) != 0 {
			t.Fatalf("%s contains ZIP extra fields: %x", file.Name, file.Extra)
		}
	}
	if _, _, _, err := ParseBundle(bundle); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := VerifyBundle(bundle, trusted); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestBundleRejectsDocumentTampering(t *testing.T) {
	bundle, trusted := signedBundleFixture(t)
	tampered := rewriteBundleEntry(t, bundle, "sbom.json", []byte(`{"bomFormat":"CycloneDX"}`))
	if err := VerifyBundle(tampered, trusted); err == nil {
		t.Fatal("accepted tampered document")
	}
}

func TestBundleRejectsAttestationTampering(t *testing.T) {
	bundle, trusted := signedBundleFixture(t)
	attestation, _, _, err := ParseBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	attestation.ComponentCount++
	content, err := CanonicalJSON(attestation)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyBundle(rewriteBundleEntry(t, bundle, "attestation.json", content), trusted); err == nil {
		t.Fatal("accepted tampered attestation")
	}
}

func TestBundleRejectsVerifierMetadataTampering(t *testing.T) {
	bundle, trusted := signedBundleFixture(t)
	_, _, metadata, err := ParseBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	metadata.Type = "other"
	content, err := CanonicalJSON(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyBundle(rewriteBundleEntry(t, bundle, "verifier-metadata.json", content), trusted); err == nil {
		t.Fatal("accepted tampered verifier metadata")
	}
}

func TestBundleRejectsDuplicateAttestationMember(t *testing.T) {
	bundle, _ := signedBundleFixture(t)
	reader, err := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := reader.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	var original map[string]json.RawMessage
	var raw bytes.Buffer
	_, _ = raw.ReadFrom(opened)
	_ = opened.Close()
	if err := json.Unmarshal(raw.Bytes(), &original); err != nil {
		t.Fatal(err)
	}
	duplicate := append([]byte(`{"schemaVersion":1,`), raw.Bytes()[1:]...)
	if _, _, _, err := ParseBundle(rewriteBundleEntry(t, bundle, "attestation.json", duplicate)); err == nil {
		t.Fatal("accepted duplicate attestation member")
	}
}

func TestBundleAcceptsNewerIndependentMetadata(t *testing.T) {
	bundle, trusted := signedBundleFixture(t)
	retiredAt := trusted.GeneratedAt.Add(time.Hour)
	trusted.Epochs[0].State = "retired"
	trusted.Epochs[0].RetiredAt = &retiredAt
	trusted.GeneratedAt = retiredAt.Add(time.Hour)
	second := fixturePrivateKey(2)
	public, err := second.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(public)
	trusted.Epochs = append(trusted.Epochs, EpochMetadata{
		Epoch: 2, State: "active", ActivatedAt: retiredAt,
		PublicKey:      base64.RawURLEncoding.EncodeToString(public),
		KeyFingerprint: hex.EncodeToString(fingerprint[:]),
	})
	if err := VerifyBundle(bundle, trusted); err != nil {
		t.Fatalf("newer independent metadata: %v", err)
	}
}

func signedBundleFixture(t *testing.T) ([]byte, VerifierMetadata) {
	t.Helper()
	instance := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	authority := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	artifact := uuid.MustParse("33333333-3333-4333-8333-333333333333")
	generatedAt := time.Date(2026, 8, 12, 22, 1, 3, 4, time.UTC)
	private := fixturePrivateKey(1)
	public, err := private.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(public)
	metadata, err := NewVerifierMetadata(instance, authority, generatedAt, []EpochMetadata{{
		Epoch: 1, State: "active", ActivatedAt: generatedAt.Add(-time.Hour),
		PublicKey:      base64.RawURLEncoding.EncodeToString(public),
		KeyFingerprint: hex.EncodeToString(fingerprint[:]),
	}})
	if err != nil {
		t.Fatal(err)
	}
	document := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json"}`)
	metadataJSON, err := CanonicalJSON(metadata)
	if err != nil {
		t.Fatal(err)
	}
	documentDigest, metadataDigest := sha256.Sum256(document), sha256.Sum256(metadataJSON)
	attestation := Attestation{
		SchemaVersion: 1, Type: "brewmdm.sbom-attestation", InstanceID: instance.String(),
		AuthorityID: authority.String(), ArtifactID: artifact.String(), Format: CycloneDX17JSON,
		SigningEpoch: 1, SourceAt: generatedAt.Add(-time.Minute), GeneratedAt: generatedAt,
		MaximumComponents: MaximumComponents, ComponentCount: 0, DocumentLength: len(document),
		DocumentSHA256: hex.EncodeToString(documentDigest[:]), VerifierMetadataSHA256: hex.EncodeToString(metadataDigest[:]),
		KeyFingerprint: hex.EncodeToString(fingerprint[:]), Scope: FleetScope(), InventorySelections: []InventorySelection{},
		SignatureAlgorithm: SignatureAlgorithm, SignatureEncoding: SignatureEncoding,
	}
	fields, err := attestation.signedFields(documentDigest[:], metadataDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	preimage, err := fields.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignP1363(private, preimage)
	if err != nil {
		t.Fatal(err)
	}
	attestation.Signature = encodeSignature(signature)
	bundle, _, _, err := buildBundle(attestation, document, metadata)
	if err != nil {
		t.Fatal(err)
	}
	return bundle, metadata
}

func fixturePrivateKey(value uint64) *ecdsa.PrivateKey {
	if value == 0 {
		panic("fixture private key must be positive")
	}
	var scalar [32]byte
	binary.BigEndian.PutUint64(scalar[len(scalar)-8:], value)
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar[:])
	if err != nil {
		panic(err)
	}
	return key
}

func rewriteBundleEntry(t *testing.T, bundle []byte, name string, replacement []byte) []byte {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for _, source := range reader.File {
		opened, err := source.Open()
		if err != nil {
			t.Fatal(err)
		}
		var content bytes.Buffer
		if _, err := content.ReadFrom(opened); err != nil {
			t.Fatal(err)
		}
		_ = opened.Close()
		if source.Name == name {
			content.Reset()
			_, _ = content.Write(replacement)
		}
		header := &zip.FileHeader{Name: source.Name, Method: zip.Store}
		header.SetMode(0o644)
		header.Extra = nil
		destination, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := destination.Write(content.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fixZIPTimestamps(output.Bytes()); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}
