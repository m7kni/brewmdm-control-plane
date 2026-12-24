package sbom

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

type Attestation struct {
	SchemaVersion          int                  `json:"schemaVersion"`
	Type                   string               `json:"type"`
	InstanceID             string               `json:"instanceId"`
	AuthorityID            string               `json:"authorityId"`
	ArtifactID             string               `json:"artifactId"`
	Format                 Format               `json:"format"`
	SigningEpoch           uint64               `json:"signingEpoch"`
	SourceAt               time.Time            `json:"sourceAt"`
	GeneratedAt            time.Time            `json:"generatedAt"`
	MaximumComponents      int                  `json:"maximumComponents"`
	ComponentCount         int                  `json:"componentCount"`
	Truncated              bool                 `json:"truncated"`
	DocumentLength         int                  `json:"documentLength"`
	DocumentSHA256         string               `json:"documentSha256"`
	VerifierMetadataSHA256 string               `json:"verifierMetadataSha256"`
	KeyFingerprint         string               `json:"keyFingerprint"`
	Scope                  Scope                `json:"scope"`
	ProvenanceSummary      ProvenanceSummary    `json:"provenanceSummary"`
	InventorySelections    []InventorySelection `json:"inventorySelections"`
	SignatureAlgorithm     string               `json:"signatureAlgorithm"`
	SignatureEncoding      string               `json:"signatureEncoding"`
	Signature              string               `json:"signature"`
}

func buildBundle(attestation Attestation, document []byte, metadata VerifierMetadata) ([]byte, []byte, []byte, error) {
	attestationJSON, err := CanonicalJSON(attestation)
	if err != nil {
		return nil, nil, nil, err
	}
	metadataJSON, err := CanonicalJSON(metadata)
	if err != nil {
		return nil, nil, nil, err
	}
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for _, entry := range []struct {
		name    string
		content []byte
	}{{"attestation.json", attestationJSON}, {"sbom.json", document}, {"verifier-metadata.json", metadataJSON}} {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Store}
		header.SetMode(0o644)
		header.Extra, header.Comment = nil, ""
		destination, err := writer.CreateHeader(header)
		if err != nil {
			return nil, nil, nil, err
		}
		if _, err = destination.Write(entry.content); err != nil {
			return nil, nil, nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, nil, nil, err
	}
	if err := fixZIPTimestamps(output.Bytes()); err != nil {
		return nil, nil, nil, err
	}
	return output.Bytes(), attestationJSON, metadataJSON, nil
}

// fixZIPTimestamps writes the frozen 1980-01-01 DOS timestamp directly into
// the local and central headers. archive/zip's supported Modified field always
// adds an extended timestamp extra field, which the bundle contract forbids.
func fixZIPTimestamps(content []byte) error {
	const (
		endHeaderSize     = uint64(22)
		centralHeaderSize = uint64(46)
		localHeaderSize   = uint64(30)
		fixedDOSDate      = uint16(1<<5 | 1)
	)
	if uint64(len(content)) < endHeaderSize {
		return ErrUnavailable
	}
	end := uint64(len(content)) - endHeaderSize
	if binary.LittleEndian.Uint32(content[end:end+4]) != 0x06054b50 || binary.LittleEndian.Uint16(content[end+20:end+22]) != 0 {
		return ErrUnavailable
	}
	entries := uint64(binary.LittleEndian.Uint16(content[end+10 : end+12]))
	central := uint64(binary.LittleEndian.Uint32(content[end+16 : end+20]))
	for range entries {
		if central > uint64(len(content))-centralHeaderSize || binary.LittleEndian.Uint32(content[central:central+4]) != 0x02014b50 {
			return ErrUnavailable
		}
		nameLength := uint64(binary.LittleEndian.Uint16(content[central+28 : central+30]))
		extraLength := uint64(binary.LittleEndian.Uint16(content[central+30 : central+32]))
		commentLength := uint64(binary.LittleEndian.Uint16(content[central+32 : central+34]))
		local := uint64(binary.LittleEndian.Uint32(content[central+42 : central+46]))
		if local > uint64(len(content))-localHeaderSize || binary.LittleEndian.Uint32(content[local:local+4]) != 0x04034b50 {
			return ErrUnavailable
		}
		binary.LittleEndian.PutUint16(content[local+10:local+12], 0)
		binary.LittleEndian.PutUint16(content[local+12:local+14], fixedDOSDate)
		binary.LittleEndian.PutUint16(content[central+12:central+14], 0)
		binary.LittleEndian.PutUint16(content[central+14:central+16], fixedDOSDate)
		next := centralHeaderSize + nameLength + extraLength + commentLength
		if central > uint64(len(content))-next {
			return ErrUnavailable
		}
		central += next
	}
	if central != end {
		return ErrUnavailable
	}
	return nil
}

func ParseBundle(content []byte) (Attestation, []byte, VerifierMetadata, error) {
	reader, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil || len(reader.File) != 3 {
		return Attestation{}, nil, VerifierMetadata{}, ErrUnavailable
	}
	names := []string{"attestation.json", "sbom.json", "verifier-metadata.json"}
	values := make([][]byte, 3)
	for index, file := range reader.File {
		if file.Name != names[index] || file.Method != zip.Store || file.Flags&1 != 0 || len(file.Extra) != 0 || file.Comment != "" {
			return Attestation{}, nil, VerifierMetadata{}, ErrUnavailable
		}
		opened, err := file.Open()
		if err != nil {
			return Attestation{}, nil, VerifierMetadata{}, ErrUnavailable
		}
		values[index], err = io.ReadAll(opened)
		closeErr := opened.Close()
		if err != nil || closeErr != nil {
			return Attestation{}, nil, VerifierMetadata{}, ErrUnavailable
		}
	}
	var attestation Attestation
	if err := strictCanonicalJSON(values[0], &attestation); err != nil {
		return Attestation{}, nil, VerifierMetadata{}, err
	}
	if err := attestation.Validate(); err != nil {
		return Attestation{}, nil, VerifierMetadata{}, err
	}
	var metadata VerifierMetadata
	if err := strictCanonicalJSON(values[2], &metadata); err != nil {
		return Attestation{}, nil, VerifierMetadata{}, err
	}
	return attestation, values[1], metadata, nil
}

func VerifyBundle(content []byte, trusted VerifierMetadata) error {
	attestation, document, bundled, err := ParseBundle(content)
	if err != nil {
		return err
	}
	metadataBytes, _ := CanonicalJSON(bundled)
	metadataDigest := sha256.Sum256(metadataBytes)
	documentDigest := sha256.Sum256(document)
	if attestation.DocumentLength != len(document) || attestation.DocumentSHA256 != hex.EncodeToString(documentDigest[:]) || attestation.VerifierMetadataSHA256 != hex.EncodeToString(metadataDigest[:]) {
		return ErrUnavailable
	}
	fields, err := attestation.signedFields(documentDigest[:], metadataDigest[:])
	if err != nil {
		return err
	}
	if err := verifyMetadataHistory(bundled, trusted, fields, attestation.KeyFingerprint); err != nil {
		return err
	}
	if err := VerifyOfflineSignature(trusted, fields, attestation.KeyFingerprint, attestation.Signature); err != nil {
		return err
	}
	return nil
}

func (attestation Attestation) Validate() error {
	if attestation.SchemaVersion != 1 || attestation.Type != "brewmdm.sbom-attestation" ||
		!validUUID(attestation.InstanceID) || !validUUID(attestation.AuthorityID) || !validUUID(attestation.ArtifactID) ||
		!attestation.Format.valid() || attestation.SigningEpoch == 0 || attestation.SourceAt.Location() != time.UTC ||
		attestation.GeneratedAt.Location() != time.UTC || attestation.SourceAt.IsZero() || attestation.GeneratedAt.Before(attestation.SourceAt) ||
		attestation.MaximumComponents <= 0 || attestation.MaximumComponents > MaximumComponents || attestation.ComponentCount < 0 ||
		attestation.ComponentCount > attestation.MaximumComponents || (attestation.Truncated && attestation.ComponentCount != attestation.MaximumComponents) ||
		attestation.DocumentLength <= 0 || !lowerHexDigest(attestation.DocumentSHA256) ||
		!lowerHexDigest(attestation.VerifierMetadataSHA256) || !lowerHexDigest(attestation.KeyFingerprint) ||
		!attestation.Scope.valid() || attestation.SignatureAlgorithm != SignatureAlgorithm || attestation.SignatureEncoding != SignatureEncoding {
		return ErrUnavailable
	}
	signature, err := base64.RawURLEncoding.DecodeString(attestation.Signature)
	if err != nil || len(signature) != 64 || base64.RawURLEncoding.EncodeToString(signature) != attestation.Signature {
		return ErrUnavailable
	}
	previous := ""
	for _, selection := range attestation.InventorySelections {
		if !validUUID(selection.DeviceID) || selection.DeviceID <= previous || !validUUID(selection.InventoryHeadObservationID) ||
			!validUUID(selection.InventoryContentObservationID) || selection.SourceCollectionTime.Location() != time.UTC ||
			selection.ContentCollectionTime.Location() != time.UTC || !lowerHexDigest(selection.EvidenceDigest) ||
			selection.EvidenceContentHash == "" || selection.EvidenceContentHashAlgorithm == "" {
			return ErrUnavailable
		}
		previous = selection.DeviceID
	}
	return validateSummary(attestation.ProvenanceSummary, attestation.InventorySelections)
}

func validateSummary(summary ProvenanceSummary, selections []InventorySelection) error {
	if summary.DevicesInScope < 0 || summary.DevicesRepresented < 0 || summary.DevicesOmittedNoSnapshot < 0 ||
		summary.ComponentsOmittedRequiredEvidence < 0 || summary.PURLsOmittedUnmappable < 0 || summary.LicencesNoAssertion < 0 ||
		summary.DevicesRepresented != len(selections) || summary.DevicesRepresented+summary.DevicesOmittedNoSnapshot != summary.DevicesInScope {
		return ErrUnavailable
	}
	if len(selections) == 0 {
		if summary.SourceCollectionTimeEarliest != nil || summary.SourceCollectionTimeLatest != nil {
			return ErrUnavailable
		}
		return nil
	}
	earliest, latest := selections[0].SourceCollectionTime, selections[0].SourceCollectionTime
	for _, selection := range selections[1:] {
		if selection.SourceCollectionTime.Before(earliest) {
			earliest = selection.SourceCollectionTime
		}
		if selection.SourceCollectionTime.After(latest) {
			latest = selection.SourceCollectionTime
		}
	}
	if summary.SourceCollectionTimeEarliest == nil || summary.SourceCollectionTimeLatest == nil ||
		summary.SourceCollectionTimeEarliest.Location() != time.UTC || summary.SourceCollectionTimeLatest.Location() != time.UTC ||
		!summary.SourceCollectionTimeEarliest.Equal(earliest) || !summary.SourceCollectionTimeLatest.Equal(latest) {
		return ErrUnavailable
	}
	return nil
}

func lowerHexDigest(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

func (attestation Attestation) signedFields(documentDigest, metadataDigest []byte) (SignedFields, error) {
	instance, err1 := parseUUID(attestation.InstanceID)
	authority, err2 := parseUUID(attestation.AuthorityID)
	artifact, err3 := parseUUID(attestation.ArtifactID)
	if err1 != nil || err2 != nil || err3 != nil || attestation.MaximumComponents < 0 || attestation.ComponentCount < 0 || attestation.DocumentLength < 0 {
		return SignedFields{}, ErrInvalidInput
	}
	return SignedFields{InstanceID: instance, AuthorityID: authority, ArtifactID: artifact, Format: string(attestation.Format), SigningEpoch: attestation.SigningEpoch, SourceAt: attestation.SourceAt.UTC(), GeneratedAt: attestation.GeneratedAt.UTC(), MaximumComponents: uint64(attestation.MaximumComponents), ComponentCount: uint64(attestation.ComponentCount), Truncated: attestation.Truncated, DocumentLength: uint64(attestation.DocumentLength), DocumentSHA256: documentDigest, VerifierMetadataSHA256: metadataDigest}, nil
}

func encodeSignature(value []byte) string { return base64.RawURLEncoding.EncodeToString(value) }

func parseUUID(value string) (uuid.UUID, error) {
	parsed, err := canonicalid.Read(value)
	if err != nil {
		return uuid.Nil, ErrInvalidInput
	}
	return parsed, nil
}

func strictCanonicalJSON(content []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return ErrUnavailable
	}
	canonical, err := CanonicalJSON(destination)
	if err != nil || !bytes.Equal(canonical, content) {
		return ErrUnavailable
	}
	return nil
}
