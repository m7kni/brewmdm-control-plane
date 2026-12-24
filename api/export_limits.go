package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
)

//go:embed export-limits.v1.json
var exportLimitsJSON []byte

// ExportLimits bounds a materialized export. It is the only source of these
// numbers.
type ExportLimits struct {
	// PartBytes is how much of an artifact is held in memory and stored as one
	// row. An export row that is larger makes a larger part.
	PartBytes int `json:"partBytes"`
	// ArtifactBytes is the largest artifact of one format.
	ArtifactBytes int64 `json:"artifactBytes"`
}

// ExportLimitsV1 reads the shipped bounds.
func ExportLimitsV1() (ExportLimits, error) {
	invalid := errors.New("invalid export limits")
	decoder := json.NewDecoder(bytes.NewReader(exportLimitsJSON))
	decoder.DisallowUnknownFields()
	var document struct {
		FormatVersion int `json:"formatVersion"`
		ExportLimits
	}
	if decoder.Decode(&document) != nil {
		return ExportLimits{}, invalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ExportLimits{}, invalid
	}
	if document.FormatVersion != 1 || document.PartBytes <= 0 || int64(document.PartBytes) > document.ArtifactBytes {
		return ExportLimits{}, invalid
	}
	return document.ExportLimits, nil
}
