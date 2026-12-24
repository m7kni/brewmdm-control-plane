package schema

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
	"sync"
)

// declaration-text-limits.v1.json is the only source of the text lengths Apple
// states in a key's description: the machine-readable metadata has no length
// bound, so the generated catalogue cannot carry one. A row is the most
// characters one generated key path of one declaration type may hold.
//
//go:embed declaration-text-limits.v1.json
var declarationTextLimitsJSON []byte

var errDeclarationTextLimits = errors.New("declaration text limits are unavailable")

// loadDeclarationTextLimits is the embedded document by declaration type and
// generated key path. A malformed document refuses every payload it would judge.
var loadDeclarationTextLimits = sync.OnceValues(func() (map[string]map[string]int, error) {
	return parseDeclarationTextLimits(declarationTextLimitsJSON)
})

func parseDeclarationTextLimits(raw []byte) (map[string]map[string]int, error) {
	var document struct {
		FormatVersion int                       `json:"formatVersion"`
		Characters    map[string]map[string]int `json:"characters"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil {
		return nil, errDeclarationTextLimits
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errDeclarationTextLimits
	}
	if document.FormatVersion != 1 || len(document.Characters) == 0 {
		return nil, errDeclarationTextLimits
	}
	for _, paths := range document.Characters {
		if len(paths) == 0 {
			return nil, errDeclarationTextLimits
		}
		for _, limit := range paths {
			if limit <= 0 || limit > math.MaxInt32 {
				return nil, errDeclarationTextLimits
			}
		}
	}
	return document.Characters, nil
}
