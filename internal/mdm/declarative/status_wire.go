package declarative

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const statusWireVersion = "brewmdm.c2-status-wire/v1"

// statusIngestion is constructed from one owned copy of the authenticated Data.
// Inspection happens before canonicalStatusReport's lossy map. Neither callers
// nor observers can supply an eligibility boolean. This is not authentication:
// the signed store transaction must still bind the signer, generation and row.
type statusIngestion struct {
	request       Request
	projection    StatusProjection
	canonical     []byte
	wireDigest    [sha256.Size]byte
	canonicalHash [sha256.Size]byte
	wire          statusWireInspection
}

type statusWireInspection struct {
	disposition  string
	declarations []byte
}

func newStatusIngestion(request Request) (statusIngestion, error) {
	request.Data = append([]byte(nil), request.Data...)
	request.SignerCertificateDER = append([]byte(nil), request.SignerCertificateDER...)
	input := statusIngestion{request: request, wireDigest: sha256.Sum256(request.Data)}
	input.wire = inspectC2StatusWire(request.Data)
	canonical, err := canonicalStatusReport(request.Data)
	if err != nil {
		return statusIngestion{}, err
	}
	projection, err := ProjectStatusReport(canonical)
	if err != nil {
		return statusIngestion{}, err
	}
	input.canonical, input.projection = canonical, projection
	input.canonicalHash = sha256.Sum256(canonical)
	return input, nil
}

// An inspection refusal is deliberately NOT an ingestion error. Global status
// storage/projection, including A/B/A, keeps its existing behavior.
func inspectC2StatusWire(raw []byte) statusWireInspection {
	refused := func(reason string) statusWireInspection { return statusWireInspection{disposition: reason} }
	if len(raw) > maxReportBytes || !json.Valid(raw) || !utf8.Valid(raw) || !statusWireUnicode(raw) {
		return refused("invalid-wire")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := readStatusWireValue(decoder, 0)
	if err != nil {
		return refused("ambiguous-wire")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return refused("invalid-wire")
	}
	report, ok := value.(map[string]any)
	if !ok || len(report) != 3 || report["FullReport"] != true {
		return refused("incomplete-report")
	}
	items, ok := report["StatusItems"].(map[string]any)
	if !ok || len(items) > maxStatusItems {
		return refused("incomplete-report")
	}
	reportedErrors, ok := report["Errors"].([]any)
	if !ok {
		return refused("invalid-errors")
	}
	names := statusItems().names
	for _, entry := range reportedErrors {
		object, ok := entry.(map[string]any)
		if !ok || !onlyStatusWireKeys(object, "StatusItem", "Reasons") {
			return refused("invalid-errors")
		}
		path, ok := object["StatusItem"].(string)
		if !ok || path == "" || path != strings.TrimSpace(path) || strings.Contains(path, "..") {
			return refused("invalid-errors")
		}
		if reasons, present := object["Reasons"]; present && !validStatusWireReasons(reasons, true) {
			return refused("invalid-errors")
		}
		if declarationStatusError(path) {
			return refused("declaration-error")
		}
		known := false
		for name := range names {
			if path == name || strings.HasPrefix(path, name+".") || strings.HasPrefix(path, name+"[") {
				known = true
				break
			}
		}
		if !known {
			return refused("invalid-errors")
		}
	}
	var declaration any
	count := 0
	ambiguous := false
	var walk func(string, any)
	walk = func(path string, value any) {
		if path == "management.declarations" {
			count++
			declaration = value
			return
		}
		if strings.HasPrefix(strings.ToLower(path), "management.declarations") {
			ambiguous = true
			return
		}
		// Do not reinterpret object contents inside another real status item
		// as nested status paths.
		if _, known := names[path]; known {
			return
		}
		if object, ok := value.(map[string]any); ok {
			for key, child := range object {
				// Top-level keys already entered walk below. Even an empty
				// parent is a segment, as in ProjectStatusReport's join.
				walk(path+"."+key, child)
			}
		}
	}
	for key, value := range items {
		walk(key, value)
	}
	if ambiguous || count != 1 {
		return refused("ambiguous-declarations")
	}
	object, ok := declaration.(map[string]any)
	if !ok || len(object) != 4 {
		return refused("incomplete-declarations")
	}
	seen := map[string]bool{}
	for _, category := range []string{"activations", "configurations", "assets", "management"} {
		entries, ok := object[category].([]any)
		if !ok {
			return refused("incomplete-declarations")
		}
		for _, entry := range entries {
			item, ok := entry.(map[string]any)
			if !ok || !onlyStatusWireKeys(item, "identifier", "server-token", "active", "valid", "reasons") {
				return refused("invalid-declaration")
			}
			identifier, identifierOK := item["identifier"].(string)
			token, tokenOK := item["server-token"].(string)
			_, activeOK := item["active"].(bool)
			valid, validOK := item["valid"].(string)
			if !identifierOK || identifier == "" || !tokenOK || token == "" || !activeOK || !validOK || (valid != "valid" && valid != "invalid" && valid != "unknown") || seen[identifier] {
				return refused("invalid-declaration")
			}
			seen[identifier] = true
			if reasons, present := item["reasons"]; present && !validStatusWireReasons(reasons, false) {
				return refused("invalid-declaration")
			}
		}
	}
	encoded, err := json.Marshal(object)
	if err != nil || len(encoded) > maxFactValueBytes {
		return refused("incomplete-declarations")
	}
	return statusWireInspection{disposition: "complete", declarations: encoded}
}

func declarationStatusError(path string) bool {
	folded := strings.ToLower(path)
	return folded == "management" || folded == "management.declarations" ||
		strings.HasPrefix(folded, "management.declarations.") || strings.HasPrefix(folded, "management.declarations[")
}

func onlyStatusWireKeys(object map[string]any, keys ...string) bool {
	for key := range object {
		found := false
		for _, expected := range keys {
			if key == expected {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func validStatusWireReasons(value any, upper bool) bool {
	reasons, ok := value.([]any)
	if !ok {
		return false
	}
	code, description, details := "code", "description", "details"
	if upper {
		code, description, details = "Code", "Description", "Details"
	}
	for _, entry := range reasons {
		object, ok := entry.(map[string]any)
		if !ok || !onlyStatusWireKeys(object, code, description, details) {
			return false
		}
		if text, ok := object[code].(string); !ok || text == "" {
			return false
		}
		if value, present := object[description]; present {
			if _, ok := value.(string); !ok {
				return false
			}
		}
		if value, present := object[details]; present {
			if _, ok := value.(map[string]any); !ok {
				return false
			}
		}
	}
	return true
}

var errStatusWire = errors.New("ambiguous or unbounded status wire")

// No map assignment occurs until the decoded member name has been checked.
// Reuse existing status bounds; no new wire budget is introduced here.
func readStatusWireValue(decoder *json.Decoder, depth int) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, errStatusWire
	}
	delimiter, compound := token.(json.Delim)
	if !compound {
		return token, nil
	}
	if depth > maxKeyDepth {
		return nil, errStatusWire
	}
	switch delimiter {
	case '{':
		object := map[string]any{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, errStatusWire
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, errStatusWire
			}
			if _, duplicate := object[key]; duplicate {
				return nil, errStatusWire
			}
			child, err := readStatusWireValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			object[key] = child
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return nil, errStatusWire
		}
		return object, nil
	case '[':
		array := []any{}
		for decoder.More() {
			if len(array) >= maxArrayItems {
				return nil, errStatusWire
			}
			child, err := readStatusWireValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			array = append(array, child)
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return nil, errStatusWire
		}
		return array, nil
	default:
		return nil, errStatusWire
	}
}

// encoding/json replaces invalid surrogate escapes. Check their original
// spelling, respecting escaped backslashes, before decoded-key comparisons.
func statusWireUnicode(raw []byte) bool {
	inString := false
	for i := 0; i < len(raw); i++ {
		if raw[i] == '"' {
			inString = !inString
			continue
		}
		if !inString || raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		value, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if value >= 0xdc00 && value <= 0xdfff {
			return false
		}
		if value < 0xd800 || value > 0xdbff {
			continue
		}
		if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
			return false
		}
		low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}
