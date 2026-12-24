package baseline

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
)

// ExportFormat and DiffFormat version the owner-facing documents.
const (
	ExportFormat = "brewmdm.macos-baseline.export.v1"
	DiffFormat   = "brewmdm.macos-baseline.diff.v1"
)

// ExportRow is the allowlisted projection of one row. Every field is a typed
// manifest or evaluation field from a closed vocabulary: no binding value, raw
// payload, identifier, path, address or credential reference value can reach it.
type ExportRow struct {
	Key          string      `json:"key"`
	Family       string      `json:"family"`
	Disposition  Disposition `json:"disposition,omitempty"`
	Reason       string      `json:"reason,omitempty"`
	Desired      Desired     `json:"desired,omitempty"`
	Route        Route       `json:"route"`
	PayloadType  string      `json:"payloadType,omitempty"`
	Channel      string      `json:"channel,omitempty"`
	Placeholders []string    `json:"placeholders,omitempty"`
	State        State       `json:"state"`
	Refusals     []string    `json:"refusals,omitempty"`
	Evidence     []string    `json:"evidence,omitempty"`
}

// ExportDocument is one template's deterministic export.
type ExportDocument struct {
	Format          string      `json:"format"`
	Revision        string      `json:"revision"`
	Digest          string      `json:"digest"`
	Template        Template    `json:"template"`
	BindingRevision *int64      `json:"bindingRevision,omitempty"`
	Rows            []ExportRow `json:"rows"`
}

// ExportFilename is the download name for a template export.
func ExportFilename(m Manifest, template Template) (string, error) {
	if !revisionPattern.MatchString(m.Revision) || !template.valid() {
		return "", errors.New("baseline export name needs a valid revision and template")
	}
	return fmt.Sprintf("brewmdm-macos-baseline-%s-%s.json", m.Revision, template), nil
}

// DiffFilename is the download name for a diff of two validated revisions.
func DiffFilename(from, to Manifest) (string, error) {
	if !revisionPattern.MatchString(from.Revision) || !revisionPattern.MatchString(to.Revision) {
		return "", errors.New("baseline diff name needs valid revisions")
	}
	return fmt.Sprintf("brewmdm-macos-baseline-diff-%s-to-%s.json", from.Revision, to.Revision), nil
}

func encodeDocument(document any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(document); err != nil {
		return nil, errors.New("encode baseline document")
	}
	return buffer.Bytes(), nil
}

func staticState(row Row) State {
	switch {
	case row.Disposition == DispositionUnsupported:
		return StateUnsupported
	case row.Disposition == DispositionScopedException && row.Exception.Desired == DesiredAbsent:
		return StateExcluded
	case row.Disposition == DispositionScopedException:
		return StateReduced
	default:
		return StateDesired
	}
}

// Export projects one template of a validated manifest, optionally with an
// evaluation of that exact manifest revision, into deterministic bytes. A
// same-revision, same-evaluation export is byte stable.
func Export(m Manifest, template Template, evaluation *Evaluation) ([]byte, error) {
	if !template.valid() {
		return nil, errors.New("baseline export template is unknown")
	}
	if problems := ValidateManifest(m); len(problems) > 0 {
		return nil, errors.New("baseline export refuses an invalid manifest")
	}
	digest, err := m.Digest()
	if err != nil {
		return nil, err
	}
	document := ExportDocument{Format: ExportFormat, Revision: m.Revision, Digest: digest, Template: template, Rows: []ExportRow{}}
	results := map[string]RowResult{}
	if evaluation != nil {
		if evaluation.ManifestDigest != digest || evaluation.ManifestRevision != m.Revision || evaluation.Template != template {
			return nil, errors.New("baseline export evaluation is for a different revision or template")
		}
		revision := evaluation.BindingRevision
		document.BindingRevision = &revision
		if !evaluation.sealed || evaluation.bindingDigest == "" {
			return nil, errors.New("baseline export evaluation was not produced by Evaluate")
		}
		if evaluation.refusalCount != len(evaluation.Refusals()) {
			return nil, errors.New("baseline export evaluation was altered after Evaluate")
		}
		for _, result := range evaluation.rows {
			if !result.State.known() {
				return nil, errors.New("baseline export evaluation carries an unknown state")
			}
			for _, refusal := range result.Refusals {
				if !refusal.safe(result.Row) {
					return nil, errors.New("baseline export evaluation carries a refusal outside the closed vocabulary")
				}
			}
			if _, repeated := results[result.Row]; repeated {
				return nil, errors.New("baseline export evaluation repeats a row")
			}
			results[result.Row] = result
		}
		// Evaluate yields exactly one result per template row, plus an optional
		// binding row. Anything else was not produced by Evaluate on this manifest.
		expected := len(m.RowsFor(template))
		if _, hasBinding := results["binding"]; hasBinding {
			expected++
		}
		if len(results) != expected {
			return nil, errors.New("baseline export evaluation does not cover exactly the manifest rows")
		}
		for _, row := range m.RowsFor(template) {
			if _, ok := results[row.Key]; !ok {
				return nil, errors.New("baseline export evaluation does not cover exactly the manifest rows")
			}
		}
	}
	for _, row := range m.RowsFor(template) {
		exported := ExportRow{
			Key: row.Key, Family: row.Family, Disposition: row.Disposition, Route: row.Route,
			PayloadType: row.PayloadType, Channel: row.Channel, Placeholders: row.PlaceholderNames(), State: staticState(row),
		}
		if row.Exception != nil {
			exported.Reason, exported.Desired = row.Exception.Reason, row.Exception.Desired
		}
		if row.Unsupported != nil {
			exported.Reason = row.Unsupported.Reason
		}
		if result, ok := results[row.Key]; ok {
			exported.State = result.State
			for _, refusal := range result.Refusals {
				exported.Refusals = append(exported.Refusals, refusalCode(refusal))
			}
			for _, id := range result.Evidence {
				if !evidencePattern.MatchString(id) {
					return nil, ErrEvidenceID
				}
			}
			exported.Evidence = slices.Clone(result.Evidence)
		}
		document.Rows = append(document.Rows, exported)
	}
	if result, ok := results["binding"]; ok {
		exported := ExportRow{Key: "binding", Family: "binding", Route: RouteNone, State: StateBlocked}
		for _, refusal := range result.Refusals {
			exported.Refusals = append(exported.Refusals, refusalCode(refusal))
		}
		document.Rows = append(document.Rows, exported)
	}
	return encodeDocument(document)
}

func refusalCode(refusal Refusal) string {
	code := string(refusal.Outcome) + ":" + refusal.Reason
	if refusal.Detail != "" {
		code += ":" + refusal.Detail
	}
	return code
}

// DiffEntry is one added, changed or withdrawn row between two revisions.
// Changed rows list field names only, never old or new values.
type DiffEntry struct {
	Key    string      `json:"key"`
	Change string      `json:"change"`
	Fields []string    `json:"fields,omitempty"`
	From   Disposition `json:"from,omitempty"`
	To     Disposition `json:"to,omitempty"`
}

// DiffRevision identifies one side of a diff.
type DiffRevision struct {
	Revision string `json:"revision"`
	Digest   string `json:"digest"`
}

// DiffDocument compares two immutable revisions, exceptions included.
type DiffDocument struct {
	Format  string       `json:"format"`
	From    DiffRevision `json:"from"`
	To      DiffRevision `json:"to"`
	Entries []DiffEntry  `json:"entries"`
}

// Diff compares two validated revisions and returns deterministic bytes.
func Diff(from, to Manifest) ([]byte, error) {
	for _, m := range []Manifest{from, to} {
		if problems := ValidateManifest(m); len(problems) > 0 {
			return nil, errors.New("baseline diff refuses an invalid manifest")
		}
	}
	fromDigest, err := from.Digest()
	if err != nil {
		return nil, err
	}
	toDigest, err := to.Digest()
	if err != nil {
		return nil, err
	}
	document := DiffDocument{Format: DiffFormat, From: DiffRevision{Revision: from.Revision, Digest: fromDigest}, To: DiffRevision{Revision: to.Revision, Digest: toDigest}, Entries: []DiffEntry{}}
	old := map[string]Row{}
	for _, row := range from.canonical().Rows {
		old[row.Key] = row
	}
	seen := map[string]bool{}
	for _, row := range to.canonical().Rows {
		seen[row.Key] = true
		previous, existed := old[row.Key]
		if !existed {
			document.Entries = append(document.Entries, DiffEntry{Key: row.Key, Change: "added", To: row.Disposition})
			continue
		}
		if fields := changedFields(previous, row); len(fields) > 0 {
			document.Entries = append(document.Entries, DiffEntry{Key: row.Key, Change: "changed", Fields: fields, From: previous.Disposition, To: row.Disposition})
		}
	}
	for _, row := range from.canonical().Rows {
		if !seen[row.Key] {
			document.Entries = append(document.Entries, DiffEntry{Key: row.Key, Change: "withdrawn", From: row.Disposition})
		}
	}
	slices.SortFunc(document.Entries, func(a, b DiffEntry) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})
	return encodeDocument(document)
}

// changedFields names every differing Row field by its JSON name.
func changedFields(a, b Row) []string {
	var fields []string
	left, right := reflect.ValueOf(a), reflect.ValueOf(b)
	rowType := left.Type()
	for i := range rowType.NumField() {
		if !reflect.DeepEqual(left.Field(i).Interface(), right.Field(i).Interface()) {
			name, _, _ := bytes.Cut([]byte(rowType.Field(i).Tag.Get("json")), []byte(","))
			fields = append(fields, string(name))
		}
	}
	return fields
}
