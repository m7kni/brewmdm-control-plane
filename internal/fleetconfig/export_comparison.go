package fleetconfig

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// ExportComparisonRequest carries the two unmodified JSON export responses.
// Keeping them as strings lets the existing transport decoder check the exact
// bytes, including duplicate fields that a browser JSON parser would discard.
type ExportComparisonRequest struct {
	Preprod string
	Prod    string
}

// DecodeExportComparison recognises the closed, offline variant of plan.
func DecodeExportComparison(raw []byte) (ExportComparisonRequest, bool) {
	if !boundsAvailable() || uint64(len(raw)) > fleetBounds.TransportBytes {
		return ExportComparisonRequest{}, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if !transportDelimiter(decoder, '{') {
		return ExportComparisonRequest{}, false
	}
	var request ExportComparisonRequest
	for range 2 {
		token, err := decoder.Token()
		if err != nil {
			return ExportComparisonRequest{}, false
		}
		var destination *string
		switch token {
		case "preprod":
			destination = &request.Preprod
		case "prod":
			destination = &request.Prod
		default:
			return ExportComparisonRequest{}, false
		}
		if *destination != "" {
			return ExportComparisonRequest{}, false
		}
		value, err := decoder.Token()
		text, ok := value.(string)
		if err != nil || !ok || text == "" {
			return ExportComparisonRequest{}, false
		}
		*destination = text
	}
	if !transportDelimiter(decoder, '}') || !utf8.Valid(raw) || !validSurrogates(raw) {
		return ExportComparisonRequest{}, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ExportComparisonRequest{}, false
	}
	return request, true
}

// ExportComparison reports what the files list, never an apply plan or live state.
type ExportComparison struct {
	SourceRevision string                `json:"sourceRevision"`
	ComparedAt     string                `json:"comparedAt"`
	Resources      []ExportComparisonRow `json:"resources"`
}

// ExportComparisonRow compares canonical resources by kind and stable key. A
// resource missing from a file is not listed; it does not imply deletion.
type ExportComparisonRow struct {
	Kind       string `json:"kind"`
	Key        string `json:"key"`
	Preprod    string `json:"preprod"`
	Prod       string `json:"prod"`
	Comparison string `json:"comparison"`
}

// ExportScopeMismatch carries a public explanation based only on validated scope selectors.
type ExportScopeMismatch struct{ cause string }

func (e ExportScopeMismatch) Error() string { return e.cause }

// CompareExports validates the two inputs without loading or modifying live
// configuration. The recorded revision and scope must match; neither is verified with Git.
func (service *Service) CompareExports(request ExportComparisonRequest) (ExportComparison, error) {
	codec := Codec{Limits: service.limits}
	preprod, err := codec.decodeComparisonExport(request.Preprod)
	if err != nil {
		return ExportComparison{}, err
	}
	prod, err := codec.decodeComparisonExport(request.Prod)
	if err != nil {
		return ExportComparison{}, err
	}
	if preprod.Fleet.SourceRevision != prod.Fleet.SourceRevision {
		return ExportComparison{}, invalid()
	}
	preprodScope, prodScope := preprod.Fleet.Scope, prod.Fleet.Scope
	// The codec has already sorted and checked both selector sets.
	if preprodScope.Mode != prodScope.Mode || !slices.Equal(preprodScope.Kinds, prodScope.Kinds) || !slices.Equal(preprodScope.Keys, prodScope.Keys) {
		const prefix, middle, suffix = "Export scopes differ. Preprod: ", "; prod: ", ". Choose exports with the same scope."
		// Preserve the existing cause limit and leave room to name selectors on both sides.
		limit := (int(fleetBounds.GeneralStringUTF8Bytes) - len(prefix+middle+suffix)) / 2 // #nosec G115 -- limits authorities reject values at or above MaxInt64.
		preprodOnly := exportScopeDifference(preprodScope, prodScope, limit)
		prodOnly := exportScopeDifference(prodScope, preprodScope, limit)
		return ExportComparison{}, ExportScopeMismatch{cause: prefix + preprodOnly + middle + prodOnly + suffix}
	}
	type identity struct{ kind, key string }
	pairs := make(map[identity][2]Document)
	for i, bundle := range []ValidatedBundle{preprod, prod} {
		for _, doc := range bundle.Documents {
			r := doc.Resource
			switch r.Kind {
			case "ADEProfile", "DynamicGroup", "StaticGroup", "MDMProfile", "MDMEditorProfile":
				id := identity{r.Kind, r.Key}
				pair := pairs[id]
				pair[i] = doc
				pairs[id] = pair
			}
		}
	}
	rows := make([]ExportComparisonRow, 0, len(pairs))
	for id, pair := range pairs {
		left, right := pair[0], pair[1]
		row := ExportComparisonRow{id.kind, id.key, left.Resource.DesiredState, right.Resource.DesiredState, "same"}
		switch {
		case left.Canonical == nil:
			row.Preprod, row.Comparison = "not-listed", "prod-only"
		case right.Canonical == nil:
			row.Prod, row.Comparison = "not-listed", "preprod-only"
		case !bytes.Equal(left.Canonical, right.Canonical):
			row.Comparison = "different"
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Kind != rows[j].Kind {
			return rows[i].Kind < rows[j].Kind
		}
		return rows[i].Key < rows[j].Key
	})
	return ExportComparison{SourceRevision: preprod.Fleet.SourceRevision, ComparedAt: time.Now().UTC().Format(time.RFC3339Nano), Resources: rows}, nil
}

func exportScopeDifference(scope, other Scope, limit int) string {
	if scope.Mode == "complete" {
		return "complete"
	}
	var prefix, suffix string
	if other.Mode == "complete" {
		prefix, suffix = "partial (", ")"
	}
	const more = ", and more"
	size := len(prefix + suffix + more)
	var names []string
	for _, group := range []struct {
		label          string
		selected, peer []string
	}{{"kind ", scope.Kinds, other.Kinds}, {"key ", scope.Keys, other.Keys}} {
		for _, value := range group.selected {
			if _, shared := slices.BinarySearch(group.peer, value); shared {
				continue
			}
			size += len(", ") + len(group.label) + len(value)
			if size > limit {
				return prefix + strings.Join(names, ", ") + more + suffix
			}
			names = append(names, group.label+value)
		}
	}
	if len(names) == 0 {
		return "no additional selectors"
	}
	return prefix + strings.Join(names, ", ") + suffix
}

func (codec Codec) decodeComparisonExport(raw string) (ValidatedBundle, error) {
	request, metadata, err := decodeEnvelope([]byte(raw), []string{"apiVersion", "bundleDigest"})
	if err != nil {
		return ValidatedBundle{}, err
	}
	if metadata["apiVersion"] != APIVersion || !digestPattern.MatchString(metadata["bundleDigest"]) {
		return ValidatedBundle{}, invalid()
	}
	input, err := request.input()
	if err != nil {
		return ValidatedBundle{}, err
	}
	bundle, err := codec.DecodeAndCanonicalize(input)
	if err != nil {
		return ValidatedBundle{}, err
	}
	if bundle.BundleDigest != metadata["bundleDigest"] {
		return ValidatedBundle{}, invalid()
	}
	return bundle, nil
}
