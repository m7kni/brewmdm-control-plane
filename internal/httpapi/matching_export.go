package httpapi

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/csvtext"
	"github.com/m7kni/brewmdm-control-plane/internal/export"
)

const (
	matchingColumnsHeader = "BrewMDM-Export-Columns"
	// Limit database work independently of file size: a narrow projection can
	// emit almost no bytes per row. This is an internal per-request budget.
	matchingReadPageBudget = 100
)

// Only table facts are selectable. In particular, projected device status
// payloads, operation creators and output, directory subjects and group rules
// cannot enter a cell, even if a list response grows new fields.
var (
	deviceCSVColumns       = []string{"id", "name", "platform", "placement", "authorityStatus", "liveness", "lastSeenAt", "createdAt", "retiredAt", "updateRing", "facts.osVersion", "mdmEnrolment.status"}
	scopedDeviceCSVColumns = []string{"id", "platform", "authorityStatus", "liveness", "lastSeenAt", "createdAt", "retiredAt", "mdmEnrolment.status"}
	packageCSVColumns      = []string{"identity", "kind", "devicesInstalled", "outdatedDevices", "installation", "dependencyCount", "dependentCount", "asOf"}
	operationCSVColumns    = []string{"operationId", "operation.kind", "operation.target.kind", "operation.target.identity", "state", "createdAt", "targetCounts.queued", "targetCounts.offered", "targetCounts.acknowledged", "targetCounts.running", "targetCounts.succeeded", "targetCounts.failed", "targetCounts.cancelled", "targetCounts.expired", "targetCounts.targetAuthorityRevoked"}
	peopleCSVColumns       = []string{"displayName", "userName", "provider", "directoryActive", "currentDevices"}
	groupCSVColumns        = []string{"name", "id", "kind", "description", "currentRevision", "memberCount", "endpointCount", "updatedAt"}
)

func wantsMatchingCSV(r *http.Request) bool {
	return exactSingletonHeader(r, "Accept", "text/csv")
}

type matchingPage[T any] struct {
	items  []T
	next   *string
	capped bool
	// Keep the source page intact: even a fully hidden page can advance its cursor.
	exclude func(T) bool
}

// writeMatchingCSV starts from the same first-page query as the list route.
// It spools up to the route's existing response budget so a refused later
// page cannot produce a successful partial download. Only the server supplies the
// continuation cursor. Once complete, the CSV is sent with its final count.
func writeMatchingCSV[T any](w http.ResponseWriter, r *http.Request, model, initialCursor string, limit uint64, allowed []string, read func(string) (matchingPage[T], error), failure func(http.ResponseWriter, error)) {
	// URL.Query silently discards malformed fields on some list routes. An
	// export must not continue with a broader set after discarding a filter.
	if _, err := url.ParseQuery(r.URL.RawQuery); err != nil {
		scopedInvalid(w)
		return
	}
	columns := allowed
	if values := r.Header.Values(matchingColumnsHeader); len(values) != 0 {
		if len(values) != 1 {
			scopedInvalid(w)
			return
		}
		columns = strings.SplitN(values[0], ",", len(allowed)+1)
	}
	if initialCursor != "" || len(columns) > len(allowed) || !validMatchingColumns(columns, allowed) {
		scopedInvalid(w)
		return
	}
	var output, line bytes.Buffer
	writer := csv.NewWriter(&line)
	appendRecord := func(record []string) bool {
		line.Reset()
		// Preserve a single blank cell and avoid splitting text in locales
		// that treat a semicolon or tab as a field separator.
		if len(record) == 1 && record[0] == "" || slices.ContainsFunc(record, func(cell string) bool {
			return strings.ContainsAny(cell, ";\t")
		}) {
			line.WriteString(csvtext.QuotedRecord(record))
		} else {
			if err := writer.Write(record); err != nil {
				return false
			}
			writer.Flush()
		}
		// #nosec G115 -- buffer lengths are non-negative and output stays at or below limit.
		if writer.Error() != nil || uint64(line.Len()) > limit-uint64(output.Len()) {
			return false
		}
		_, _ = line.WriteTo(&output)
		return true
	}
	if !appendRecord(columns) {
		writeFailure(w, FailureSet{Dependency: export.ErrUnavailable})
		return
	}
	cursor := ""
	rows := 0
	capped := false
pages:
	for pagesRead := 1; ; pagesRead++ {
		if r.Context().Err() != nil {
			return
		}
		page, err := read(cursor)
		if err != nil {
			failure(w, err)
			return
		}
		for _, item := range page.items {
			if page.exclude != nil && page.exclude(item) {
				continue
			}
			record, err := matchingRecord(item, columns)
			if err != nil {
				writeFailure(w, FailureSet{Dependency: export.ErrUnavailable})
				return
			}
			if !appendRecord(record) {
				capped = true
				break pages
			}
			rows++
		}
		if page.next == nil || page.capped {
			capped = page.capped
			break
		}
		if len(page.items) == 0 || *page.next == "" || *page.next == cursor {
			writeFailure(w, FailureSet{Dependency: export.ErrUnavailable})
			return
		}
		if pagesRead == matchingReadPageBudget {
			capped = true
			break
		}
		cursor = *page.next
	}
	if r.Context().Err() != nil {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", "Accept, "+matchingColumnsHeader)
	w.Header().Set("Content-Length", strconv.Itoa(output.Len()))
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", "attachment; filename="+model+"-matching.csv")
	w.Header().Set("BrewMDM-Export-Rows", strconv.Itoa(rows))
	w.Header().Set("BrewMDM-Export-Capped", strconv.FormatBool(capped))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, &output)
}

func validMatchingColumns(columns, allowed []string) bool {
	for index, column := range columns {
		if !slices.Contains(allowed, column) || slices.Contains(columns[:index], column) {
			return false
		}
	}
	return true
}

func matchingRecord[T any](item T, columns []string) ([]string, error) {
	raw, err := json.Marshal(item)
	if err != nil {
		return nil, err
	}
	var fields map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&fields); err != nil {
		return nil, err
	}
	record := make([]string, len(columns))
	for index, column := range columns {
		var value any = fields
		for _, key := range strings.Split(column, ".") {
			object, _ := value.(map[string]any)
			value = object[key]
		}
		switch cell := value.(type) {
		case nil:
		case string:
			record[index] = csvtext.Guard(cell)
		case bool:
			record[index] = strconv.FormatBool(cell)
		case json.Number:
			record[index] = cell.String()
		default:
			return nil, export.ErrUnavailable
		}
	}
	return record, nil
}
