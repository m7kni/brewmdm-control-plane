package report

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// rowSource gives a report's rows in order, from the snapshot that it was made
// in. It may be read more than once and gives the same rows each time. emit
// must not use the transaction.
type rowSource func(emit func(Row) error) error

// sliceRows is the source of rows that are already in memory.
func sliceRows(rows []Row) rowSource {
	return func(emit func(Row) error) error {
		for _, item := range rows {
			if err := emit(item); err != nil {
				return err
			}
		}
		return nil
	}
}

// joinRows gives the rows of each source in turn.
func joinRows(sources ...rowSource) rowSource {
	return func(emit func(Row) error) error {
		for _, source := range sources {
			if err := source(emit); err != nil {
				return err
			}
		}
		return nil
	}
}

// queryRows gives one row for each row of a query.
func queryRows(query func() (pgx.Rows, error), scan func(pgx.Rows) (Row, error)) rowSource {
	return func(emit func(Row) error) error {
		result, err := query()
		if err != nil {
			return err
		}
		defer result.Close()
		for result.Next() {
			item, err := scan(result)
			if err != nil {
				return err
			}
			if err := emit(item); err != nil {
				return err
			}
		}
		return result.Err()
	}
}

var errStopRows = errors.New("no more report rows are wanted")

// withSnapshot opens one read-only snapshot and passes the report's envelope,
// without rows, and its row source. Both are valid only inside use.
func (generator *PostgreSQLGenerator) withSnapshot(ctx context.Context, input Inputs, use func(Document, rowSource) error) error {
	return generator.withReport(ctx, input, reportRows, use)
}

type readRows func(context.Context, pgx.Tx, Inputs) (rowSource, error)

func (generator *PostgreSQLGenerator) withReport(ctx context.Context, input Inputs, read readRows, use func(Document, rowSource) error) error {
	if generator == nil || generator.pool == nil || ctx == nil || !validInputs(input) {
		return ErrInvalidInput
	}
	err := withReadOnlyTx(ctx, generator.pool, func(tx pgx.Tx) error {
		if actor, ok := auth.AdmittedAgent(ctx); ok && input.Type != CustomAttributes {
			if err := auth.RequireAgentGrant(ctx, tx, actor, authz.ReportsRead, false); err != nil {
				return err
			}
		}
		document := Document{Type: input.Type, Window: utcWindow(input.Window), GeneratedAt: input.GeneratedAt.UTC(), Availability: Availability{Complete: true}, Rows: []Row{}}
		var err error
		if input.Type != TitlePatch && input.Type != CustomAttributes {
			if document.Availability, err = reportAvailability(ctx, tx, input); err != nil {
				return err
			}
		}
		source, err := read(ctx, tx, input)
		if err != nil {
			return err
		}
		if input.Type == CompliancePosture {
			if document.DevicePosture, err = readDevicePosture(ctx, tx, input.GeneratedAt, generator.maxRows); err != nil {
				return err
			}
		}
		return use(document, func(emit func(Row) error) error {
			index := 0
			return source(func(item Row) error {
				if err := validateRow(index, item); err != nil {
					return err
				}
				index++
				return emit(item)
			})
		})
	})
	if err == nil || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrGap) || errors.Is(err, errReportTitleNotFound) ||
		input.Type == CustomAttributes && errors.Is(err, auth.ErrSessionUnavailable) {
		return err
	}
	return ErrUnavailable
}

func reportRows(ctx context.Context, tx pgx.Tx, input Inputs) (rowSource, error) {
	switch input.Type {
	case CompliancePosture:
		return compliancePosture(ctx, tx, input.Window)
	case SoftwareInventory:
		return softwareInventory(ctx, tx)
	case PolicyViolations:
		return policyViolations(ctx, tx)
	case OperationOutcomes:
		return operationOutcomes(ctx, tx, input.Window), nil
	case EndpointUpdateVariants:
		return endpointUpdateVariants(ctx, tx), nil
	case PatchCompliance:
		return patchCompliance(ctx, tx, input.Window, input.GeneratedAt.UTC())
	case TitlePatch:
		return titlePatch(ctx, tx, input.TitleID, input.GeneratedAt.UTC())
	case CustomAttributes:
		return customAttributeReport(ctx, tx)
	default:
		return nil, ErrInvalidInput
	}
}

// detailRowKinds are the per-device and per-time rows that another row of the
// same report already counts.
var detailRowKinds = map[string]bool{
	"required-absent": true, "present-not-allowed": true, "overdue-finding": true, "trend": true, "target-outcome": true,
}

// Generate returns the report for a scheduled digest. A report of more rows
// than the maximum keeps its counts, without the rows that they count, and
// says so in RowsOmitted: a large fleet must not stop the digest.
func (generator *PostgreSQLGenerator) Generate(ctx context.Context, input Inputs) (Document, error) {
	var document Document
	err := generator.withSnapshot(ctx, input, func(envelope Document, source rowSource) error {
		document = envelope
		err := source(func(item Row) error {
			if document.RowsOmitted && detailRowKinds[item["kind"].(string)] {
				return nil
			}
			if len(document.Rows) == generator.maxRows && !document.RowsOmitted {
				document.RowsOmitted = true
				kept := make([]Row, 0)
				for _, earlier := range document.Rows {
					if !detailRowKinds[earlier["kind"].(string)] {
						kept = append(kept, earlier)
					}
				}
				document.Rows = kept
				if detailRowKinds[item["kind"].(string)] {
					return nil
				}
			}
			if len(document.Rows) == generator.maxRows {
				return errStopRows
			}
			document.Rows = append(document.Rows, item)
			return nil
		})
		if errors.Is(err, errStopRows) {
			// Half the counts would give a wrong total, so there is none.
			document.Rows = nil
			return nil
		}
		return err
	})
	if err != nil {
		return Document{}, err
	}
	return document, nil
}

// PageBounds limit one JSON answer. A page always has at least one row, so
// that a reader who follows the cursor comes to the end.
type PageBounds struct {
	Rows  int
	Bytes uint64
}

// Rows are individually marshalled in the page loop. Encode the fields on
// either side separately so encoding/json need not parse a large page again.
type pageHeader struct {
	Type         Type         `json:"type"`
	Window       Window       `json:"window"`
	GeneratedAt  time.Time    `json:"generatedAt"`
	Availability Availability `json:"availability"`
}

type pageTrailer struct {
	DevicePosture *DevicePostureSnapshot `json:"devicePosture,omitempty"`
	NextCursor    string                 `json:"nextCursor,omitempty"`
}

const customAttributesContinueNotice = "This page is not the whole snapshot. The next page continues it, and the CSV has every row."

// Page returns one encoded JSON page. An empty cursor starts the report; the
// answer names the next cursor only when more rows follow.
func (generator *PostgreSQLGenerator) Page(ctx context.Context, input Inputs, encodedCursor string, bounds PageBounds) ([]byte, error) {
	cursor := pageCursor{scope: cursorScope(input)}
	if encodedCursor != "" {
		var ok bool
		if cursor, ok = decodePageCursor(encodedCursor, cursor.scope); !ok || cursor.generatedAt.After(input.GeneratedAt) {
			return nil, ErrInvalidInput
		}
		input.GeneratedAt = cursor.generatedAt
	}
	if generator == nil || bounds.Rows <= 0 || bounds.Bytes == 0 {
		return nil, ErrInvalidInput
	}
	bounds.Rows = min(bounds.Rows, generator.maxRows)
	cursor.generatedAt = input.GeneratedAt
	var body []byte
	read := reportRows
	var overdue []overdueFinding
	if input.Type == PatchCompliance {
		read = func(ctx context.Context, tx pgx.Tx, input Inputs) (rowSource, error) {
			var rows []Row
			var err error
			rows, overdue, err = patchRows(ctx, tx, input.Window, input.GeneratedAt.UTC())
			return sliceRows(rows), err
		}
	}
	err := generator.withReport(ctx, input, read, func(envelope Document, source rowSource) error {
		var err error
		body, err = encodePageRows(envelope, source, overdue, cursor, bounds)
		return err
	})
	if err != nil {
		return nil, err
	}
	return body, nil
}

// encodePage encodes the rows after the cursor, as many as fit.
func encodePage(envelope Document, source rowSource, cursor pageCursor, bounds PageBounds) ([]byte, error) {
	return encodePageRows(envelope, source, nil, cursor, bounds)
}

func encodePageRows(envelope Document, source rowSource, overdue []overdueFinding, cursor pageCursor, bounds PageBounds) ([]byte, error) {
	var rows bytes.Buffer
	var ends []int
	var keys []string // One more than the rows when another row follows.
	more, previous := false, ""
	exact := cursor.exact()
	emit := func(key string, item any) error {
		if key < previous {
			return fmt.Errorf("%s rows are not in the order of their keys", envelope.Type)
		}
		previous = key
		// A cut key stands for a run of rows that share it. The place is after
		// the row that the digest names. When that row is gone, the place is the
		// start of the run: rows can come twice there, and none is lost.
		sharesCut := !exact && strings.HasPrefix(key, cursor.after)
		switch {
		case sharesCut && sha256.Sum256([]byte(key)) == cursor.digest:
			rows.Reset()
			ends, keys, more = nil, nil, false
			return nil
		case !sharesCut && key <= cursor.after:
			return nil
		case more && sharesCut:
			return nil // The page is full, but the named row can still follow.
		case more:
			return errStopRows
		}
		raw, err := json.Marshal(item)
		if err != nil {
			return err
		}
		keys = append(keys, key)
		if len(ends) == bounds.Rows || len(ends) > 0 && uint64(rows.Len()+len(raw)) >= bounds.Bytes { // #nosec G115 -- lengths are not negative.
			more = true
			if sharesCut {
				return nil
			}
			return errStopRows
		}
		if len(ends) > 0 {
			rows.WriteByte(',')
		}
		rows.Write(raw)
		ends = append(ends, rows.Len())
		return nil
	}
	err := source(func(item Row) error { return emit(rowSortKey(item), item) })
	if err == nil {
		for _, finding := range overdue {
			item := finding.detail()
			if err = emit(overdueKey(item.DeadlineAt, item.DeviceName, item.DeviceID, item.Package, item.PackageKind, item.AdvisoryID), &item); err != nil {
				break
			}
		}
	}
	if err != nil && !errors.Is(err, errStopRows) {
		return nil, err
	}
	encode := func(count int, posture *DevicePostureSnapshot, next string) ([]byte, error) {
		page := pageHeader{Type: envelope.Type, Window: envelope.Window, GeneratedAt: envelope.GeneratedAt, Availability: envelope.Availability}
		if next != "" && envelope.Type == CustomAttributes {
			page.Availability = Availability{Notice: customAttributesContinueNotice}
		}
		end := 0
		if count > 0 {
			end = ends[count-1]
		}
		header, err := json.Marshal(page)
		if err != nil {
			return nil, err
		}
		trailer, err := json.Marshal(pageTrailer{DevicePosture: posture, NextCursor: next})
		if err != nil {
			return nil, err
		}
		body := make([]byte, 0, len(header)+end+len(trailer)+10)
		body = append(body, header[:len(header)-1]...)
		body = append(body, `,"rows":[`...)
		body = append(body, rows.Bytes()[:end]...)
		body = append(body, ']')
		if len(trailer) > 2 {
			body = append(body, ',')
		}
		return append(body, trailer[1:]...), nil
	}
	fits := func(body []byte) bool { return uint64(len(body)) <= bounds.Bytes }
	// The optional fleet snapshot must not make an existing report longer
	// than its bound, or push its rows to another page.
	withPosture := func(count int, next string) ([]byte, error) {
		if envelope.DevicePosture != nil {
			for _, posture := range []*DevicePostureSnapshot{envelope.DevicePosture, {Complete: false, Devices: []ComplianceDeviceRow{}}} {
				if body, err := encode(count, posture, next); err != nil || fits(body) {
					return body, err
				}
			}
		}
		return encode(count, nil, next)
	}
	count := len(ends)
	if !more {
		if body, err := withPosture(count, ""); err != nil || fits(body) || count <= 1 {
			return body, err
		}
		count--
	}
	next := func(count int) string { return cursor.continueAfter(keys[count-1]).encode() }
	empty, err := encode(0, nil, next(count))
	if err != nil {
		return nil, err
	}
	envelopeBytes := len(empty) - len(next(count))
	// Leave out rows from the end until the page fits with its cursor. Rows
	// with one key stay together: the next page starts after that key.
	for count > 1 && (uint64(envelopeBytes+ends[count-1]+len(next(count))) > bounds.Bytes || keys[count] == keys[count-1]) { // #nosec G115 -- lengths are not negative.
		count--
	}
	// A client must always move on, and must not pass a row with the same key.
	if continued := cursor.continueAfter(keys[count-1]); continued == cursor || keys[count] == keys[count-1] {
		return nil, fmt.Errorf("%s cannot continue after a row", envelope.Type)
	}
	return withPosture(count, next(count))
}

// pageCursor continues a report after the last row of a page. The next page is
// a new snapshot, and devices report between the two, so a row number would
// repeat or lose rows. The cursor holds the sort key of the last row sent,
// which places it also when that row, or every row sent, is gone.
type pageCursor struct {
	scope       uint64
	generatedAt time.Time
	after       string
	// digest is the SHA-256 of the whole key when after is only its start.
	digest [sha256.Size]byte
}

// maximumCursorKey bounds a cursor in a URL. Reported package names, taps and
// versions can each be longer, so such a key is cut and named by its digest.
const maximumCursorKey = 2048

func (cursor pageCursor) exact() bool { return cursor.digest == [sha256.Size]byte{} }

func (cursor pageCursor) continueAfter(key string) pageCursor {
	cursor.after, cursor.digest = key, [sha256.Size]byte{}
	if len(key) > maximumCursorKey {
		cursor.after, cursor.digest = key[:maximumCursorKey], sha256.Sum256([]byte(key))
	}
	return cursor
}

func (cursor pageCursor) encode() string {
	raw := binary.BigEndian.AppendUint64(nil, cursor.scope)
	raw = binary.BigEndian.AppendUint64(raw, uint64(cursor.generatedAt.UnixNano())) // #nosec G115 -- the bits are read back as written.
	raw = append(raw, cursor.after...)
	if !cursor.exact() {
		raw = append(raw, cursor.digest[:]...)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodePageCursor(encoded string, scope uint64) (pageCursor, bool) {
	const fixed = 16
	if len(encoded) > base64.RawURLEncoding.EncodedLen(fixed+maximumCursorKey+sha256.Size) {
		return pageCursor{}, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) <= fixed || binary.BigEndian.Uint64(raw) != scope {
		return pageCursor{}, false
	}
	cursor := pageCursor{scope: scope, generatedAt: time.Unix(0, int64(binary.BigEndian.Uint64(raw[8:]))).UTC()} // #nosec G115 -- the bits are read back as written.
	key := raw[fixed:]
	if len(key) > maximumCursorKey {
		if len(key) != maximumCursorKey+sha256.Size {
			return pageCursor{}, false
		}
		copy(cursor.digest[:], key[maximumCursorKey:])
		key = key[:maximumCursorKey]
	}
	cursor.after = string(key)
	return cursor, true
}

// cursorScope binds a cursor to the report, window and title it came from.
func cursorScope(input Inputs) uint64 {
	hash := fnv.New64a()
	_, _ = fmt.Fprintf(hash, "%s\x00%d\x00%d\x00%s", input.Type, input.Window.Start.UnixNano(), input.Window.End.UnixNano(), input.TitleID)
	return hash.Sum64()
}

// CSVExport is a complete CSV, held compressed: the snapshot is closed before
// a slow client reads it, and a failed export never looks like a short one.
type CSVExport struct {
	size       int64
	compressed bytes.Buffer
}

// Size is the length of the CSV in bytes.
func (export *CSVExport) Size() int64 { return export.size }

// WriteTo writes the CSV.
func (export *CSVExport) WriteTo(writer io.Writer) (int64, error) {
	reader, err := gzip.NewReader(bytes.NewReader(export.compressed.Bytes()))
	if err != nil {
		return 0, err
	}
	return io.Copy(writer, reader) // #nosec G110 -- this process compressed it.
}

type countingWriter struct {
	writer io.Writer
	count  int64
}

func (counter *countingWriter) Write(value []byte) (int, error) {
	written, err := counter.writer.Write(value)
	counter.count += int64(written)
	return written, err
}

// ExportCSV returns every row of the report as CSV, from one snapshot.
func (generator *PostgreSQLGenerator) ExportCSV(ctx context.Context, input Inputs) (*CSVExport, error) {
	export := &CSVExport{}
	err := generator.withSnapshot(ctx, input, func(document Document, source rowSource) error {
		compressor, err := gzip.NewWriterLevel(&export.compressed, gzip.BestSpeed)
		if err != nil {
			return err
		}
		counter := &countingWriter{writer: compressor}
		if err := writeCSV(counter, document.Type, source); err != nil {
			return err
		}
		export.size = counter.count
		return compressor.Close()
	})
	if err != nil {
		return nil, err
	}
	return export, nil
}
