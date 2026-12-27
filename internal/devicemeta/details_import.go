package devicemeta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/csvtext"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// The detail fields an import sets, as they are named in a file, an audit fact
// and the API.
const (
	FieldCustodian    = "custodian"
	FieldAssetTag     = "assetTag"
	FieldDepartment   = "department"
	FieldLocation     = "location"
	FieldNotes        = "notes"
	FieldPurchaseDate = "purchaseDate"
	FieldSupplier     = "supplier"
	FieldOrderNumber  = "orderNumber"
	FieldWarrantyEnd  = "warrantyEnd"
	FieldLeaseEnd     = "leaseEnd"
	FieldPrice        = "price"
)

// detailFieldNames is the order of changes in a preview. Keep it sorted.
var detailFieldNames = []string{FieldAssetTag, FieldCustodian, FieldDepartment, FieldLeaseEnd, FieldLocation, FieldNotes, FieldOrderNumber, FieldPrice, FieldPurchaseDate, FieldSupplier, FieldWarrantyEnd}

// ImportClear in a cell clears that field. An empty cell leaves it unchanged.
const ImportClear = "(clear)"

// importPreviewRunes is how much of a value a preview shows.
const importPreviewRunes = 160

// byteOrderMark starts the UTF-8 files a spreadsheet saves.
const byteOrderMark = "\xef\xbb\xbf"

// The outcome of one file row.
const (
	OutcomeChange    = "change"
	OutcomeUnchanged = "unchanged"
	OutcomeUnmatched = "unmatched"
	OutcomeConflict  = "conflict"
	OutcomeInvalid   = "invalid"
)

// importColumns are the file's columns in export order. deviceName is for the
// reader only: an import ignores it.
var importColumns = []string{"serialNumber", "deviceName", FieldCustodian, FieldAssetTag, FieldDepartment, FieldLocation, FieldNotes,
	FieldPurchaseDate, FieldSupplier, FieldOrderNumber, FieldWarrantyEnd, FieldLeaseEnd, FieldPrice}

// ImportProblem refuses a whole file.
type ImportProblem struct {
	Code   string  `json:"code"`
	Column *string `json:"column"`
}

// FieldChange is one field a row changes. Values are cut for display.
type FieldChange struct {
	Field string  `json:"field"`
	From  *string `json:"from"`
	To    *string `json:"to"`
}

// ImportRow is one file row and what an import would do with it.
type ImportRow struct {
	Line         int           `json:"line"`
	SerialNumber string        `json:"serialNumber"`
	DeviceID     *string       `json:"deviceId"`
	DeviceName   *string       `json:"deviceName"`
	Outcome      string        `json:"outcome"`
	Reason       *string       `json:"reason"`
	Changes      []FieldChange `json:"changes"`
}

// ImportCounts counts rows by outcome.
type ImportCounts struct {
	Changed   int64 `json:"changed"`
	Unchanged int64 `json:"unchanged"`
	Unmatched int64 `json:"unmatched"`
	Conflict  int64 `json:"conflict"`
	Invalid   int64 `json:"invalid"`
}

// ImportPreview is the validated plan of a file. PlanDigest binds an apply to
// exactly this plan.
type ImportPreview struct {
	Problem    *ImportProblem `json:"problem"`
	PlanDigest string         `json:"planDigest"`
	Counts     ImportCounts   `json:"counts"`
	Rows       []ImportRow    `json:"rows"`
}

// ImportInput is an apply of a previewed file.
type ImportInput struct {
	CSV        string `json:"csv"`
	PlanDigest string `json:"planDigest"`
}

// ImportReceipt is an applied import.
type ImportReceipt struct {
	ImportID  string       `json:"importId"`
	AppliedAt time.Time    `json:"appliedAt"`
	Counts    ImportCounts `json:"counts"`
	Replayed  bool         `json:"replayed"`
}

// PreviewImport validates a file against the current fleet and writes nothing.
func (service *Service) PreviewImport(ctx context.Context, session auth.Session, document string) (ImportPreview, error) {
	var plan importPlan
	err := service.readSnapshot(ctx, session, func(tx pgx.Tx) error {
		// A preview writes nothing, but it is the first half of a write: only a
		// principal who may apply it sees the fleet matched against a file.
		if err := service.authorizeRead(ctx, tx, session, authz.FleetMetadataManage); err != nil {
			return err
		}
		var err error
		plan, err = service.planImport(ctx, tx, document)
		return err
	})
	if err != nil {
		return ImportPreview{}, classify(err)
	}
	preview, err := plan.preview()
	if err == nil && pageEncodedBytes(preview) > service.limits.ResponseBytes {
		// The plan of a file this large cannot be shown, so it cannot be applied.
		preview, err = importPlan{problem: &ImportProblem{Code: "too_many_rows"}}.preview()
	}
	if err != nil {
		return ImportPreview{}, ErrUnavailable
	}
	return preview, nil
}

// ApplyImport applies the rows the preview reported as changes, in one
// transaction, and audits each changed device. The other rows are skipped. It
// refuses with ErrConflict when the fleet no longer gives the previewed plan.
func (service *Service) ApplyImport(ctx context.Context, session auth.Session, idempotencyKey string, input ImportInput) (ImportReceipt, error) {
	if !validIdempotencyKey(idempotencyKey) || len(input.PlanDigest) != hex.EncodedLen(sha256.Size) {
		return ImportReceipt{}, ErrInvalidInput
	}
	if session.UserID == "" || (session.ID == "" && session.AgentGrant == nil) {
		return ImportReceipt{}, ErrForbidden
	}
	fingerprint := mutationFingerprint("details.import", input)
	idempotency := auth.OperationDigest(session, "brewmdm.device-details-import.idempotency/v1\x00"+session.UserID+"\x00"+idempotencyKey)
	var receipt ImportReceipt
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		if _, err := service.authorizeMutation(ctx, tx, session, authz.FleetMetadataManage); err != nil {
			return err
		}
		if err := lockMutationReceipt(ctx, tx, idempotency[:]); err != nil {
			return err
		}
		var prior []byte
		err := tx.QueryRow(ctx, `SELECT id::text,request_fingerprint,applied_at,changed_count,unchanged_count,unmatched_count,conflict_count,invalid_count FROM device_detail_imports WHERE idempotency_digest=$1`, idempotency[:]).
			Scan(&receipt.ImportID, &prior, &receipt.AppliedAt, &receipt.Counts.Changed, &receipt.Counts.Unchanged, &receipt.Counts.Unmatched, &receipt.Counts.Conflict, &receipt.Counts.Invalid)
		if err == nil {
			if !bytes.Equal(prior, fingerprint[:]) {
				return ErrConflict
			}
			receipt.AppliedAt, receipt.Replayed = receipt.AppliedAt.UTC(), true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		// The first plan finds the devices to lock; the second reads what they
		// hold once no other edit can change them.
		plan, err := service.planImport(ctx, tx, input.CSV)
		if err != nil {
			return err
		}
		if plan.problem != nil {
			return ErrInvalidInput
		}
		// Every device the file matches is locked, changed or not: the plan that
		// is written is the second one, and a device can change between the two.
		locked := map[string]bool{}
		matched := plan.matchedDevices()
		for _, id := range matched {
			locked[id] = true
		}
		if err := lockDevices(ctx, tx, matched); err != nil {
			return err
		}
		if plan, err = service.planImport(ctx, tx, input.CSV); err != nil {
			return err
		}
		for _, id := range plan.changedDevices() {
			if !locked[id] {
				// The fleet matched a device the first plan did not, so the plan is
				// no longer the one previewed, and that device is not locked.
				return ErrConflict
			}
		}
		preview, err := plan.preview()
		if err != nil {
			return ErrUnavailable
		}
		if preview.PlanDigest != input.PlanDigest {
			return ErrConflict
		}
		if preview.Counts.Changed == 0 {
			return ErrInvalidInput
		}
		changed := map[string]bool{}
		for _, row := range plan.rows {
			if row.Outcome == OutcomeChange {
				for _, change := range row.Changes {
					changed[change.Field] = true
				}
			}
		}
		if err := requireEditable(ctx, tx, session.UserID, changedFields(changed)...); err != nil {
			return err
		}
		// The lock can have waited, so authority is proved again for the write.
		now, err := service.authorizeMutation(ctx, tx, session, authz.FleetMetadataManage)
		if err != nil {
			return err
		}
		id := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO device_detail_imports(id,idempotency_digest,request_fingerprint,applied_by_user_id,applied_at,changed_count,unchanged_count,unmatched_count,conflict_count,invalid_count) VALUES($1,$2,$3,$4::uuid,$5,$6,$7,$8,$9,$10)`,
			id, idempotency[:], fingerprint[:], session.UserID, now, preview.Counts.Changed, preview.Counts.Unchanged, preview.Counts.Unmatched, preview.Counts.Conflict, preview.Counts.Invalid); err != nil {
			return classifyMutationError(err)
		}
		for _, row := range plan.rows {
			if row.Outcome != OutcomeChange {
				continue
			}
			if err := applyImportRow(ctx, tx, session, id, row, now); err != nil {
				return err
			}
		}
		receipt = ImportReceipt{ImportID: id.String(), AppliedAt: now.UTC(), Counts: preview.Counts}
		return nil
	})
	if err != nil {
		return ImportReceipt{}, classify(err)
	}
	return receipt, nil
}

func applyImportRow(ctx context.Context, tx pgx.Tx, session auth.Session, importID uuid.UUID, row plannedRow, now time.Time) error {
	actorID := session.UserID
	details, touched := row.held.DetailsInput, false
	changed := map[string]bool{}
	for _, change := range row.Changes {
		changed[change.Field] = true
		switch change.Field {
		case FieldCustodian:
			if _, _, err := assignCustodianTx(ctx, tx, session, *row.DeviceID, change.To, now); err != nil {
				return err
			}
		case FieldNotes:
			if change.To == nil {
				return ErrUnavailable
			}
			if _, err := createNoteTx(ctx, tx, *row.DeviceID, actorID, *change.To, now); err != nil {
				return err
			}
		default:
			field := details.field(change.Field)
			if field == nil {
				return ErrUnavailable
			}
			*field, touched = change.To, true
		}
	}
	if touched {
		if err := writeDetails(ctx, tx, *row.DeviceID, actorID, details, now); err != nil {
			return err
		}
	}
	return appendDetailsAudit(ctx, tx, session, *row.DeviceID, audit.DeviceDetailsSourceImport, importID, changedFields(changed), now)
}

// plannedRow is an ImportRow with uncut values and what the device held.
type plannedRow struct {
	ImportRow
	held  Details
	cells map[string]string
	// clear holds the columns whose cell is the clear marker, not stored text
	// that happens to read the same.
	clear map[string]bool
}

type importPlan struct {
	problem *ImportProblem
	rows    []plannedRow
}

// matchedDevices are the devices of every row the file matched, in file order.
func (plan importPlan) matchedDevices() []string {
	ids := []string{}
	for _, row := range plan.rows {
		if row.DeviceID != nil {
			ids = append(ids, *row.DeviceID)
		}
	}
	return ids
}

func (plan importPlan) changedDevices() []string {
	ids := []string{}
	for _, row := range plan.rows {
		if row.Outcome == OutcomeChange {
			ids = append(ids, *row.DeviceID)
		}
	}
	return ids
}

// preview digests the uncut plan and cuts its values for display.
func (plan importPlan) preview() (ImportPreview, error) {
	result := ImportPreview{Problem: plan.problem, Rows: make([]ImportRow, 0, len(plan.rows))}
	digest := sha256.New()
	_, _ = digest.Write([]byte("brewmdm.device-details-import.plan/v1\x00"))
	encoder := json.NewEncoder(digest)
	if err := encoder.Encode(plan.problem); err != nil {
		return ImportPreview{}, err
	}
	for _, row := range plan.rows {
		if err := encoder.Encode(row.ImportRow); err != nil {
			return ImportPreview{}, err
		}
		shown := row.ImportRow
		shown.Changes = make([]FieldChange, 0, len(row.Changes))
		for _, change := range row.Changes {
			shown.Changes = append(shown.Changes, FieldChange{Field: change.Field, From: cutForPreview(change.From), To: cutForPreview(change.To)})
		}
		result.Rows = append(result.Rows, shown)
		switch row.Outcome {
		case OutcomeChange:
			result.Counts.Changed++
		case OutcomeUnchanged:
			result.Counts.Unchanged++
		case OutcomeUnmatched:
			result.Counts.Unmatched++
		case OutcomeConflict:
			result.Counts.Conflict++
		default:
			result.Counts.Invalid++
		}
	}
	result.PlanDigest = hex.EncodeToString(digest.Sum(nil))
	return result, nil
}

func cutForPreview(value *string) *string {
	if value == nil || utf8.RuneCountInString(*value) <= importPreviewRunes {
		return value
	}
	cut := string([]rune(*value)[:importPreviewRunes]) + "..."
	return &cut
}

// planImport parses the file, matches each row's serial number to exactly one
// active device and compares each cell with what the device holds.
func (service *Service) planImport(ctx context.Context, tx pgx.Tx, document string) (importPlan, error) {
	rows, problem := parseImport(document, service.limits.DetailImportRows)
	if problem != nil {
		return importPlan{problem: problem}, nil
	}
	serials, err := readSerials(ctx, tx, nil)
	if err != nil {
		return importPlan{}, err
	}
	perSerial, perDevice := map[string]int{}, map[string]int{}
	for _, row := range rows {
		if row.SerialNumber != "" {
			perSerial[row.SerialNumber]++
		}
	}
	for serial := range perSerial {
		if ids := serials.bySerial[serial]; len(ids) == 1 {
			perDevice[ids[0]]++
		}
	}
	matched := []string{}
	for i := range rows {
		row := &rows[i]
		if row.Outcome != "" {
			continue
		}
		ids := serials.bySerial[row.SerialNumber]
		switch {
		case perSerial[row.SerialNumber] > 1:
			row.settle(OutcomeConflict, "duplicate_serial")
		case len(ids) == 0 && serials.enrolledOnly[row.SerialNumber]:
			row.settle(OutcomeUnmatched, "no_agent_record")
		case len(ids) == 0:
			row.settle(OutcomeUnmatched, "unknown_serial")
		case len(ids) > 1:
			row.settle(OutcomeConflict, "ambiguous_serial")
		case serials.unverified[row.SerialNumber]:
			// The agent reports this serial for itself. An enrolment with it that
			// no verified correlation ties to the device is the authority, so the
			// claim is not enough to write the device's details.
			row.settle(OutcomeConflict, "uncorrelated_enrolment")
		case perDevice[ids[0]] > 1 || len(serials.byDevice[ids[0]]) > 1:
			row.settle(OutcomeConflict, "serial_disagreement")
		default:
			name := serials.names[ids[0]]
			row.DeviceID, row.DeviceName = &ids[0], &name
			matched = append(matched, ids[0])
		}
	}
	held, err := readDetails(ctx, tx, matched)
	if err != nil {
		return importPlan{}, err
	}
	for i := range rows {
		row := &rows[i]
		if row.Outcome != "" {
			continue
		}
		row.held = held[*row.DeviceID]
		service.compareRow(row)
	}
	return importPlan{rows: rows}, nil
}

func (row *plannedRow) settle(outcome, reason string) {
	row.Outcome, row.Reason = outcome, &reason
}

// compareRow sets a matched row's changes, or marks it unchanged or invalid.
func (service *Service) compareRow(row *plannedRow) {
	for _, name := range detailFieldNames {
		cell := row.cells[name]
		if cell == "" {
			continue
		}
		held := row.held.value(name)
		var to *string
		if row.clear[name] {
			if name == FieldNotes {
				row.Changes = []FieldChange{}
				row.settle(OutcomeInvalid, "notes_cannot_be_cleared")
				return
			}
		} else {
			// What the device already holds stays, also where an import would not
			// store it: the custodian route takes a label with a line break.
			if held != nil && fileValue(*held) == cell {
				continue
			}
			value, valid := service.normalizeDetail(name, cell)
			if !valid {
				row.Changes = []FieldChange{}
				row.settle(OutcomeInvalid, name+"_invalid")
				return
			}
			to = &value
		}
		if !sameText(held, to) {
			row.Changes = append(row.Changes, FieldChange{Field: name, From: held, To: to})
		}
	}
	row.Outcome = OutcomeUnchanged
	if len(row.Changes) > 0 {
		row.Outcome = OutcomeChange
	}
}

// fileValue is a stored value as a file can carry it: CSV folds line endings,
// and an import trims surrounding space.
func fileValue(value string) string {
	return strings.TrimSpace(strings.ReplaceAll(value, "\r\n", "\n"))
}

func parseImport(document string, maximumRows uint64) ([]plannedRow, *ImportProblem) {
	document = strings.TrimPrefix(document, byteOrderMark)
	if strings.TrimSpace(document) == "" {
		return nil, &ImportProblem{Code: "empty"}
	}
	if !utf8.ValidString(document) || strings.ContainsRune(document, 0) {
		return nil, &ImportProblem{Code: "malformed"}
	}
	reader := csv.NewReader(strings.NewReader(document))
	reader.FieldsPerRecord = -1
	// A spreadsheet in some locales writes semicolons or tabs.
	header, _, _ := strings.Cut(document, "\n")
	for _, separator := range []rune{',', ';', '\t'} {
		if strings.ContainsRune(header, separator) {
			reader.Comma = separator
			break
		}
	}
	names, err := reader.Read()
	if err != nil {
		return nil, &ImportProblem{Code: "malformed"}
	}
	columns, problem := importHeader(names)
	if problem != nil {
		return nil, problem
	}
	rows := []plannedRow{}
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &ImportProblem{Code: "malformed"}
		}
		if blankRecord(record) {
			continue
		}
		if uint64(len(rows)) >= maximumRows {
			return nil, &ImportProblem{Code: "too_many_rows"}
		}
		line, _ := reader.FieldPos(0)
		row := plannedRow{ImportRow: ImportRow{Line: line, Changes: []FieldChange{}}, cells: map[string]string{}, clear: map[string]bool{}}
		for i, cell := range record {
			if i >= len(columns) {
				break
			}
			typed := strings.TrimSpace(cell)
			value := strings.TrimSpace(unguardFormula(typed))
			if columns[i] == "serialNumber" {
				row.SerialNumber = strings.ToUpper(value)
				continue
			}
			row.cells[columns[i]] = value
			// Only the marker as typed clears: a guarded one is stored text.
			row.clear[columns[i]] = strings.EqualFold(typed, ImportClear)
		}
		switch {
		case len(record) != len(columns):
			row.settle(OutcomeInvalid, "wrong_column_count")
		case row.SerialNumber == "":
			row.settle(OutcomeInvalid, "serial_missing")
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, &ImportProblem{Code: "empty"}
	}
	return rows, nil
}

// importHeader names each column. Case, spaces, hyphens and underscores do not
// matter, so a header typed by hand matches.
func importHeader(names []string) ([]string, *ImportProblem) {
	fold := strings.NewReplacer(" ", "", "_", "", "-", "")
	known := map[string]string{"serial": "serialNumber", "note": FieldNotes}
	for _, column := range importColumns {
		known[strings.ToLower(column)] = column
	}
	columns, seen, details := make([]string, len(names)), map[string]bool{}, 0
	for i, name := range names {
		column, ok := known[strings.ToLower(fold.Replace(strings.TrimSpace(name)))]
		switch {
		case !ok:
			return nil, &ImportProblem{Code: "unknown_column", Column: cutForPreview(&name)}
		case seen[column]:
			return nil, &ImportProblem{Code: "duplicate_column", Column: &column}
		}
		seen[column], columns[i] = true, column
		if column != "serialNumber" && column != "deviceName" {
			details++
		}
	}
	if !seen["serialNumber"] {
		return nil, &ImportProblem{Code: "missing_serial_column"}
	}
	if details == 0 {
		return nil, &ImportProblem{Code: "no_detail_columns"}
	}
	return columns, nil
}

func blankRecord(record []string) bool {
	for _, cell := range record {
		if strings.TrimSpace(cell) != "" {
			return false
		}
	}
	return true
}

// A spreadsheet runs a cell that starts like a formula, so an export puts an
// apostrophe before one and an import takes it off again. A value that reads as
// the clear marker is guarded the same way, so that it comes back as text.
func guardFormula(value string) string {
	if needsGuard(value) {
		return "'" + value
	}
	return value
}

func unguardFormula(value string) string {
	if strings.HasPrefix(value, "'") && needsGuard(value[1:]) {
		return value[1:]
	}
	return value
}

// formulaStarts are the characters a spreadsheet takes for the start of a
// formula or for a separator: the signs, their full-width forms and a semicolon.
const formulaStarts = "=+-@;\uff1d\uff0b\uff0d\uff20"

// needsGuard looks past the spaces, invisible characters and apostrophes in
// front of a value, as a spreadsheet can, and past the space after it, which an
// import trims. So a value reads the same before and after the trim, and one
// that starts with one apostrophe too many still comes back as it was. A tab or
// a line break in front is guarded whatever follows it.
func needsGuard(value string) bool {
	value = strings.TrimRightFunc(value, unicode.IsSpace)
	rest := strings.TrimLeftFunc(value, func(char rune) bool {
		return char == '\'' || unicode.IsSpace(char) || !unicode.IsGraphic(char)
	})
	first, _ := utf8.DecodeRuneInString(rest)
	return strings.ContainsAny(value[:len(value)-len(rest)], "\t\r\n") || rest != "" && strings.ContainsRune(formulaStarts, first) || strings.EqualFold(rest, ImportClear)
}

// ExportPart is one file of an export that an import accepts whole and
// unchanged. Next continues the export after it, and is empty for the last part.
type ExportPart struct {
	Document []byte
	Next     string
}

// ExportDetails writes every active device's details as one file an import
// accepts unchanged. It refuses with ErrExportTooLarge when no such file can be
// produced; ExportDetailsPart splits the export.
func (service *Service) ExportDetails(ctx context.Context, session auth.Session) ([]byte, error) {
	part, err := service.ExportDetailsPart(ctx, session, "")
	if err != nil {
		return nil, err
	}
	if part.Next != "" {
		return nil, ErrExportTooLarge
	}
	return part.Document, nil
}

// ExportDetailsPart writes the details of the active devices after one device
// id, or from the first with none, up to what one import takes: its rows, its
// request and the preview that answers it. The parts follow the device id, which
// never changes, so a device renamed between two parts is still in exactly one.
func (service *Service) ExportDetailsPart(ctx context.Context, session auth.Session, after string) (ExportPart, error) {
	if after == "" {
		after = uuid.Nil.String()
	} else if !canonicalid.Valid(after) {
		return ExportPart{}, ErrInvalidInput
	}
	var part ExportPart
	err := service.readSnapshot(ctx, session, func(tx pgx.Tx) error {
		if err := service.authorizeRead(ctx, tx, session, authz.FleetMetadataRead); err != nil {
			return err
		}
		serials, err := readSerials(ctx, tx, nil)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id::text,name FROM managed_endpoints WHERE status='active' AND id>$1::uuid ORDER BY id LIMIT $2`, after, int64(service.limits.DetailImportRows)+1) // #nosec G115 -- the limits manifest bounds DetailImportRows below MaxInt32.
		if err != nil {
			return ErrUnavailable
		}
		type device struct{ ID, Name string }
		devices, err := pgx.CollectRows(rows, pgx.RowToStructByPos[device])
		if err != nil {
			return ErrUnavailable
		}
		more := uint64(len(devices)) > service.limits.DetailImportRows
		if more {
			devices = devices[:service.limits.DetailImportRows]
		}
		ids := make([]string, len(devices))
		for i := range devices {
			ids[i] = devices[i].ID
		}
		held, err := readDetails(ctx, tx, ids)
		if err != nil {
			return err
		}
		header, digest := strings.Join(importColumns, ",")+"\n", strings.Repeat("0", hex.EncodedLen(sha256.Size))
		request := pageEncodedBytes(ImportInput{CSV: header, PlanDigest: digest})
		preview := pageEncodedBytes(ImportPreview{PlanDigest: digest, Rows: []ImportRow{}})
		type line struct{ name, text string }
		lines := make([]line, 0, len(devices))
		for _, item := range devices {
			// A device with no serial, or two that disagree, cannot be matched
			// by an import, so its serial cell is empty.
			serial := ""
			if known := serials.byDevice[item.ID]; len(known) == 1 && len(serials.bySerial[known[0]]) == 1 && !serials.unverified[known[0]] {
				serial = known[0]
			}
			details := held[item.ID]
			record := make([]string, 0, len(importColumns))
			record = append(record, guardFormula(serial), guardFormula(item.Name))
			for _, name := range importColumns[2:] {
				record = append(record, guardFormula(textOrEmpty(details.value(name))))
			}
			text, longest := csvtext.QuotedRecord(record), "uncorrelated_enrolment"
			request += pageEncodedBytes(text)
			// The largest row a preview shows for a record left as it is.
			preview += pageEncodedBytes(ImportRow{Line: math.MaxInt32, SerialNumber: serial, DeviceID: &item.ID, DeviceName: &item.Name, Outcome: OutcomeUnchanged, Reason: &longest, Changes: []FieldChange{}})
			if max(request, preview) > service.limits.ResponseBytes {
				more = true
				break
			}
			lines = append(lines, line{item.Name, text})
		}
		if more {
			if len(lines) == 0 {
				return ErrExportTooLarge
			}
			part.Next = devices[len(lines)-1].ID
		}
		slices.SortStableFunc(lines, func(left, right line) int { return strings.Compare(left.name, right.name) })
		var document bytes.Buffer
		document.WriteString(header)
		for _, item := range lines {
			document.WriteString(item.text)
		}
		part.Document = document.Bytes()
		return nil
	})
	if err != nil {
		return ExportPart{}, classify(err)
	}
	return part, nil
}

func textOrEmpty(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
