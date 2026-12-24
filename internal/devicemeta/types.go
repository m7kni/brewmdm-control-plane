// Package devicemeta implements the operator details of a device: custodian
// assignments, operator notes, and the asset tag, department and location, with
// their CSV import and export. None of it is ever sent to a device.
package devicemeta

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

var (
	ErrInvalidInput    = errors.New("device metadata input is invalid")
	ErrForbidden       = errors.New("device metadata authority is unavailable")
	ErrNotFound        = errors.New("device metadata resource is unavailable")
	ErrConflict        = errors.New("device metadata request conflicts")
	ErrPayloadTooLarge = errors.New("device attachment exceeds size limit")
	// ErrExportTooLarge is a conflict: the export is more than one import takes.
	ErrExportTooLarge = fmt.Errorf("%w: the export is more than one import takes", ErrConflict)
	ErrUnavailable    = errors.New("device metadata service is unavailable")
)

// Limits is populated only by the integration-owned protocol limits source.
// This package intentionally has no fallback values.
type Limits struct {
	PageItems               uint64
	CursorUTF8Bytes         uint64
	ResponseBytes           uint64
	CustodianLabelUTF8Bytes uint64
	NoteBodyUTF8Bytes       uint64
	// DetailImportRows bounds one CSV import. Zero refuses every import.
	DetailImportRows uint64
	// AttachmentBytes and AttachmentsPerDevice bound device attachments. Zero refuses uploads.
	AttachmentBytes      uint64
	AttachmentsPerDevice uint64
}

func (limits Limits) valid() bool {
	return limits.PageItems > 0 && limits.CursorUTF8Bytes > 0 && limits.ResponseBytes > 0 &&
		limits.CustodianLabelUTF8Bytes > 0 && limits.NoteBodyUTF8Bytes > 0
}

type CustodianInput struct {
	Label string `json:"label"`
}

type NoteCreateInput struct {
	Body string `json:"body"`
}

type NoteSupersedeInput struct {
	Body string `json:"body"`
}

func normalizeCustodianInput(input CustodianInput, limits Limits) (CustodianInput, error) {
	if !validText(input.Label, limits.CustodianLabelUTF8Bytes) {
		return CustodianInput{}, ErrInvalidInput
	}
	return input, nil
}

func normalizeNoteCreateInput(input NoteCreateInput, limits Limits) (NoteCreateInput, error) {
	if !validText(input.Body, limits.NoteBodyUTF8Bytes) {
		return NoteCreateInput{}, ErrInvalidInput
	}
	return input, nil
}

func normalizeNoteSupersedeInput(input NoteSupersedeInput, limits Limits) (NoteSupersedeInput, error) {
	if !validText(input.Body, limits.NoteBodyUTF8Bytes) {
		return NoteSupersedeInput{}, ErrInvalidInput
	}
	return input, nil
}

func validText(value string, maximum uint64) bool {
	return value != "" && utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') && uint64(len([]byte(value))) <= maximum
}

type noteRecord struct {
	ID       string
	Body     string
	Redacted bool
}

type NoteView struct {
	ID       string  `json:"id"`
	Body     *string `json:"body"`
	Redacted bool    `json:"redacted"`
}

func noteView(record noteRecord) NoteView {
	if record.Redacted {
		return NoteView{ID: record.ID, Redacted: true}
	}
	body := record.Body
	return NoteView{ID: record.ID, Body: &body, Redacted: false}
}
