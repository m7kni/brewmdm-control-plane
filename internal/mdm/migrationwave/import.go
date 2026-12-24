package migrationwave

import (
	"strings"
	"unicode/utf8"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// byteOrderMark starts a text file some spreadsheets save.
const byteOrderMark = "\xef\xbb\xbf"

// Entry is one device a caller asks to add. Line is its place in the request,
// from 1: the line of a text import or the position in a JSON list.
type Entry struct {
	Line         int
	SerialNumber string
	Note         string
}

// InvalidCause says why one entry was refused. The set is closed.
type InvalidCause string

// The causes an entry is refused for.
const (
	InvalidSerialMissing InvalidCause = "serial-number-missing"
	InvalidSerialTooLong InvalidCause = "serial-number-too-long"
	InvalidSerialText    InvalidCause = "serial-number-not-printable"
	InvalidNoteTooLong   InvalidCause = "note-too-long"
	InvalidNoteText      InvalidCause = "note-not-printable"
)

// InvalidCauses lists the closed vocabulary for the API description.
func InvalidCauses() []InvalidCause {
	return []InvalidCause{InvalidSerialMissing, InvalidSerialTooLong, InvalidSerialText, InvalidNoteTooLong, InvalidNoteText}
}

// InvalidEntry is one entry that names no device this package can store.
type InvalidEntry struct {
	Line         int          `json:"line"`
	SerialNumber string       `json:"serialNumber"`
	Cause        InvalidCause `json:"cause"`
}

// ParseText reads the text import: one device per line, a serial number and
// optionally a comma and a note. Blank lines and one header line are ignored.
// It never fails: a line that names no device is reported by the add itself.
func ParseText(text string) []Entry {
	text = strings.TrimPrefix(text, byteOrderMark)
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	var entries []Entry
	first := true
	for index, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		serial, note, _ := strings.Cut(line, ",")
		serial, note = unquote(serial), unquote(note)
		if first && header(serial) {
			first = false
			continue
		}
		first = false
		entries = append(entries, Entry{Line: index + 1, SerialNumber: serial, Note: note})
	}
	return entries
}

// header recognises the first line a spreadsheet export starts with.
func header(field string) bool {
	switch strings.ToLower(strings.NewReplacer("_", "", " ", "", "-", "").Replace(field)) {
	case "serial", "serialnumber":
		return true
	default:
		return false
	}
}

// unquote drops the quotes a spreadsheet puts round a field with a comma or a
// quote in it.
func unquote(field string) string {
	field = strings.TrimSpace(field)
	if len(field) >= 2 && field[0] == '"' && field[len(field)-1] == '"' {
		return strings.ReplaceAll(field[1:len(field)-1], `""`, `"`)
	}
	return field
}

// cleanSerial trims and upper-cases a serial number and checks it can be
// stored: printable ASCII without spaces, within the limit.
func cleanSerial(value string, maximumBytes int) (string, InvalidCause) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", InvalidSerialMissing
	}
	for index := range len(value) {
		if value[index] < '!' || value[index] > '~' {
			return "", InvalidSerialText
		}
	}
	if len(value) > maximumBytes {
		return "", InvalidSerialTooLong
	}
	return strings.ToUpper(value), ""
}

// checkEntries splits a request into the entries that name a device and those
// that do not.
func checkEntries(entries []Entry, limits adminapi.MigrationWaveLimits) (valid []Entry, invalid []InvalidEntry) {
	for _, entry := range entries {
		serial, cause := cleanSerial(entry.SerialNumber, limits.SerialNumberBytes)
		note, noteOK := cleanText(entry.Note, len(entry.Note), false)
		switch {
		case cause != "":
		case !noteOK:
			cause = InvalidNoteText
		case len(note) > limits.DeviceNoteBytes:
			cause = InvalidNoteTooLong
		}
		if cause != "" {
			invalid = append(invalid, InvalidEntry{Line: entry.Line, SerialNumber: shown(entry.SerialNumber, limits.SerialNumberBytes), Cause: cause})
			continue
		}
		valid = append(valid, Entry{Line: entry.Line, SerialNumber: serial, Note: note})
	}
	return valid, invalid
}

// shown cuts a refused value to a length fit for a list.
func shown(value string, maximumBytes int) string {
	value = strings.ToValidUTF8(strings.TrimSpace(value), string(utf8.RuneError))
	if len(value) <= maximumBytes {
		return value
	}
	cut := maximumBytes
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}
