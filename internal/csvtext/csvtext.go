// Package csvtext protects text exported to spreadsheets.
package csvtext

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Guard keeps formula-like text inert, including after invisible characters
// or leading whitespace. Callers pass numbers separately.
func Guard(value string) string {
	trimmed := strings.TrimLeftFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsGraphic(r)
	})
	first, _ := utf8.DecodeRuneInString(trimmed)
	if strings.ContainsAny(value[:len(value)-len(trimmed)], "\t\r\n") || strings.ContainsRune("=+-@＝＋－＠", first) {
		return "'" + value
	}
	return value
}

// QuotedRecord writes every cell in quotes, so a separator of any locale, a
// quote or a line break inside a value never splits or ends a cell.
func QuotedRecord(record []string) string {
	cells := make([]string, len(record))
	for i, cell := range record {
		cells[i] = "\"" + strings.ReplaceAll(cell, "\"", "\"\"") + "\""
	}
	return strings.Join(cells, ",") + "\n"
}
