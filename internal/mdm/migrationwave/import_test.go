package migrationwave

import (
	"reflect"
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func TestParseTextReadsSerialNumbersAndNotes(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		text string
		want []Entry
	}{
		"one per line":        {"SYN1\nSYN2\n", []Entry{{1, "SYN1", ""}, {2, "SYN2", ""}}},
		"note with commas":    {"SYN1, Front desk, floor 2", []Entry{{1, "SYN1", "Front desk, floor 2"}}},
		"spreadsheet export":  {"\xef\xbb\xbfSerial Number,Note\r\nSYN1,\"Front desk, \"\"A\"\"\"\r\n\r\nSYN2,\r\n", []Entry{{2, "SYN1", `Front desk, "A"`}, {4, "SYN2", ""}}},
		"header after blanks": {"\n\nserial_number\nSYN1", []Entry{{4, "SYN1", ""}}},
		"header only once":    {"serial\nserial", []Entry{{2, "serial", ""}}},
		"empty serial":        {",a note", []Entry{{1, "", "a note"}}},
		"nothing":             {" \n\n", nil},
	} {
		if got := ParseText(test.text); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: ParseText = %+v, want %+v", name, got, test.want)
		}
	}
}

func TestCheckEntriesSortsValidFromInvalid(t *testing.T) {
	t.Parallel()
	limits := adminapi.MigrationWaveLimits{SerialNumberBytes: 6, DeviceNoteBytes: 4}
	valid, invalid := checkEntries([]Entry{
		{1, " syn1 ", " desk "},
		{2, "", ""},
		{3, "SYN 3", ""},
		{4, "SYN\xc3\xa9", ""},
		{5, strings.Repeat("A", 7), ""},
		{6, "SYN6", "desks"},
		{7, "SYN7", "a\x07"},
		{8, strings.Repeat("A", 6), ""},
	}, limits)
	if want := []Entry{{1, "SYN1", "desk"}, {8, strings.Repeat("A", 6), ""}}; !reflect.DeepEqual(valid, want) {
		t.Errorf("valid = %+v, want %+v", valid, want)
	}
	want := []InvalidEntry{
		{2, "", "serial-number-missing"},
		{3, "SYN 3", "serial-number-not-printable"},
		{4, "SYN\xc3\xa9", "serial-number-not-printable"},
		{5, strings.Repeat("A", 6), "serial-number-too-long"},
		{6, "SYN6", "note-too-long"},
		{7, "SYN7", "note-not-printable"},
	}
	if !reflect.DeepEqual(invalid, want) {
		t.Errorf("invalid = %+v, want %+v", invalid, want)
	}
}
