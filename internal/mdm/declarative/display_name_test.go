package declarative

import "testing"

// Each refused class has its own fixed reason, which the stored-name report
// prints in place of the name.
func TestDisplayNameRefusalNamesTheClass(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, want string
	}{
		{"Front desk Macs", ""},
		{"Büro – Ünï", ""},
		{"", DisplayNameEmpty},
		{"abcd", DisplayNameTooLong},
		{"bad\xff", DisplayNameInvalidUTF8},
		{" padded", DisplayNamePadded},
		{"line\nbreak", DisplayNameControl},
		{"c1\u0085next", DisplayNameControl},
		{"over\u202eride", DisplayNameBidiControl},
		{"iso\u2066late", DisplayNameBidiControl},
		{"two\u2028lines", DisplayNameLineSeparator},
		{"two\u2029paragraphs", DisplayNameLineSeparator},
		{"ltr\u200emark", DisplayNameDirectionMark},
		{"rtl\u200fmark", DisplayNameDirectionMark},
		{"alm\u061cmark", DisplayNameDirectionMark},
		{"zero\u200bwidth", DisplayNameZeroWidth},
		{"zero\u200cwidth", DisplayNameZeroWidth},
		{"zero\u200dwidth", DisplayNameZeroWidth},
		{"word\u2060joiner", DisplayNameZeroWidth},
		{"\ufeffbom", DisplayNameByteOrderMark},
	} {
		limit := uint64(1024)
		if test.want == DisplayNameTooLong {
			limit = 3
		}
		if got := DisplayNameRefusal(test.name, limit); got != test.want {
			t.Errorf("DisplayNameRefusal(%q) = %q, want %q", test.name, got, test.want)
		}
	}
}

// The characters next to a refused one are ordinary text: only the listed code
// points are refused, so a neighbouring hyphen, hair space or word joiner
// lookalike is not caught by accident.
func TestDisplayNameRefusalLeavesNeighbouringCodePointsAlone(t *testing.T) {
	t.Parallel()
	for _, r := range []rune{0x061b, 0x061d, 0x200a, 0x2010, 0x2027, 0x202f, 0x205f, 0x2061, 0xfefe, 0xff00} {
		name := "a" + string(r) + "b"
		if got := DisplayNameRefusal(name, 1024); got != "" {
			t.Errorf("DisplayNameRefusal(%q) = %q, want accepted", name, got)
		}
	}
}
