package flatpkg

import (
	"bytes"
	"compress/zlib"
	"strings"
	"testing"
)

func TestScanTOCRequiresOneCompleteDocument(t *testing.T) {
	const document = `<xar><entry/></xar>`
	for _, tc := range []struct {
		name, input, want string
	}{
		{"one document", "\xef\xbb\xbf" + `<?xml version="1.0"?>` + "\n<!-- note -->" + document + "\t\r\n", ""},
		{"empty", `<!-- note -->`, ReasonFormat},
		{"wrong root", `<note/>`, ReasonFormat},
		{"two roots", document + document, ReasonFormat},
		{"prefix text", "note" + document, ReasonFormat},
		{"suffix text", document + "note", ReasonFormat},
		{"outside CDATA", document + `<![CDATA[ ]]>`, ReasonFormat},
		{"late declaration", document + `<?xml version="1.0"?>`, ReasonFormat},
		{"truncated", `<xar><entry/>`, ReasonFormat},
		{"unmatched names", `<xar><entry></note></xar>`, ReasonFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := scanTOC([]byte(tc.input)); ReasonOf(err) != tc.want {
				t.Fatalf("scan = %v, want reason %q", err, tc.want)
			}
		})
	}
}

func TestScanMetadataBoundsDocumentBeforeDecode(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"normal", `<note><entry/></note>`, ""},
		{"two roots", `<note/><note/>`, ReasonIdentity},
		{"depth", `<note>` + strings.Repeat(`<entry>`, maxDepth) + strings.Repeat(`</entry>`, maxDepth) + `</note>`, ReasonIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := scanMetadata([]byte(tc.input), "note"); ReasonOf(err) != tc.want {
				t.Fatalf("scan = %v, want reason %q", err, tc.want)
			}
		})
	}
}

func TestInflateRequiresEndOfStream(t *testing.T) {
	const document = `<note>Hello</note>`
	var compressed bytes.Buffer
	writer := zlib.NewWriter(&compressed)
	if _, err := writer.Write([]byte(document)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := inflate(compressed.Bytes(), uint64(len(document)), newLexer(ReasonFormat, 10, 10))
	if err != nil || string(out) != document {
		t.Fatalf("inflate complete stream = %q, %v", out, err)
	}
	compressed.WriteByte(' ')
	if _, err := inflate(compressed.Bytes(), uint64(len(document)), newLexer(ReasonFormat, 10, 10)); ReasonOf(err) != ReasonFormat {
		t.Fatalf("inflate with one byte after the stream = %v, want format refusal", err)
	}
}
