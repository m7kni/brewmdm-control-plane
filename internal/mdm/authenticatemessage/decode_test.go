package authenticatemessage

import (
	"bytes"
	"encoding/binary"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
	"github.com/micromdm/plist"
)

const identityXML = `<key>MessageType</key><string>Authenticate</string><key>UDID</key><string>device-UDID</string>`

func xmlBody(extra string) []byte {
	return []byte(`<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>` + identityXML + extra + `</dict></plist>`)
}

// These synthetic fixtures were independently encoded and round-tripped with
// Python's plistlib (not our test builder). They include Unicode, 300 shared
// extension entries, two-byte refs/offsets, date, real, data and integer values.
func TestIndependentEncoder(t *testing.T) {
	for _, fixture := range []struct {
		name string
		read func() ([]byte, error)
	}{
		{"xml", func() ([]byte, error) { return os.ReadFile("testdata/python.xml.plist") }},
		{"binary", func() ([]byte, error) { return os.ReadFile("testdata/python.binary.plist") }},
	} {
		body, err := fixture.read()
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(body, "device-UDID")
		if err != nil || got.UDID != "device-UDID" || got.SerialNumber == nil || *got.SerialNumber != "SERIAL" {
			t.Fatalf("%s: %+v %v", fixture.name, got, err)
		}
	}
}

func TestRawIdentity(t *testing.T) {
	for _, format := range []string{"xml", "binary"} {
		t.Run(format, func(t *testing.T) {
			encode := func(fields map[string]any) []byte {
				t.Helper()
				var b bytes.Buffer
				if format == "binary" {
					return encodeBinary(t, fields)
				}
				err := plist.NewEncoder(&b).Encode(fields)
				if err != nil {
					t.Fatal(err)
				}
				return b.Bytes()
			}
			for _, serial := range []string{"absent", "SERIAL"} {
				fields := map[string]any{"MessageType": "Authenticate", "UDID": "device-UDID", "AppleExtension": map[string]any{"future": []any{true, []byte("opaque"), uint64(42), "value"}}}
				if serial != "absent" {
					fields["SerialNumber"] = serial
				}
				got, err := Decode(encode(fields), "device-UDID")
				if err != nil || got.UDID != "device-UDID" {
					t.Fatalf("valid identity: %+v %v", got, err)
				}
				if serial == "absent" {
					if got.SerialNumber != nil {
						t.Fatal("absent serial fabricated")
					}
				} else if got.SerialNumber == nil || *got.SerialNumber != serial {
					t.Fatal("present serial lost")
				}
			}
			invalid := []struct {
				name, key string
				value     any
			}{
				{"empty serial", "SerialNumber", ""}, {"nonstring serial", "SerialNumber", uint64(12)}, {"container serial", "SerialNumber", []any{"SERIAL"}},
				{"serial whitespace", "SerialNumber", " SERIAL"}, {"serial control", "SerialNumber", "S\x00"},
				{"wrong message", "MessageType", "authenticate"}, {"message type", "MessageType", true},
				{"wrong UDID", "UDID", "other"}, {"padded UDID", "UDID", "device-UDID "}, {"empty UDID", "UDID", ""}, {"nonstring UDID", "UDID", uint64(1)},
			}
			for _, key := range []string{"UserID", "UserShortName", "UserLongName", "EnrollmentID", "EnrollmentUserID"} {
				invalid = append(invalid, struct {
					name, key string
					value     any
				}{"mixed " + key, key, ""})
			}
			for _, tc := range invalid {
				t.Run(tc.name, func(t *testing.T) {
					fields := map[string]any{"MessageType": "Authenticate", "UDID": "device-UDID"}
					fields[tc.key] = tc.value
					if _, err := Decode(encode(fields), "device-UDID"); err == nil {
						t.Fatal("invalid raw identity admitted")
					}
				})
			}
			for _, key := range []string{"UDID", "MessageType"} {
				fields := map[string]any{"MessageType": "Authenticate", "UDID": "device-UDID"}
				delete(fields, key)
				if _, err := Decode(encode(fields), "device-UDID"); err == nil {
					t.Fatalf("missing %s admitted", key)
				}
			}
		})
	}
}

func TestXMLAmbiguityAndStructure(t *testing.T) {
	for name, body := range map[string][]byte{
		"serial overwritten":  xmlBody(`<key>SerialNumber</key><integer>1</integer><key>SerialNumber</key><string>SERIAL</string>`),
		"UDID overwritten":    xmlBody(`<key>UDID</key><string>device-UDID</string>`),
		"message overwritten": xmlBody(`<key>MessageType</key><string>Authenticate</string>`),
		"nested duplicate":    xmlBody(`<key>Extension</key><dict><key>x</key><true/><key>x</key><false/></dict>`),
		"escaped duplicate":   xmlBody(`<key>Ext</key><dict><key>x</key><true/><key>&#120;</key><false/></dict>`),
		"dangling key":        xmlBody(`<key>SerialNumber</key>`),
		"two keys":            xmlBody(`<key>first</key><key>second</key><true/>`),
		"nested scalar":       xmlBody(`<key>SerialNumber</key><string><string>SERIAL</string></string>`),
		"second root":         append(xmlBody(""), xmlBody("")...),
		"second plist value":  []byte(`<plist><dict>` + identityXML + `</dict><dict>` + identityXML + `</dict></plist>`),
		"trailing junk":       append(xmlBody(""), []byte("junk")...),
		"truncated":           []byte(`<plist><dict>` + identityXML),
		"non-dict root":       []byte(`<plist><array/></plist>`),
		"invalid scalar":      xmlBody(`<key>Extension</key><integer>oops</integer>`),
		"entity":              xmlBody(`<key>Extension</key><string>&unknown;</string>`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(body, "device-UDID"); err == nil {
				t.Fatal("ambiguous/malformed XML admitted")
			}
		})
	}
	// Input-derived stack storage rather than a guessed depth policy.
	body := xmlBody(`<key>Extension</key>` + strings.Repeat(`<array>`, 10000) + `<string>x</string>` + strings.Repeat(`</array>`, 10000))
	if _, err := Decode(body, "device-UDID"); err != nil {
		t.Fatalf("deep valid XML: %v", err)
	}
}

// binaryBody builds real bplist00 bytes, including deliberately repeated key refs
// that a map encoder cannot represent. Offsets and refs are wire data, not mocks.
func binaryBody(objects [][]byte, root uint64) []byte {
	b := []byte("bplist00")
	offsets := make([]uint64, len(objects))
	for i, obj := range objects {
		offsets[i] = uint64(len(b))
		b = append(b, obj...)
	}
	table := uint64(len(b))
	for _, off := range offsets {
		b = binary.BigEndian.AppendUint64(b, off)
	}
	trailer := make([]byte, 32)
	trailer[6] = 8
	trailer[7] = 1
	binary.BigEndian.PutUint64(trailer[8:16], uint64(len(objects)))
	binary.BigEndian.PutUint64(trailer[16:24], root)
	binary.BigEndian.PutUint64(trailer[24:], table)
	return append(b, trailer...)
}
func encodeBinary(t *testing.T, value any) []byte {
	t.Helper()
	var objects [][]byte
	var add func(any) byte
	add = func(value any) byte {
		objectCount := len(objects)
		if objectCount > 255 {
			panic("fixture exceeds one-byte object reference representation")
		}
		ref := byte(objectCount)
		objects = append(objects, nil)
		var object []byte
		switch v := value.(type) {
		case string:
			object = bstr(v)
		case bool:
			object = []byte{0x08}
			if v {
				object[0] = 0x09
			}
		case uint64:
			object = binary.BigEndian.AppendUint64([]byte{0x13}, v)
		case []byte:
			n := len(v)
			if n >= 15 {
				panic("fixture data needs extended length encoding")
			}
			object = append([]byte{0x40 | byte(n)}, v...)
		case []any:
			n := len(v)
			if n >= 15 {
				panic("fixture array needs extended length encoding")
			}
			object = []byte{0xa0 | byte(n)}
			for _, x := range v {
				object = append(object, add(x))
			}
		case map[string]any:
			n := len(v)
			if n >= 15 {
				panic("fixture dictionary needs extended length encoding")
			}
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			object = []byte{0xd0 | byte(n)}
			for _, k := range keys {
				object = append(object, add(k))
			}
			for _, k := range keys {
				object = append(object, add(v[k]))
			}
		default:
			t.Fatalf("unsupported fixture type %T", value)
		}
		objects[ref] = object
		return ref
	}
	root := add(value)
	return binaryBody(objects, uint64(root))
}
func bstr(s string) []byte {
	n := len(s)
	if n > 255 {
		panic("fixture string exceeds one-byte extended length representation")
	}
	if n < 15 {
		return append([]byte{0x50 | byte(n)}, s...)
	}
	return append([]byte{0x5f, 0x10, byte(n)}, s...)
}
func binaryIdentity(extra ...[]byte) [][]byte {
	return append([][]byte{{0xd2, 1, 3, 2, 4}, bstr("MessageType"), bstr("Authenticate"), bstr("UDID"), bstr("device-UDID")}, extra...)
}

func TestBinaryGraph(t *testing.T) {
	duplicate := binaryIdentity(bstr("SerialNumber"), bstr("SERIAL"), []byte{0x10, 1})
	duplicate[0] = []byte{0xd4, 1, 3, 5, 5, 2, 4, 7, 6}
	nested := binaryIdentity(bstr("Extension"), []byte{0xd2, 7, 7, 8, 8}, bstr("x"), []byte{0x09})
	nested[0] = []byte{0xd3, 1, 3, 5, 2, 4, 6}
	cycle := binaryIdentity(bstr("Extension"), []byte{0xa1, 6})
	cycle[0] = []byte{0xd3, 1, 3, 5, 2, 4, 6}
	badRef := binaryIdentity()
	badRef[0] = []byte{0xd2, 1, 3, 2, 255}
	badCount := binaryIdentity(bstr("Extension"), []byte{0xaf, 0x13, 255, 255, 255, 255, 255, 255, 255, 255})
	badCount[0] = []byte{0xd3, 1, 3, 5, 2, 4, 6}
	for name, object := range map[string][]byte{
		"noninteger count": {0x5f, 0x50, 1}, "truncated scalar": {0x13, 0},
		"truncated UTF16": {0x62, 0, 65}, "invalid UTF16": {0x61, 0xd8, 0},
		"invalid tag": {0x70}, "nonstring key": {0xd1, 0, 4},
	} {
		objects := binaryIdentity(bstr("Extension"), object)
		objects[0] = []byte{0xd3, 1, 3, 5, 2, 4, 6}
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(binaryBody(objects, 0), "device-UDID"); err == nil {
				t.Fatal("malformed binary object admitted")
			}
		})
	}
	for name, body := range map[string][]byte{"duplicate": binaryBody(duplicate, 0), "nested duplicate": binaryBody(nested, 0), "cycle": binaryBody(cycle, 0), "index": binaryBody(badRef, 0), "count overflow": binaryBody(badCount, 0), "root index": binaryBody(binaryIdentity(), 255), "truncated": []byte("bplist00"), "offset": func() []byte { b := binaryBody(binaryIdentity(), 0); b[len(b)-1] = 255; return b }()} {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(body, "device-UDID"); err == nil {
				t.Fatal("malformed/ambiguous binary admitted")
			}
		})
	}
	// A DAG with exponentially many paths must be visited once per wire object,
	// not expanded into a tree. Shared arrays are legitimate extension values.
	dag := binaryIdentity(bstr("Extension"))
	dag[0] = []byte{0xd3, 1, 3, 5, 2, 4, 6}
	for i := 6; i < 200; i++ {
		dag = append(dag, []byte{0xa2, byte(i + 1), byte(i + 1)})
	}
	dag = append(dag, bstr("leaf"))
	if _, err := Decode(binaryBody(dag, 0), "device-UDID"); err != nil {
		t.Fatalf("shared DAG: %v", err)
	}
}

func TestIngressBoundary(t *testing.T) {
	base := xmlBody(`<key>Extension</key><string></string>`)
	// Whitespace has no semantic effect, and tests the actual raw-byte boundary.
	exact := append(bytes.Repeat([]byte(" "), checkinlimits.MaximumMessageBytes()-len(base)), base...)
	if _, err := Decode(exact, "device-UDID"); err != nil {
		t.Fatalf("exact ingress bound: %v", err)
	}
	if _, err := Decode(append([]byte(" "), exact...), "device-UDID"); err == nil {
		t.Fatal("over ingress bound admitted")
	}
}

// The independent fixture builder must not silently truncate its one-byte
// string length, otherwise a negative wire fixture could test the wrong input.
func TestBinaryStringFixtureRepresentation(t *testing.T) {
	for _, n := range []int{14, 15, 255} {
		s := strings.Repeat("x", n)
		raw := bstr(s)
		prefix := []byte{0x5f, 0x10, 255}
		switch n {
		case 14:
			prefix = []byte{0x5e}
		case 15:
			prefix = []byte{0x5f, 0x10, 15}
		}
		if !bytes.Equal(raw, append(prefix, s...)) {
			t.Fatalf("fixture length %d was not preserved", n)
		}
	}
	defer func() {
		if recover() == nil {
			t.Fatal("fixture silently truncated an unrepresentable string length")
		}
	}()
	_ = bstr(strings.Repeat("x", 256))
}

func FuzzDecode(f *testing.F) {
	f.Add(xmlBody(""))
	f.Add(binaryBody(binaryIdentity(), 0))
	f.Add([]byte("bplist00"))
	f.Fuzz(func(_ *testing.T, body []byte) { _, _ = Decode(body, "device-UDID") })
}
