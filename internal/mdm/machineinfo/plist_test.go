package machineinfo

import (
	"bytes"
	"context"
	"crypto"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func addXML(extra string) []byte {
	return bytes.Replace(fixtureXML, []byte("</dict>"), []byte(extra+"</dict>"), 1)
}
func TestXMLIdentityMetadataAndExtensions(t *testing.T) {
	v, leaf, key, _, _ := testSetup(t)
	verify := func(body []byte) (VerifiedClaims, error) {
		return v.Verify(context.Background(), makeCMS(t, body, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA))
	}
	for name, extra := range map[string]string{
		"present-new-OS":    "<key>OS_VERSION</key><string>27.0</string>",
		"known-optionals":   "<key>LANGUAGE</key><string>en</string><key>PAIRING_TOKEN</key><data>YWJj</data><key>MDM_CAN_REQUEST_SOFTWARE_UPDATE</key><true/><key>MDM_CAN_REQUEST_PSSO_CONFIG</key><false/><key>MANDATORY_SOFTWARE_UPDATE_REQUIRED</key><true/>",
		"unknown-recursive": "<key>EXTENSION</key><dict><key>child</key><array><integer>-42</integer><real>1.25</real><date>2026-01-01T00:00:00Z</date><data>YWJj</data><string>ignored</string><true/><false/><dict/></array></dict>",
	} {
		t.Run(name, func(t *testing.T) {
			c, e := verify(addXML(extra))
			if e != nil {
				t.Fatal(e)
			}
			if c.Serial() != "serialEXACT" || c.UDID() != "udid-EXACT" {
				t.Fatal("metadata changed identity")
			}
		})
	}
	// PRODUCT/VERSION are form, not hardware or OS eligibility. Exact strings are retained.
	changed := bytes.ReplaceAll(bytes.ReplaceAll(fixtureXML, []byte("<string>product</string>"), []byte("<string>unrecognized model</string>")), []byte("<string>build</string>"), []byte("<string>future build</string>"))
	if c, e := verify(changed); e != nil || c.Serial() != "serialEXACT" || c.Metadata().Version != "future build" {
		t.Fatal("invented metadata eligibility", e)
	}
	c, e := verify(fixtureXML)
	if e != nil {
		t.Fatal(e)
	}
	if e = requireIntroducedOSVersion(c.Metadata(), "macOS", 13); e != nil {
		t.Fatal(e)
	}
	if e = requireIntroducedOSVersion(c.Metadata(), "", 0); e != nil {
		t.Fatal(e)
	}
	for _, platform := range []string{"macOS", "iOS", "tvOS"} {
		if requireIntroducedOSVersion(c.Metadata(), platform, 27) == nil {
			t.Fatal("private introduced schema check accepted missing OS")
		}
	}
	observed, e := verify(addXML("<key>OS_VERSION</key><string>27.0</string>"))
	if e != nil || requireIntroducedOSVersion(observed.Metadata(), "macOS", 27) != nil {
		t.Fatal("present OS refused", e)
	}
	cases := map[string][]byte{
		"duplicate":            addXML("<key>SERIAL</key><string>different</string>"),
		"duplicate-nested":     addXML("<key>X</key><dict><key>x</key><true/><key>x</key><false/></dict>"),
		"entity":               bytes.Replace(fixtureXML, []byte("serialEXACT"), []byte("serial&amp;EXACT"), 1),
		"custom-doctype":       bytes.Replace(fixtureXML, []byte(appleDoctype), []byte(`DOCTYPE plist [<!ENTITY a "injected">]`), 1),
		"trailing-document":    append(bytes.Clone(fixtureXML), fixtureXML...),
		"wrong-optional":       addXML("<key>MDM_CAN_REQUEST_PSSO_CONFIG</key><string>true</string>"),
		"wrong-data":           addXML("<key>PAIRING_TOKEN</key><string>token</string>"),
		"bad-base64":           addXML("<key>X</key><data>???</data>"),
		"bad-integer":          addXML("<key>X</key><integer>1.2</integer>"),
		"bad-real":             addXML("<key>X</key><real>oops</real>"),
		"bad-date":             addXML("<key>X</key><date>yesterday</date>"),
		"nonempty-boolean":     addXML("<key>X</key><true>yes</true>"),
		"unknown-tag":          addXML("<key>X</key><url>http://invalid</url>"),
		"array-not-dictionary": []byte(`<plist version="1.0"><array/></plist>`),
		"binary":               []byte("bplist00"),
		"bad-UTF8":             append(bytes.Clone(fixtureXML), 255),
		"namespace":            bytes.Replace(fixtureXML, []byte("<dict>"), []byte(`<dict xmlns="urn:other">`), 1),
	}
	for _, field := range []struct{ key, value string }{{"SERIAL", "serialEXACT"}, {"UDID", "udid-EXACT"}, {"PRODUCT", "product"}, {"VERSION", "build"}} {
		segment := []byte("<key>" + field.key + "</key><string>" + field.value + "</string>")
		cases["missing-"+field.key] = bytes.Replace(fixtureXML, segment, nil, 1)
		cases["wrong-type-"+field.key] = bytes.Replace(fixtureXML, segment, []byte("<key>"+field.key+"</key><integer>1</integer>"), 1)
		cases["empty-"+field.key] = bytes.Replace(fixtureXML, []byte("<string>"+field.value+"</string>"), []byte("<string/>"), 1)
	}
	for _, s := range []string{" serialEXACT", "serialEXACT ", "serial EXACT", "serial\nEXACT", "sérial"} {
		cases["identity-"+s] = bytes.Replace(fixtureXML, []byte("serialEXACT"), []byte(s), 1)
	}
	for _, os := range []string{"<string/>", "<integer>27</integer>", "<string>27..0</string>", "<string>27.0.</string>", "<string> 27.0</string>", "<string>27x</string>"} {
		cases["bad-OS-"+os] = addXML("<key>OS_VERSION</key>" + os)
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, e := verify(body)
			if e == nil {
				t.Fatal("signed malformed XML accepted")
			}
		})
	}
}

// The XML decoder reports processing instructions; it does not enforce the XML
// declaration grammar. Authenticate these documents through the real boundary.
func TestXMLDeclarationGrammar(t *testing.T) {
	v, leaf, key, _, _ := testSetup(t)
	for _, tc := range []struct {
		name, decl string
		accept     bool
	}{
		{"UTF8", `<?xml version="1.0" encoding="UTF-8"?>`, true},
		{"version-only", `<?xml version='1.0'?>`, true},
		{"Eq-and-S", "<?xml\tversion \r\n= '1.0'\tencoding=\"utf-8\" standalone = 'yes' \n?>", true},
		{"standalone-no", `<?xml version="1.0" standalone="no"?>`, true},
		{"absent", "", true},
		{"garbage", `<?xml garbage?>`, false},
		{"trailing-garbage", `<?xml version='1.0' garbage?>`, false},
		{"empty", `<?xml?>`, false},
		{"encoding-first", `<?xml encoding="UTF-8" version="1.0"?>`, false},
		{"duplicate-version", `<?xml version="1.0" version="1.0"?>`, false},
		{"duplicate-encoding", `<?xml version="1.0" encoding="UTF-8" encoding="UTF-8"?>`, false},
		{"no-separator", `<?xml version='1.0'encoding='UTF-8'?>`, false},
		{"unquoted", `<?xml version=1.0?>`, false},
		{"mismatched-quote", `<?xml version='1.0"?>`, false},
		{"bad-version", `<?xml version="1.00"?>`, false},
		{"unsupported-version", `<?xml version="1.1"?>`, false},
		{"non-UTF8", `<?xml version="1.0" encoding="ISO-8859-1"?>`, false},
		{"encoding-after-standalone", `<?xml version="1.0" standalone="yes" encoding="UTF-8"?>`, false},
		{"bad-standalone", `<?xml version="1.0" standalone="YES"?>`, false},
		{"non-XML-space", "<?xml version='1.0'\u00a0standalone='yes'?>", false},
		{"leading-space", " <?xml version='1.0'?>", false},
		{"leading-comment", `<!--x--><?xml version='1.0'?>`, false},
		{"duplicate-declaration", `<?xml version='1.0'?><?xml version='1.0'?>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := bytes.Replace(fixtureXML, []byte(`<?xml version="1.0" encoding="UTF-8"?>`), []byte(tc.decl), 1)
			claims, e := v.Verify(context.Background(), makeCMS(t, body, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA))
			if (e == nil) != tc.accept {
				t.Fatalf("declaration accept=%v got %v", tc.accept, e)
			}
			if e == nil && claims.Serial() != "serialEXACT" {
				t.Fatal("declaration altered signed identity")
			}
		})
	}
}

func xmlTokenCount(t *testing.T, raw []byte) int {
	t.Helper()
	d := xml.NewDecoder(bytes.NewReader(raw))
	count := 0
	for {
		_, e := d.Token()
		if errors.Is(e, io.EOF) {
			return count
		}
		if e != nil {
			t.Fatal(e)
		}
		count++
	}
}
func TestXMLExactAndOneOverBudgets(t *testing.T) {
	v, leaf, key, _, _ := testSetup(t)
	check := func(t *testing.T, body []byte, accept bool) {
		t.Helper()
		_, e := v.Verify(context.Background(), makeCMS(t, body, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA))
		if (e == nil) != accept {
			t.Fatalf("accept=%v got %v", accept, e)
		}
	}
	fields := []struct {
		name, original string
		max            int
	}{{"SERIAL", "serialEXACT", 127}, {"UDID", "udid-EXACT", 255}, {"PRODUCT", "product", 127}, {"VERSION", "build", 127}}
	for _, f := range fields {
		t.Run(f.name, func(t *testing.T) {
			for _, over := range []int{0, 1} {
				raw := bytes.Replace(fixtureXML, []byte("<string>"+f.original+"</string>"), []byte("<string>"+strings.Repeat("x", f.max+over)+"</string>"), 1)
				check(t, raw, over == 0)
			}
		})
	}
	for _, over := range []int{0, 1} {
		check(t, addXML("<key>OS_VERSION</key><string>"+strings.Repeat("1", 127+over)+"</string>"), over == 0)
	}
	t.Run("unknownScalarBytes", func(t *testing.T) {
		for _, over := range []int{0, 1} {
			check(t, addXML("<key>X</key><string>"+strings.Repeat("x", 4096+over)+"</string>"), over == 0)
		}
	})
	t.Run("keyBytes", func(t *testing.T) {
		for _, over := range []int{0, 1} {
			check(t, addXML("<key>"+strings.Repeat("K", 128+over)+"</key><true/>"), over == 0)
		}
	})
	t.Run("dictionaryKeys", func(t *testing.T) {
		for _, over := range []int{0, 1} {
			var extra strings.Builder
			for i := 0; i < 124+over; i++ {
				fmt.Fprintf(&extra, "<key>K%d</key><true/>", i)
			}
			check(t, addXML(extra.String()), over == 0)
		}
	})
	t.Run("xmlDepth", func(t *testing.T) {
		for _, over := range []int{0, 1} { // plist=1, dict=2, arrays=3..15, scalar=16.
			check(t, addXML("<key>X</key>"+strings.Repeat("<array>", 13+over)+"<true/>"+strings.Repeat("</array>", 13+over)), over == 0)
		}
	})
	t.Run("plistBytes", func(t *testing.T) {
		for _, over := range []int{0, 1} {
			padding := 65536 + over - len(fixtureXML)
			check(t, addXML(strings.Repeat(" ", padding)), over == 0)
		}
	})
	t.Run("xmlTokens", func(t *testing.T) {
		base := xmlTokenCount(t, fixtureXML)
		for _, over := range []int{0, 1} {
			check(t, addXML(strings.Repeat("<!--x-->", 4096+over-base)), over == 0)
		}
	})
}
