package validation

import "testing"

// cycloneDXDocument returns a CycloneDX 1.7 BOM with the given members after the three required ones.
func cycloneDXDocument(members string) []byte {
	header := `"$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json","bomFormat":"CycloneDX","specVersion":"1.7"`
	if members != "" {
		header += "," + members
	}
	return []byte("{" + header + "}")
}

func component(members string) string {
	return `"components":[{"type":"application","name":"a",` + members + `}]`
}

func contact(email string) string {
	return `"metadata":{"authors":[{"name":"a","email":` + email + `}]}`
}

func reference(url string) string {
	return component(`"externalReferences":[{"type":"website","url":` + url + `}]`)
}

func timestamp(value string) string { return `"metadata":{"timestamp":` + value + `}` }

func patent(filingDate string) string {
	return `"definitions":{"patents":[{"bom-ref":"p","patentNumber":"US123456","jurisdiction":"US","patentLegalStatus":"granted","filingDate":` + filingDate + `}]}`
}

// cyclonedx-cli 0.33.1 ran after this check until it left the image, and refused each of these. The
// published schema check has to refuse them alone.
var cycloneDXRefused = map[string]string{
	"url empty host label":           reference(`"http://x..test/"`),
	"email domain leading hyphen":    contact(`"a@-x.test"`),
	"email domain underscore":        contact(`"a@x_y.test"`),
	"url two user separators":        reference(`"http://a@b@c/"`),
	"url port out of range":          reference(`"http://example.test:99999/"`),
	"url without a host":             reference(`"http://"`),
	"url path without a host":        reference(`"http:///a"`),
	"component without name":         `"components":[{"type":"application"}]`,
	"component without type":         `"components":[{"name":"a"}]`,
	"unknown component type":         `"components":[{"type":"gadget","name":"a"}]`,
	"unknown component member":       component(`"unexpected":1`),
	"unknown document member":        `"unexpected":1`,
	"components not an array":        `"components":{}`,
	"name not a string":              `"components":[{"type":"application","name":7}]`,
	"empty bom-ref":                  component(`"bom-ref":""`),
	"identical components":           `"components":[{"type":"application","name":"a"},{"type":"application","name":"a"}]`,
	"serial number not a UUID URN":   `"serialNumber":"123"`,
	"version below one":              `"version":0`,
	"version not an integer":         `"version":"1"`,
	"hash not hexadecimal":           component(`"hashes":[{"alg":"SHA-256","content":"xyz"}]`),
	"unknown hash algorithm":         component(`"hashes":[{"alg":"CRC","content":"d41d8cd98f00b204e9800998ecf8427e"}]`),
	"unknown licence identifier":     component(`"licenses":[{"license":{"id":"Nope-1.0"}}]`),
	"licence with id and expression": component(`"licenses":[{"license":{"id":"MIT"},"expression":"MIT"}]`),
	"licence without id or name":     component(`"licenses":[{"license":{}}]`),
	"property without name":          component(`"properties":[{"value":"v"}]`),
	"dependency without ref":         `"dependencies":[{"dependsOn":[]}]`,
	"reference without url":          component(`"externalReferences":[{"type":"website"}]`),
	"unknown reference type":         component(`"externalReferences":[{"type":"nope","url":"https://example.test"}]`),
	"timestamp words":                timestamp(`"yesterday"`),
	"timestamp month 13":             timestamp(`"2026-13-01T00:00:00Z"`),
	"timestamp 30 February":          timestamp(`"2026-02-30T00:00:00Z"`),
	"timestamp without a zone":       timestamp(`"2026-01-01T00:00:00"`),
	"timestamp date only":            timestamp(`"2026-01-01"`),
	"timestamp hour 24":              timestamp(`"2026-01-01T24:00:00Z"`),
	"timestamp empty":                timestamp(`""`),
	"email without at":               contact(`"nobody"`),
	"email empty":                    contact(`""`),
	"email without local part":       contact(`"@example.test"`),
	"email without domain":           contact(`"a@"`),
	"email dot at end":               contact(`"a.@example.test"`),
	"email double dot":               contact(`"a..b@example.test"`),
	"email not a string":             contact(`7`),
	"url with a space":               reference(`"https://exa mple.test/a b"`),
	"url path with a space":          reference(`"https://example.test/a b"`),
	"url with a backslash":           reference(`"a\\b"`),
	"url open bracket":               reference(`"http://[bad"`),
	"url angle brackets":             reference(`"<a>"`),
	"url quote":                      reference(`"a\"b"`),
	"url curly braces":               reference(`"https://example.test/{a}"`),
	"url pipe":                       reference(`"https://example.test/a|b"`),
	"url caret":                      reference(`"a^b"`),
	"url backtick":                   reference("\"a`b\""),
	"url bad port":                   reference(`"http://example.test:abc/"`),
	"url not a string":               reference(`7`),
	"patent date words":              patent(`"yesterday"`),
	"patent date month 13":           patent(`"2026-13-01"`),
	"patent date with time":          patent(`"2026-01-01T00:00:00Z"`),
}

// The tool accepted these; this check refuses them.
var cycloneDXAlsoRefused = map[string]string{
	"url unbracketed IPv6":      reference(`"http://::1/"`),
	"timestamp with a space":    timestamp(`"2026-01-01 00:00:00Z"`),
	"email two ats":             contact(`"a@b@example.test"`),
	"email with a space":        contact(`"a b@example.test"`),
	"email domain with a space": contact(`"a@exa mple.test"`),
	"email leading space":       contact(`" a@example.test"`),
	"email display name":        contact(`"A <a@example.test>"`),
	"url bad escape":            reference(`"https://example.test/%zz"`),
	"url control character":     reference(`"a\u0001b"`),
	"url two fragments":         reference(`"a#b#c"`),
	"url colon first segment":   reference(`"1a:b"`),
}

func TestCycloneDXSchemaRefusesInvalidDocuments(t *testing.T) {
	valid := cycloneDXDocument(component(`"bom-ref":"r","externalReferences":[{"type":"website","url":"https://example.test/a?b=c#d"}]`) + "," +
		`"serialNumber":"urn:uuid:11111111-1111-4111-8111-111111111111","version":1,` +
		`"metadata":{"timestamp":"2026-08-12T22:01:03.5+01:00","authors":[{"name":"a","email":"first.last+tag@example.test"}]},` +
		patent(`"2026-01-01"`))
	if err := ValidateCycloneDX(valid); err != nil {
		t.Fatalf("valid document: %v", err)
	}
	for _, documents := range []map[string]string{cycloneDXRefused, cycloneDXAlsoRefused} {
		for name, members := range documents {
			if err := ValidateCycloneDX(cycloneDXDocument(members)); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	}
}
