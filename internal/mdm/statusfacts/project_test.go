package statusfacts

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestDeviceFactsV3PreservesStoredV1(t *testing.T) {
	// Construct the named-base v1 registry independently of future Definitions.
	old := Unreported()
	at := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	id := uuid.MustParse("f728c008-8c6f-4f44-89aa-4792f0d42a30")
	var err error
	old, err = Apply(old, []ItemValue{{Name: "device.operating-system.version", Value: json.RawMessage(`"26.0"`)}}, true, id, at, everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	old.SchemaVersion = 1
	filtered := []Item{}
	v1Definitions, _ := DefinitionsForVersion(1)
	v1Names := map[string]bool{}
	for _, definition := range v1Definitions {
		v1Names[definition.Name] = true
	}
	for _, item := range old.Items {
		if v1Names[item.StatusItem] {
			filtered = append(filtered, item)
		}
	}
	old.Items = filtered
	before, _ := json.Marshal(old.Items)
	next, err := Apply(old, nil, false, uuid.New(), at.Add(time.Minute), everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	if next.SchemaVersion != CurrentSchemaVersion || len(next.Items) != len(Definitions()) {
		t.Fatalf("missing current extension: version=%d items=%d", next.SchemaVersion, len(next.Items))
	}
	after, _ := json.Marshal(next.Items[:len(old.Items)])
	if !bytes.Equal(before, after) {
		t.Fatal("upgrade changed v1 values/provenance")
	}
	for _, item := range next.Items[len(old.Items):] {
		if item.State != "unreported" || item.ReportID != nil || item.ObservedAt != nil || string(item.Value) != "null" {
			t.Fatalf("invented freshness: %+v", item)
		}
	}
}

func TestDeviceFactsCurrentUpgradeIsAnIndependentIdentity(t *testing.T) {
	// Validation permits registry reordering; Upgrade is an identity conversion
	// for the current version, not a silent array reorder. Production Apply remains canonical.
	original := Unreported()
	original.Items[0], original.Items[1] = original.Items[1], original.Items[0]
	before, _ := json.Marshal(original)
	upgraded, err := Upgrade(original)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(upgraded)
	if !bytes.Equal(before, after) {
		t.Fatal("current-version identity upgrade reordered a valid document")
	}
	upgraded.Items[0].Value[0] = 'X'
	still, _ := json.Marshal(original)
	if !bytes.Equal(before, still) {
		t.Fatal("upgrade aliases original backing storage")
	}
	canonical, err := Apply(original, nil, false, uuid.New(), time.Now(), everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	if canonical.Items[0].StatusItem != "device.operating-system.version" {
		t.Fatal("Apply did not produce canonical registry ordering")
	}
}

func TestDeviceFactsV2RejectsUnknownVersionsAndDowngrade(t *testing.T) {
	unknown := Unreported()
	unknown.SchemaVersion = 99
	if _, err := Apply(unknown, nil, true, uuid.New(), time.Now(), everyTypedItem()); err == nil {
		t.Fatal("full report bypassed unknown predecessor validation")
	}
	nonzero := Unreported()
	nonzero.SchemaVersion = 0
	if _, err := Apply(nonzero, nil, true, uuid.New(), time.Now(), everyTypedItem()); err == nil {
		t.Fatal("schema-zero nonempty predecessor was treated as no stored projection")
	}
	document := Unreported()
	document.SchemaVersion = 1
	if len(document.Items) > 20 && Validate(document) == nil {
		t.Fatal("v2 relabelled as v1 accepted")
	}
	raw, _ := json.Marshal(Unreported())
	if _, err := Decode(append(raw, []byte(` {}`)...)); err == nil {
		t.Fatal("trailing JSON accepted")
	}
}

func TestDirectApplyDictionaryEncodingBudgetInvalidatesOnlyTheItem(t *testing.T) {
	// Defensive exported-package boundary, NOT a production-ingestion defect:
	// canonicalStatusReport has already escaped these bytes before production Apply.
	at := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	report := uuid.New()
	for _, letter := range []string{"<", "a"} {
		raw := json.RawMessage(`{"count":1,"reason":"` + strings.Repeat(letter, 6000) + `"}`)
		if len(raw) != 6023 {
			t.Fatal("direct fixture raw byte calculation changed")
		}
		document, err := Apply(DeviceFacts{}, []ItemValue{{Name: "softwareupdate.failure-reason", Value: raw}, {Name: "softwareupdate.install-state", Value: json.RawMessage(`"prepared"`)}}, false, report, at, everyTypedItem())
		if err != nil {
			t.Fatalf("direct Apply failed unrelated status projection for %q: %v", letter, err)
		}
		for _, item := range document.Items {
			if item.StatusItem == "softwareupdate.failure-reason" {
				if letter == "<" {
					if item.State != "invalid" || string(item.Value) != "null" {
						t.Fatal("expanded dictionary remained usable")
					}
				} else if item.State != "reported" {
					t.Fatal("same-sized nonexpanding dictionary invalidated")
				}
				if item.ReportID == nil || *item.ReportID != report.String() || item.ObservedAt == nil || !item.ObservedAt.Equal(at) {
					t.Fatal("per-item invalidation lost application provenance")
				}
			}
			if item.StatusItem == "softwareupdate.install-state" && (item.State != "reported" || string(item.Value) != `"prepared"`) {
				t.Fatal("expanded dictionary affected sibling item")
			}
		}
	}
}

func TestSoftwareUpdateFactsReplaceDictionariesAndInvalidateErrors(t *testing.T) {
	at := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	id := uuid.New()
	cases := []struct {
		name, raw string
		valid     bool
	}{
		{"softwareupdate.device-id", `""`, true},
		{"softwareupdate.install-state", `"prepared"`, true},
		{"softwareupdate.install-state", `"complete"`, false},
		{"softwareupdate.install-reason", `{"reason":["declaration","declaration"],"declaration-id":"D","extension":"raw only"}`, true},
		{"softwareupdate.install-reason", `{"reason":[]}`, true},
		{"softwareupdate.install-reason", `{"reason":[],"declaration-id":"D"}`, false},
		{"softwareupdate.install-reason", `{"reason":null}`, false},
		{"softwareupdate.pending-version", `{"os-version":"","build-version":""}`, true},
		{"softwareupdate.pending-version", `{"os-version":"26","build-version":"B","target-local-date-time":"2028-02-29T23:59:59"}`, true},
		{"softwareupdate.pending-version", `{"os-version":"26","build-version":"B","target-local-date-time":"2027-02-29T23:59:59"}`, false},
		{"softwareupdate.pending-version", `{"os-version":"26","build-version":"B","target-local-date-time":"2028-02-29T23:59:59Z"}`, false},
		{"softwareupdate.failure-reason", `{"count":0}`, true},
		{"softwareupdate.failure-reason", `{"count":0,"reason":"failure"}`, false},
		{"softwareupdate.failure-reason", `{"count":9007199254740991,"timestamp":"2026-10-01T12:00:00.123+01:00"}`, true},
		{"softwareupdate.failure-reason", `{"count":9007199254740992}`, false},
		{"softwareupdate.failure-reason", `{"count":-1}`, false},
		{"softwareupdate.failure-reason", `{"count":1,"reason":null}`, false},
	}
	for _, c := range cases {
		t.Run(c.name+"/"+c.raw, func(t *testing.T) {
			d, err := Apply(DeviceFacts{}, []ItemValue{{Name: c.name, Value: json.RawMessage(c.raw)}}, true, id, at, everyTypedItem())
			if err != nil {
				t.Fatal(err)
			}
			var found *Item
			for i := range d.Items {
				if d.Items[i].StatusItem == c.name {
					found = &d.Items[i]
				}
			}
			if found == nil {
				t.Fatalf("missing software-update typed item %s", c.name)
			}
			if (found.State == "reported") != c.valid || !found.ObservedAt.Equal(at) || *found.ReportID != id.String() {
				t.Fatalf("state/provenance=%+v", found)
			}
			if !c.valid && string(found.Value) != "null" {
				t.Fatal("invalid value retained")
			}
			if c.valid && bytes.Contains(found.Value, []byte("extension")) {
				t.Fatal("raw extension escaped into typed value")
			}
		})
	}
}

func TestTypedRecordsValidatePrimarySchemaAndPreserveListProvenance(t *testing.T) {
	at := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	firstID := uuid.New()
	secondID := uuid.New()
	apply := func(previous DeviceFacts, name, raw string, full bool, id uuid.UUID, instant time.Time) DeviceFacts {
		t.Helper()
		next, err := Apply(previous, []ItemValue{{Name: name, Value: json.RawMessage(raw)}}, full, id, instant, everyTypedItem())
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	item := func(document DeviceFacts, name string) Item {
		t.Helper()
		for _, value := range document.Items {
			if value.StatusItem == name {
				return value
			}
		}
		t.Fatal("registry item absent")
		return Item{}
	}
	// Constructed from pinned app.managed.list.yaml. An integer that cannot be
	// represented by the strict JS consumer must not become a rounded typed fact.
	unsafe := apply(Unreported(), "app.managed.list", `[{"identifier":"A","external-version-id":9007199254740993}]`, true, firstID, at)
	if item(unsafe, "app.managed.list").State != "invalid" {
		t.Fatal("unsafe integer became a rounded public fact")
	}
	partial := apply(Unreported(), "package.list", `[{"identifier":"A","state":"installed"}]`, false, firstID, at)
	if item(partial, "package.list").State != "partial" {
		t.Fatal("incremental first report invented completeness")
	}
	const emptyRemoval = `{"identifier":"","_removed":true}`
	for _, malformed := range []string{
		`{"identifier":""}`, `{"identifier":"","_removed":false}`, `{"identifier":"","_removed":"true"}`,
		`{"identifier":null,"_removed":true}`, `{"_removed":true}`, `{"identifier":"","_removed":true,"state":"installed"}`,
		emptyRemoval + "," + emptyRemoval, `{"identifier":"A","_removed":true}`,
	} {
		got := apply(partial, "package.list", `[{"identifier":"A","state":"installed"},`+malformed+`]`, false, secondID, at.Add(time.Minute))
		if item(got, "package.list").State != "invalid" {
			t.Fatalf("accepted invalid package change %s", malformed)
		}
	}
	for _, name := range []string{"package.list", "app.managed.list"} {
		got := apply(Unreported(), name, `[{"identifier":"A"},`+emptyRemoval+`]`, name == "package.list", firstID, at)
		if item(got, name).State != "invalid" {
			t.Fatalf("accepted empty removal outside an incremental package list: %s", name)
		}
	}
	full := apply(partial, "package.list", `[{"identifier":"B","state":"installed"},{"identifier":"A","state":"installed"}]`, true, firstID, at)
	patched := apply(full, "package.list", `[{"identifier":"A","version":"2"}]`, false, secondID, at.Add(time.Minute))
	var entries []struct {
		Identifier string    `json:"identifier"`
		ReportID   string    `json:"reportId"`
		ObservedAt time.Time `json:"observedAt"`
	}
	if err := json.Unmarshal(item(patched, "package.list").Value, &entries); err != nil || len(entries) != 2 || entries[0].Identifier != "A" || entries[1].Identifier != "B" || entries[1].ReportID != firstID.String() || !entries[1].ObservedAt.Equal(at) {
		t.Fatalf("untouched element provenance=%+v err=%v", entries, err)
	}
	// Explicit full-report errors preserve the old element history, not a
	// fictitious complete-empty replacement; only a valid full list repairs it.
	fullError, err := Apply(patched, []ItemValue{{Name: "package.list"}}, true, secondID, at.Add(2*time.Minute), everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	if field := item(fullError, "package.list"); field.State != "invalid" || !bytes.Equal(field.Value, item(patched, "package.list").Value) {
		t.Fatal("full item error discarded list history/provenance")
	}
	markerOnly := apply(fullError, "package.list", "["+emptyRemoval+"]", false, secondID, at.Add(3*time.Minute))
	if field := item(markerOnly, "package.list"); field.State != "invalid" || !bytes.Equal(field.Value, item(fullError, "package.list").Value) {
		t.Fatalf("an empty removal alone changed invalid package history: %+v", field)
	}
	partialRepair := apply(fullError, "package.list", `[{"identifier":"A","version":"3"}]`, false, secondID, at.Add(3*time.Minute))
	if item(partialRepair, "package.list").State != "partial" {
		t.Fatal("error recovery invented list completeness")
	}
	malformed := apply(patched, "package.list", `[{"identifier":"A","state":"managed"}]`, false, secondID, at.Add(2*time.Minute))
	if item(malformed, "package.list").State != "invalid" {
		t.Fatal("app-only enum accepted as package state")
	}
	repaired := apply(malformed, "package.list", `[{"identifier":"A","state":"installed"}]`, false, secondID, at.Add(3*time.Minute))
	if item(repaired, "package.list").State != "partial" {
		t.Fatal("incremental repair restored false completeness")
	}
	unknownEnum := apply(Unreported(), "device.power.battery-health", `"healthy"`, true, firstID, at)
	if field := item(unknownEnum, "device.power.battery-health"); field.State != "invalid" || string(field.Value) != "null" {
		t.Fatal("unknown battery enum published")
	}
	// Real X.509 collaborator; constructed certificate, never device evidence.
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: at, NotAfter: at.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	raw := `[{"identifier":"certificate-A","subject-summary":"Constructed managed certificate","is-identity":false,"data":"` + base64.StdEncoding.EncodeToString(der) + `","extension-key":"raw-only"}]`
	certificates := apply(Unreported(), "security.certificate.list", raw, true, firstID, at)
	field := item(certificates, "security.certificate.list")
	var records []map[string]json.RawMessage
	if field.State != "reported" || json.Unmarshal(field.Value, &records) != nil || len(records) != 1 {
		t.Fatal("valid DER certificate rejected")
	}
	if _, exists := records[0]["data"]; exists {
		t.Fatal("DER leaked into owner projection")
	}
	if _, exists := records[0]["extension-key"]; exists {
		t.Fatal("raw extension expanded typed schema")
	}
	bad := apply(certificates, "security.certificate.list", `[{"identifier":"certificate-A","subject-summary":"invalid DER","is-identity":false,"data":"AQ=="}]`, false, secondID, at.Add(time.Minute))
	if item(bad, "security.certificate.list").State != "invalid" {
		t.Fatal("non-certificate DER accepted")
	}
}

// One status report can carry several long lists. The provenance the server
// adds to every element must not push the stored document over its budget,
// because that refuses the whole report.
func TestApplyKeepsSeveralLongListsWithTheirProvenance(t *testing.T) {
	elements := make([]map[string]string, 3300)
	for i := range elements {
		elements[i] = map[string]string{"identifier": strconv.Itoa(i)}
	}
	list, err := json.Marshal(elements)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"account.list.caldav", "account.list.carddav", "account.list.google"}
	var items []ItemValue
	for _, name := range names {
		items = append(items, ItemValue{Name: name, Value: list})
	}
	document, err := Apply(DeviceFacts{}, items, true, uuid.New(), time.Now(), everyTypedItem())
	if err != nil {
		t.Fatalf("a report with three long lists was refused: %v", err)
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := Decode(encoded)
	if err != nil {
		t.Fatalf("the stored document cannot be read back: %v", err)
	}
	for _, name := range names {
		var kept []json.RawMessage
		if got := itemNamed(t, stored, name); got.State != "reported" || json.Unmarshal(got.Value, &kept) != nil || len(kept) != len(elements) {
			t.Fatalf("%s: state %s with %d of %d elements", name, got.State, len(kept), len(elements))
		}
	}
}
