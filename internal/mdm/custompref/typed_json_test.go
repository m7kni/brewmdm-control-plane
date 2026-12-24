package custompref

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/micromdm/plist"
)

func TestD10LegacyPreferenceBytes(t *testing.T) {
	validator := fixtureValidator(t)
	for name, item := range loadFixtures(t) {
		t.Run(name, func(t *testing.T) {
			values, err := validator.ParseTypedJSON(item.Values, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := validator.Build(Request{ProfileIdentifier: item.ProfileIdentifier, DisplayName: item.DisplayName, Domain: item.Domain, Values: values})
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Clean(filepath.Join("testdata", name+".plist")))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatal("original domain-typed profile bytes changed")
			}
		})
	}
}

func TestD10TypedPreferenceCompilerCrossRead(t *testing.T) {
	validator := fixtureValidator(t)
	// The same date-looking string is used both with and without an annotation.
	const raw = `{"List":[{"Date/Key~":"2030-01-02T03:04:05Z","Raw":"AAEC/w=="},0.0],"Untyped":"2030-01-02T03:04:05Z","EmptyData":""}`
	const annotations = `{"/List/0/Date~1Key~0":"date","/List/0/Raw":"data","/EmptyData":"data"}`
	values, err := validator.ParseTypedJSON([]byte(raw), []byte(annotations))
	if err != nil {
		t.Fatal(err)
	}
	const domain = "com.example.typed"
	if err := validator.ValidatePayload(domain, values); err != nil {
		t.Fatal(err)
	}
	compiled, err := validator.Build(Request{ProfileIdentifier: "com.example.typed.profile", DisplayName: "Typed example", Domain: domain, Values: values})
	if err != nil {
		t.Fatal(err)
	}
	var readback struct {
		PayloadType    string
		PayloadContent []struct {
			PayloadType string
			List        []any
			Untyped     string
			EmptyData   []byte
		}
	}
	if err := plist.Unmarshal(compiled, &readback); err != nil {
		t.Fatal(err)
	}
	if readback.PayloadType != "Configuration" || len(readback.PayloadContent) != 1 {
		t.Fatalf("unexpected profile envelope: %#v", readback)
	}
	payload := readback.PayloadContent[0]
	if payload.PayloadType != domain || payload.Untyped != "2030-01-02T03:04:05Z" || len(payload.List) != 2 {
		t.Fatalf("unexpected preference payload: %#v", payload)
	}
	entry, ok := payload.List[0].(map[string]any)
	if !ok {
		t.Fatalf("expected nested dictionary, got %T", payload.List[0])
	}
	date, ok := entry["Date/Key~"].(time.Time)
	if !ok || date.UTC().Format(time.RFC3339) != "2030-01-02T03:04:05Z" {
		t.Fatalf("date did not cross-read as a date: %#v", entry["Date/Key~"])
	}
	data, ok := entry["Raw"].([]byte)
	if !ok || !bytes.Equal(data, []byte{0, 1, 2, 255}) {
		t.Fatalf("data did not cross-read as four bytes: %#v", entry["Raw"])
	}
	if realValue, ok := payload.List[1].(float64); !ok || realValue != 0 {
		t.Fatalf("lexical real read as %#v (%T)", payload.List[1], payload.List[1])
	}
	if len(payload.EmptyData) != 0 || !bytes.Contains(compiled, []byte("<key>EmptyData</key><data>")) {
		t.Fatal("explicit empty data was omitted or changed type")
	}
}

func TestD11BuildRefusesLossyDateWrite(t *testing.T) {
	validator := fixtureValidator(t)
	request := Request{
		ProfileIdentifier: "com.example.typed.profile", DisplayName: "Typed example", Domain: "com.example.typed",
		Values: map[string]Value{"Date": {Kind: KindDate, Date: time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC).Add(time.Millisecond)}},
	}
	if _, err := validator.Build(request); !errors.Is(err, ErrValueType) {
		t.Fatalf("lossy date write: %v", err)
	}
}

func TestD10TypedPreferenceCompilerRefusals(t *testing.T) {
	validator := fixtureValidator(t)
	for _, tc := range []struct {
		name, raw, annotations string
		want                   error
	}{
		{"unknown type", `{"x":"eA=="}`, `{"/x":"blob"}`, ErrValueType},
		{"missing value", `{"x":"eA=="}`, `{"/not-configured":"data"}`, ErrValueType},
		{"array pointer not canonical", `{"x":["eA=="]}`, `{"/x/00":"data"}`, ErrValueType},
		{"duplicate annotation", `{"x":"eA=="}`, `{"/x":"data","/x":"date"}`, ErrDuplicateKey},
		{"duplicate value", `{"x":"eA==","x":"eA=="}`, `{"/x":"data"}`, ErrDuplicateKey},
		{"wrong shape", `{"x":[]}`, `{"/x":"data"}`, ErrValueType},
		{"null", `{"x":null}`, `{"/x":"data"}`, ErrValueType},
		{"infinite real", `{"x":1e999,"y":"eA=="}`, `{"/y":"data"}`, ErrValueType},
		{"base64 without padding", `{"x":"eA"}`, `{"/x":"data"}`, ErrValueType},
		{"base64 with ignored line break", `{"x":"eA==\n"}`, `{"/x":"data"}`, ErrValueType},
		{"invalid pad bits", `{"x":"eB=="}`, `{"/x":"data"}`, ErrValueType},
		{"fractional date would lose precision", `{"x":"2030-01-02T03:04:05.1Z"}`, `{"/x":"date"}`, ErrValueType},
		{"invalid day", `{"x":"2030-02-31T03:04:05Z"}`, `{"/x":"date"}`, ErrValueType},
		{"envelope annotated as data", `{"PayloadDisplayName":"eA=="}`, `{"/PayloadDisplayName":"data"}`, ErrEnvelopeKey},
		{"nested beyond limits", strings.Repeat(`{"x":`, validator.Limits().NestingDepth+1) + `"eA=="` + strings.Repeat(`}`, validator.Limits().NestingDepth+1), `{"/x":"data"}`, ErrLimit},
		{"combined bytes beyond limits", `{"x":"` + strings.Repeat("A", validator.Limits().PayloadBytes-len(`{"x":""}`)) + `"}`, `{"/x":"data"}`, ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := validator.ParseTypedJSON([]byte(tc.raw), []byte(tc.annotations)); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
