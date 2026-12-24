package custompref

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

func fixtureValidator(t *testing.T) *Validator {
	t.Helper()
	validator, err := New()
	if err != nil {
		t.Fatal(err)
	}
	return validator
}

func TestLimitsLoadStrictlyFromEmbeddedFile(t *testing.T) {
	limits, err := LoadLimits()
	if err != nil || limits.NestingDepth <= 0 || limits.PayloadBytes <= 0 {
		t.Fatalf("limits=%#v err=%v", limits, err)
	}
	if !strings.Contains(string(limitsJSON), fmt.Sprintf(`"nestingDepth": %d`, limits.NestingDepth)) {
		t.Fatal("limits fixture text does not contain the nesting bound as expected")
	}
	for name, raw := range map[string]string{
		"unknown field":  strings.Replace(string(limitsJSON), `"formatVersion": 1,`, `"formatVersion": 1, "surprise": 1,`, 1),
		"zero bound":     strings.Replace(string(limitsJSON), fmt.Sprintf(`"nestingDepth": %d`, limits.NestingDepth), `"nestingDepth": 0`, 1),
		"wrong format":   strings.Replace(string(limitsJSON), `"formatVersion": 1`, `"formatVersion": 2`, 1),
		"trailing value": string(limitsJSON) + "{}",
		"empty":          "",
	} {
		if _, err := parseLimits([]byte(raw)); !errors.Is(err, ErrLimitsUnavailable) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

func TestValidateDomain(t *testing.T) {
	validator := fixtureValidator(t)
	for _, domain := range []string{"com.example.vendor1", "org.example.App-Name", "io.m7kni.x", "a1.b2", "COM.Example.Vendor"} {
		if err := validator.ValidateDomain(domain); err != nil {
			t.Errorf("%q: %v", domain, err)
		}
	}
	long := strings.Repeat("a", validator.Limits().DomainLabelBytes+1)
	for domain, want := range map[string]error{
		"":                       ErrDomainSyntax,
		"vendor1":                ErrDomainSyntax,
		".com.example":           ErrDomainSyntax,
		"com.example.":           ErrDomainSyntax,
		"com..example":           ErrDomainSyntax,
		"com.example.vendor_one": ErrDomainSyntax,
		"com.example.-vendor":    ErrDomainSyntax,
		"com.example.vendor-":    ErrDomainSyntax,
		"com.exam ple":           ErrDomainSyntax,
		"com.exämple.app":        ErrDomainSyntax,
		"com.example.app\n":      ErrDomainSyntax,
		"com.example." + long:    ErrDomainSyntax,
		strings.Repeat("ab.", validator.Limits().DomainBytes/3+2): ErrDomainSyntax,
		"com.brewmdm.agent":                         ErrReservedDomain,
		"xyz.techitout.appAutoPatch":                ErrReservedDomain,
		"XYZ.techitout.appAutoPatch.labels.finance": ErrReservedDomain,
		"App.Brewmdm.thing":                         ErrReservedDomain,
		"app.brewmdm.agent-trust":                   ErrReservedDomain,
		"uk.brewmdm.agent-trust":                    ErrReservedDomain,
		"UK.BrewMDM.daemon":                         ErrReservedDomain,
		"com.apple":                                 ErrAppleDomain,
		"com.apple.finder":                          ErrAppleDomain,
		"COM.APPLE.finder":                          ErrAppleDomain,
		"com.apple.notAGeneratedType":               ErrAppleDomain,
	} {
		if err := validator.ValidateDomain(domain); !errors.Is(err, want) || !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: err=%v want %v", domain, err, want)
		}
	}
	// A bare label under the budget but a single label is syntax, not Apple.
	if err := validator.ValidateDomain("com"); !errors.Is(err, ErrDomainSyntax) {
		t.Errorf("single label: %v", err)
	}
}

func TestAppleDomainCollisionNamesGeneratedType(t *testing.T) {
	validator := fixtureValidator(t)
	var apple *AppleDomainError
	for _, domain := range []string{"com.apple.TCC.configuration-profile-policy", "com.apple.finder"} {
		err := validator.ValidateDomain(domain)
		if !errors.As(err, &apple) || !apple.Generated || !errors.Is(err, ErrAppleDomain) {
			t.Fatalf("%s generated type: %v", domain, err)
		}
	}
	err := validator.ValidateDomain("com.apple.notAGeneratedType")
	if !errors.As(err, &apple) || apple.Generated {
		t.Fatalf("no generated type: %v", err)
	}
}

func TestParseJSONTypesNestedValues(t *testing.T) {
	validator := fixtureValidator(t)
	values, err := validator.ParseJSON([]byte(`{"s":"x","i":7,"neg":-3,"r":1.5,"e":1e3,"b":true,"z":0.0,"a":[1,"two",false,[2.5],{"k":"v"}],"d":{"n":{"m":[]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Kind{"s": KindString, "i": KindInteger, "neg": KindInteger, "r": KindReal, "e": KindReal, "b": KindBool, "z": KindReal, "a": KindArray, "d": KindDict}
	for key, kind := range want {
		if values[key].Kind != kind {
			t.Errorf("%s kind=%d want %d", key, values[key].Kind, kind)
		}
	}
	if values["neg"].Int != -3 || values["r"].Real != 1.5 || values["e"].Real != 1000 {
		t.Fatalf("values=%#v", values)
	}
	array := values["a"].Array
	if len(array) != 5 || array[0].Kind != KindInteger || array[1].Kind != KindString || array[2].Kind != KindBool || array[3].Kind != KindArray || array[4].Kind != KindDict {
		t.Fatalf("array=%#v", array)
	}
}

func TestParseJSONRefusals(t *testing.T) {
	validator := fixtureValidator(t)
	limits := validator.Limits()
	nest := func(depth int) string {
		return strings.Repeat(`{"a":`, depth) + `1` + strings.Repeat(`}`, depth)
	}
	items := func(count int) string {
		return `{"a":[` + strings.TrimSuffix(strings.Repeat("1,", count), ",") + `]}`
	}
	keys := func(count int) string {
		var buffer strings.Builder
		buffer.WriteString("{")
		for index := range count {
			if index > 0 {
				buffer.WriteString(",")
			}
			fmt.Fprintf(&buffer, `"k%d":1`, index)
		}
		buffer.WriteString("}")
		return buffer.String()
	}
	// Many small arrays stay under the per-array and byte budgets yet exceed
	// the total number of values.
	totalValues := `{"a":[` + strings.TrimSuffix(strings.Repeat("["+strings.TrimSuffix(strings.Repeat("1,", 1000), ",")+"],", 5), ",") + `]}`
	for _, tc := range []struct {
		name, input string
		want        error
	}{
		{"empty input", ``, ErrLimit},
		{"array root", `[1]`, ErrInvalid},
		{"scalar root", `1`, ErrInvalid},
		{"trailing content", `{"a":1} {"b":2}`, ErrInvalid},
		{"empty object", `{}`, ErrEmpty},
		{"null", `{"a":null}`, ErrValueType},
		{"nested null", `{"a":[1,null]}`, ErrValueType},
		{"duplicate key", `{"a":1,"a":2}`, ErrDuplicateKey},
		{"nested duplicate key", `{"a":{"b":1,"b":2}}`, ErrDuplicateKey},
		{"empty key", `{"":1}`, ErrInvalid},
		{"huge integer", `{"a":9223372036854775808}`, ErrValueType},
		{"huge real", `{"a":1e999}`, ErrValueType},
		{"NUL in string", `{"a":"x\u0000y"}`, ErrInvalid},
		{"carriage return", `{"a":"x\ry"}`, ErrInvalid},
		{"control in key", `{"a\u0001":1}`, ErrInvalid},
		{"envelope PayloadType", `{"PayloadType":"x"}`, ErrEnvelopeKey},
		{"envelope PayloadUUID", `{"PayloadUUID":"x"}`, ErrEnvelopeKey},
		{"envelope PayloadDisplayName", `{"PayloadDisplayName":"x"}`, ErrEnvelopeKey},
		{"depth at limit", nest(limits.NestingDepth), nil},
		{"depth over limit", nest(limits.NestingDepth + 1), ErrLimit},
		{"array depth over limit", strings.Repeat(`{"a":[`, limits.NestingDepth) + `1` + strings.Repeat(`]}`, limits.NestingDepth), ErrLimit},
		{"array items at limit", items(limits.ArrayItems), nil},
		{"array items over limit", items(limits.ArrayItems + 1), ErrLimit},
		{"keys at limit", keys(limits.DictionaryKeys), nil},
		{"keys over limit", keys(limits.DictionaryKeys + 1), ErrLimit},
		{"string at limit", `{"a":"` + strings.Repeat("x", limits.StringBytes) + `"}`, nil},
		{"string over limit", `{"a":"` + strings.Repeat("x", limits.StringBytes+1) + `"}`, ErrInvalid},
		{"key at limit", `{"` + strings.Repeat("k", limits.KeyBytes) + `":1}`, nil},
		{"key over limit", `{"` + strings.Repeat("k", limits.KeyBytes+1) + `":1}`, ErrInvalid},
		{"total values over limit", totalValues, ErrLimit},
		{"document over limit", `{"a":"` + strings.Repeat("x", limits.PayloadBytes) + `"}`, ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validator.ParseJSON([]byte(tc.input))
			if tc.want == nil {
				if err != nil {
					t.Fatalf("err=%v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("err=%v want %v", err, tc.want)
			}
		})
	}
}

func TestValidatePayloadSkipsEnvelopeAndChecksDomain(t *testing.T) {
	validator := fixtureValidator(t)
	dict := map[string]Value{
		"PayloadType": {Kind: KindString, Str: "com.example.vendor1"}, "PayloadVersion": {Kind: KindInteger, Int: 1},
		"PayloadIdentifier": {Kind: KindString, Str: "x"}, "PayloadUUID": {Kind: KindString, Str: "y"},
		"Key": {Kind: KindBool, Bool: true},
	}
	if err := validator.ValidatePayload("com.example.vendor1", dict); err != nil {
		t.Fatal(err)
	}
	if err := validator.ValidatePayload("com.apple.finder", dict); !errors.Is(err, ErrAppleDomain) {
		t.Fatalf("apple: %v", err)
	}
	if err := validator.ValidatePayload("com.example.vendor1", map[string]Value{"PayloadType": dict["PayloadType"]}); !errors.Is(err, ErrEmpty) {
		t.Fatalf("envelope only: %v", err)
	}
	if err := validator.ValidatePayload("com.example.vendor1", map[string]Value{"Blob": {}}); !errors.Is(err, ErrValueType) {
		t.Fatalf("untyped value: %v", err)
	}
}

type fixture struct {
	ProfileIdentifier string          `json:"profileIdentifier"`
	DisplayName       string          `json:"displayName"`
	Domain            string          `json:"domain"`
	Values            json.RawMessage `json:"values"`
}

func loadFixtures(t *testing.T) map[string]fixture {
	t.Helper()
	files, err := filepath.Glob("testdata/*.json")
	if err != nil || len(files) < 4 {
		t.Fatalf("fixtures=%v err=%v", files, err)
	}
	result := make(map[string]fixture, len(files))
	for _, file := range files {
		raw, err := os.ReadFile(filepath.Clean(file))
		if err != nil {
			t.Fatal(err)
		}
		var item fixture
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&item); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		result[strings.TrimSuffix(filepath.Base(file), ".json")] = item
	}
	return result
}

func buildFixture(t *testing.T, validator *Validator, item fixture) []byte {
	t.Helper()
	values, err := validator.ParseJSON(item.Values)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := validator.Build(Request{ProfileIdentifier: item.ProfileIdentifier, DisplayName: item.DisplayName, Domain: item.Domain, Values: values})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPlaceholderFixturesSerialiseToGoldenBytes(t *testing.T) {
	validator := fixtureValidator(t)
	for name, item := range loadFixtures(t) {
		t.Run(name, func(t *testing.T) {
			golden, err := os.ReadFile(filepath.Clean(filepath.Join("testdata", name+".plist")))
			if err != nil {
				t.Fatal(err)
			}
			first := buildFixture(t, validator, item)
			if !bytes.Equal(first, golden) {
				t.Fatalf("serialisation drifted from golden\n got: %s\nwant: %s", first, golden)
			}
			for range 5 {
				if again := buildFixture(t, validator, item); !bytes.Equal(again, first) {
					t.Fatal("serialisation is not deterministic")
				}
			}
		})
	}
}

// Serialised bytes read back through a generic plist decoder and rebuilt must
// be byte-identical: types (integer, real, boolean, string) survive the trip.
func TestPlaceholderFixturesRoundTripByteStably(t *testing.T) {
	validator := fixtureValidator(t)
	for name, item := range loadFixtures(t) {
		t.Run(name, func(t *testing.T) {
			first := buildFixture(t, validator, item)
			var envelope map[string]any
			if err := plist.Unmarshal(first, &envelope); err != nil {
				t.Fatal(err)
			}
			content, ok := envelope["PayloadContent"].([]any)
			if !ok || len(content) != 1 {
				t.Fatalf("content=%#v", envelope["PayloadContent"])
			}
			payload := content[0].(map[string]any)
			if payload["PayloadType"] != item.Domain {
				t.Fatalf("payload type=%v", payload["PayloadType"])
			}
			values := make(map[string]Value)
			for key, raw := range payload {
				if envelopeKey(key) {
					continue
				}
				value, ok := fromDecoded(raw)
				if !ok {
					t.Fatalf("%s decoded to unsupported %T", key, raw)
				}
				values[key] = value
			}
			if err := validator.ValidatePayload(item.Domain, values); err != nil {
				t.Fatal(err)
			}
			second, err := validator.Build(Request{ProfileIdentifier: item.ProfileIdentifier, DisplayName: item.DisplayName, Domain: item.Domain, Values: values})
			if err != nil || !bytes.Equal(first, second) {
				t.Fatalf("round trip drifted err=%v\nfirst:  %s\nsecond: %s", err, first, second)
			}
		})
	}
}

func fromDecoded(raw any) (Value, bool) {
	switch typed := raw.(type) {
	case string:
		return Value{Kind: KindString, Str: typed}, true
	case bool:
		return Value{Kind: KindBool, Bool: typed}, true
	case int64:
		return Value{Kind: KindInteger, Int: typed}, true
	case uint64:
		if typed > math.MaxInt64 {
			return Value{}, false
		}
		return Value{Kind: KindInteger, Int: int64(typed)}, true
	case float64:
		return Value{Kind: KindReal, Real: typed}, true
	case []any:
		items := make([]Value, 0, len(typed))
		for _, child := range typed {
			value, ok := fromDecoded(child)
			if !ok {
				return Value{}, false
			}
			items = append(items, value)
		}
		return Value{Kind: KindArray, Array: items}, true
	case map[string]any:
		dict := make(map[string]Value, len(typed))
		for key, child := range typed {
			value, ok := fromDecoded(child)
			if !ok {
				return Value{}, false
			}
			dict[key] = value
		}
		return Value{Kind: KindDict, Dict: dict}, true
	default:
		return Value{}, false
	}
}

func TestBuildIdentityIsStablePerIdentifierAndRefusesBadInput(t *testing.T) {
	validator := fixtureValidator(t)
	values := map[string]Value{"Key": {Kind: KindBool, Bool: true}}
	request := Request{ProfileIdentifier: "com.example.stable", DisplayName: "Stable", Domain: "com.example.vendor1", Values: values}
	first, err := validator.Build(request)
	if err != nil {
		t.Fatal(err)
	}
	request.Values = map[string]Value{"Key": {Kind: KindBool, Bool: false}}
	revised, err := validator.Build(request)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, revised) {
		t.Fatal("a revised value must change the bytes")
	}
	uuids := func(raw []byte) []string {
		var out []string
		for _, part := range strings.Split(string(raw), "<key>PayloadUUID</key><string>")[1:] {
			out = append(out, part[:36])
		}
		return out
	}
	if fmt.Sprint(uuids(first)) != fmt.Sprint(uuids(revised)) {
		t.Fatalf("revision changed UUIDs: %v vs %v", uuids(first), uuids(revised))
	}
	for name, mutate := range map[string]func(*Request){
		"empty identifier":                    func(r *Request) { r.ProfileIdentifier = "" },
		"reserved identifier":                 func(r *Request) { r.ProfileIdentifier = "app.brewmdm.thing" },
		"reserved identifier in another case": func(r *Request) { r.ProfileIdentifier = "App.BrewMDM.Agent-Trust" },
		"layer identifier":                    func(r *Request) { r.ProfileIdentifier = "com.brewmdm.layer.x" },
		"empty display name":                  func(r *Request) { r.DisplayName = "" },
		"long display name":                   func(r *Request) { r.DisplayName = strings.Repeat("n", validator.Limits().DisplayNameBytes+1) },
		"long identifier": func(r *Request) {
			r.ProfileIdentifier = strings.Repeat("i", validator.Limits().ProfileIdentifierBytes+1)
		},
		"newline identifier": func(r *Request) { r.ProfileIdentifier = "com.example.a\nb" },
		"apple domain":       func(r *Request) { r.Domain = "com.apple.finder" },
		"bad domain":         func(r *Request) { r.Domain = "vendor" },
		"no values":          func(r *Request) { r.Values = nil },
		"envelope key":       func(r *Request) { r.Values = map[string]Value{"PayloadIdentifier": {Kind: KindString, Str: "x"}} },
		"untyped value":      func(r *Request) { r.Values = map[string]Value{"Key": {}} },
	} {
		t.Run(name, func(t *testing.T) {
			bad := Request{ProfileIdentifier: "com.example.stable", DisplayName: "Stable", Domain: "com.example.vendor1", Values: values}
			mutate(&bad)
			if _, err := validator.Build(bad); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestBuildRefusesOversizeSerialisedProfile(t *testing.T) {
	validator := fixtureValidator(t)
	limits := validator.Limits()
	// Each string is within the per-string budget; together they exceed the
	// serialised payload budget while staying inside the item budgets.
	values := make(map[string]Value)
	for index := range limits.PayloadBytes/limits.StringBytes + 2 {
		values[fmt.Sprintf("k%d", index)] = Value{Kind: KindString, Str: strings.Repeat("x", limits.StringBytes)}
	}
	if len(values) > limits.DictionaryKeys {
		t.Fatal("test shape exceeds the key budget")
	}
	_, err := validator.Build(Request{ProfileIdentifier: "com.example.big", DisplayName: "Big", Domain: "com.example.vendor1", Values: values})
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("err=%v", err)
	}
}

func TestValidatePayloadTypesEnvelopeKeys(t *testing.T) {
	validator := fixtureValidator(t)
	key := Value{Kind: KindBool, Bool: true}
	for name, tc := range map[string]struct {
		envelope map[string]Value
		ok       bool
	}{
		"string display name":      {map[string]Value{"PayloadDisplayName": {Kind: KindString, Str: "n"}}, true},
		"nested dict display name": {map[string]Value{"PayloadDisplayName": {Kind: KindDict, Dict: map[string]Value{"a": key}}}, false},
		"array description":        {map[string]Value{"PayloadDescription": {Kind: KindArray}}, false},
		"integer organization":     {map[string]Value{"PayloadOrganization": {Kind: KindInteger, Int: 1}}, false},
		"bool removal flag":        {map[string]Value{"PayloadRemovalDisallowed": key}, true},
		"string removal flag":      {map[string]Value{"PayloadRemovalDisallowed": {Kind: KindString, Str: "y"}}, false},
		"oversize string":          {map[string]Value{"PayloadDescription": {Kind: KindString, Str: strings.Repeat("x", validator.Limits().StringBytes+1)}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			dict := map[string]Value{"boolKey1": key}
			for k, v := range tc.envelope {
				dict[k] = v
			}
			err := validator.ValidatePayload("com.example.vendor1", dict)
			if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrInvalid)) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}
