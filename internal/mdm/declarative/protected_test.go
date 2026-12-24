package declarative

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

const (
	relayOnlyPayload = `{"VisibleName":"Fixture relay","Relays":[{"HTTP3RelayURL":"https://relay.example.test/"}]}`
	testReference    = protectedReferencePrefix + "7b0e5f3a-0c52-4d52-9d5d-0f8d6f3f5f11"
	// The same reference text with its first letter spelt as a JSON escape: the
	// raw bytes do not hold the marker, the decoded string does.
	escapedReference = `\u0042REWMDM-PROTECTED:7b0e5f3a-0c52-4d52-9d5d-0f8d6f3f5f11`
	storedRelay      = `{"VisibleName":"Fixture relay","Relays":[{"HTTP3RelayURL":"https://relay.example.test/","AdditionalHTTPHeaderFields":{"Authorization":"` + testReference + `"}}]}`
)

// AC3: a credential-named header in the payload stays refused, and the refusal
// names the path without the value. A reference is admitted only where the
// protected path puts one.
func TestRelayPayloadAdmissionKeepsRefusingPlainCredentialHeaders(t *testing.T) {
	t.Parallel()
	target := nestedKeyMacTarget()
	target.OSVersion = "27.0"
	const kind = protectedRelayType
	const synthetic = "SYNTHETIC-RELAY-TOKEN"
	plain := `{"VisibleName":"r","Relays":[{"HTTP3RelayURL":"https://relay.example.test/","AdditionalHTTPHeaderFields":{"Authorization":"` + synthetic + `"}}]}`
	err := validateSave("configuration", kind, "com.example.relay", mustPayload(t, plain), target, false)
	if err == nil || !strings.Contains(err.Error(), "Relays[0].AdditionalHTTPHeaderFields.Authorization") || strings.Contains(err.Error(), synthetic) {
		t.Fatalf("plain Authorization header error = %v, want a refusal naming the path only", err)
	}
	if err := validateSave("configuration", kind, "com.example.relay", mustPayload(t, storedRelay), target, false); err != nil {
		t.Fatalf("a protected reference was refused: %v", err)
	}
	// Only the exact reference form is exempt, not a lookalike or another value.
	for _, value := range []string{protectedReferencePrefix + "not-a-uuid", strings.ToUpper(testReference), "Bearer " + synthetic} {
		forged := strings.Replace(storedRelay, testReference, value, 1)
		if err := validateSave("configuration", kind, "com.example.relay", mustPayload(t, forged), target, false); err == nil {
			t.Fatalf("header value %q was admitted", value)
		}
	}
}

func TestPlanProtectedRefusals(t *testing.T) {
	t.Parallel()
	const dns = "com.apple.configuration.network.dns-settings"
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	headerLimit, valueLimit := int(limits.DeclarationProtectedHeaderUTF8Bytes), int(limits.DeclarationProtectedValueUTF8Bytes) // #nosec G115 -- the limits authority rejects values at or above MaxInt32.
	set := func(header, value string) []ProtectedValueInput {
		return []ProtectedValueInput{{Header: header, Value: value}}
	}
	good := set("Authorization", "Bearer SYNTHETIC-RELAY-TOKEN")
	keep := []ProtectedValueInput{{Header: "Authorization", Keep: true}}
	many := make([]ProtectedValueInput, limits.DeclarationProtectedValueItems+1)
	for index := range many {
		many[index] = ProtectedValueInput{Header: "X-H" + strings.Repeat("a", index), Value: "SYNTHETIC"}
	}
	withHeaders := func(members string) string {
		return `{"Relays":[{"HTTP3RelayURL":"https://relay.example.test/","AdditionalHTTPHeaderFields":{` + members + `}}]}`
	}
	// Controls: each bound admits exactly its limit.
	for name, inputs := range map[string][]ProtectedValueInput{
		"items": many[1:], "header": set(strings.Repeat("a", headerLimit), "x"), "value": set("Authorization", strings.Repeat("a", valueLimit)),
	} {
		if _, err := planProtected(protectedRelayType, []byte(relayOnlyPayload), nil, inputs); err != nil {
			t.Fatalf("%s at the limit: %v", name, err)
		}
	}
	type refusal struct {
		name, kind, payload, current string
		inputs                       []ProtectedValueInput
	}
	tests := []refusal{
		{"another declaration type", dns, relayOnlyPayload, "", good},
		{"relay index out of range", protectedRelayType, relayOnlyPayload, "", []ProtectedValueInput{{RelayIndex: 1, Header: "Authorization", Value: "x"}}},
		{"negative relay index", protectedRelayType, relayOnlyPayload, "", []ProtectedValueInput{{RelayIndex: -1, Header: "Authorization", Value: "x"}}},
		{"header over the limit", protectedRelayType, relayOnlyPayload, "", set(strings.Repeat("a", headerLimit+1), "x")},
		{"value over the limit", protectedRelayType, relayOnlyPayload, "", set("Authorization", strings.Repeat("a", valueLimit+1))},
		{"too many entries", protectedRelayType, relayOnlyPayload, "", many},
		{"header already in the payload, any case", protectedRelayType, withHeaders(`"authorization":"x"`), "", good},
		{"same header twice, any case", protectedRelayType, relayOnlyPayload, "", append(set("AUTHORIZATION", "y"), good...)},
		{"another header repeated beside it, any case", protectedRelayType, withHeaders(`"X-Tag":"a","x-tag":"b"`), "", good},
		{"kept header also in the payload, any case", protectedRelayType, withHeaders(`"authorization":"x"`), storedRelay, keep},
		{"headers member is not an object", protectedRelayType, `{"Relays":[{"AdditionalHTTPHeaderFields":"x"}]}`, "", good},
		{"keep of a header that is not stored", protectedRelayType, relayOnlyPayload, storedRelay, []ProtectedValueInput{{Header: "X-Other", Keep: true}, keep[0]}},
		{"keep at another relay", protectedRelayType, `{"Relays":[{},{}]}`, storedRelay, []ProtectedValueInput{{RelayIndex: 1, Header: "Authorization", Keep: true}}},
		{"keep on a create", protectedRelayType, relayOnlyPayload, "", keep},
		{"remove of a header that is not stored", protectedRelayType, relayOnlyPayload, "", []ProtectedValueInput{{Header: "Authorization", Remove: true}}},
		{"keep and remove", protectedRelayType, relayOnlyPayload, storedRelay, []ProtectedValueInput{{Header: "Authorization", Keep: true, Remove: true}}},
		{"keep and value", protectedRelayType, relayOnlyPayload, storedRelay, []ProtectedValueInput{{Header: "Authorization", Keep: true, Value: "x"}}},
		{"no decision in the entry", protectedRelayType, relayOnlyPayload, storedRelay, []ProtectedValueInput{{Header: "Authorization"}}},
		{"supplied reference in a header, even the declaration's own", protectedRelayType, storedRelay, storedRelay, nil},
		{"supplied reference beside its keep", protectedRelayType, storedRelay, storedRelay, keep},
	}
	// No hop-by-hop or message framing field, whatever its case, and only tokens.
	for _, header := range append([]string{"", "Auth orization", "Authorization:", "Authorization\u00e9", ":authority", "X-A\r\nX-B", "Transfer-ENCODING", "HOST"}, refusedHeaderNames...) {
		tests = append(tests, refusal{"header " + header, protectedRelayType, relayOnlyPayload, "", set(header, "x")})
	}
	// Printable ASCII only, with no space at either end, and no reference text.
	for _, value := range []string{"", " x", "x ", "\tx", "a\tb", "x\r\nX-Other: y", "x\x00", "x\x7f", "x\u0085y", "x\u009by", "x\u2028y", "x\u00e9", "\xff", testReference, "Bearer " + strings.ToLower(testReference)} {
		tests = append(tests, refusal{"value " + value, protectedRelayType, relayOnlyPayload, "", set("Authorization", value)})
	}
	// Reference text anywhere in a supplied payload, however it is spelt.
	for _, spelt := range []string{testReference, escapedReference, strings.ToLower(testReference), "x" + testReference, protectedReferencePrefix} {
		for place, payload := range map[string]string{
			"header":       withHeaders(`"Authorization":"` + spelt + `"`),
			"plain header": withHeaders(`"X-Tag":"` + spelt + `"`),
			"name":         `{"VisibleName":"` + spelt + `","Relays":[{}]}`,
			"key":          `{"Relays":[{"` + spelt + `":"x"}]}`,
			"array":        `{"MatchDomains":["a",["` + spelt + `"]],"Relays":[{}]}`,
		} {
			tests = append(tests,
				refusal{"reference " + spelt + " in " + place, protectedRelayType, payload, "", nil},
				refusal{"reference " + spelt + " in " + place + " beside a value", protectedRelayType, payload, "", set("X-New", "x")},
				refusal{"reference " + spelt + " in " + place + " of another type", dns, payload, "", nil})
		}
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var current []byte
			if test.current != "" {
				current = []byte(test.current)
			}
			_, err := planProtected(test.kind, []byte(test.payload), current, test.inputs)
			if !errors.Is(err, errDeclarationValidation) {
				t.Fatalf("error = %v, want a declaration validation refusal", err)
			}
			if strings.Contains(err.Error(), "SYNTHETIC") || strings.Contains(err.Error(), protectedReferencePrefix) {
				t.Fatal("the refusal echoes a value or a reference")
			}
		})
	}
	// Control for the escaped cases: the raw bytes really do not hold the marker,
	// so a scan of the raw bytes admits them.
	if strings.Contains(escapedReference, protectedReferencePrefix) || !json.Valid([]byte(`"`+escapedReference+`"`)) {
		t.Fatal("the escaped reference is not an escaped spelling")
	}
}

func TestPlanProtectedDecisions(t *testing.T) {
	t.Parallel()
	headersOf := func(t *testing.T, plan protectedPlan) map[string]any {
		t.Helper()
		var payload struct {
			Relays []struct{ AdditionalHTTPHeaderFields map[string]any }
		}
		if err := json.Unmarshal(plan.payload, &payload); err != nil || len(payload.Relays) != 1 {
			t.Fatalf("plan payload = %s, %v", plan.payload, err)
		}
		return payload.Relays[0].AdditionalHTTPHeaderFields
	}
	value := ProtectedValueInput{Header: "Authorization", Value: "Bearer SYNTHETIC-RELAY-TOKEN"}

	created, err := planProtected(protectedRelayType, []byte(relayOnlyPayload), nil, []ProtectedValueInput{value})
	if err != nil || len(created.rows) != 1 || created.removes || strings.Contains(string(created.payload), "SYNTHETIC") || headersOf(t, created)["Authorization"] != protectedReferencePrefix+created.rows[0].id.String() {
		t.Fatalf("create plan = %+v, %v; want one row and a payload holding only its reference", created, err)
	}
	// The same value again is another reference, so another server token.
	rotated, err := planProtected(protectedRelayType, []byte(relayOnlyPayload), created.payload, []ProtectedValueInput{value})
	if err != nil || len(rotated.rows) != 1 || rotated.rows[0].id == created.rows[0].id || string(rotated.payload) == string(created.payload) {
		t.Fatalf("rotation plan = %+v, %v; want a new reference", rotated, err)
	}
	// Keep carries the stored reference and its spelling, with nothing to seal.
	renamed := []byte(strings.Replace(relayOnlyPayload, "Fixture", "Renamed", 1))
	kept, err := planProtected(protectedRelayType, renamed, []byte(storedRelay), []ProtectedValueInput{{Header: "AUTHORIZATION", Keep: true}})
	if err != nil || len(kept.rows) != 0 || kept.removes || len(headersOf(t, kept)) != 1 || headersOf(t, kept)["Authorization"] != testReference {
		t.Fatalf("keep plan = %s %+v, %v", kept.payload, kept, err)
	}
	removed, err := planProtected(protectedRelayType, renamed, []byte(storedRelay), []ProtectedValueInput{{Header: "authorization", Remove: true}})
	if err != nil || !removed.removes || strings.Contains(string(removed.payload), protectedReferencePrefix) {
		t.Fatalf("remove plan = %s %+v, %v", removed.payload, removed, err)
	}
	// Proxy-Authorization is the usual relay credential and is not refused.
	if _, err := planProtected(protectedRelayType, []byte(relayOnlyPayload), nil, []ProtectedValueInput{{Header: "Proxy-Authorization", Value: "x"}}); err != nil {
		t.Fatalf("Proxy-Authorization error = %v", err)
	}
	// A payload with no protected part is stored byte for byte.
	const ordinary = `{ "A" : 1.0 }`
	untouched, err := planProtected("com.apple.configuration.example", []byte(ordinary), nil, nil)
	if err != nil || string(untouched.payload) != ordinary {
		t.Fatalf("ordinary plan = %s, %v", untouched.payload, err)
	}

	keep := []ProtectedValueInput{{Header: "Authorization", Keep: true}}
	for name, test := range map[string]struct {
		payload, cause string
		inputs         []ProtectedValueInput
	}{
		"an ordinary edit passes over it":   {relayOnlyPayload, ProtectedHeaderDecisionRequired, nil},
		"a plain header takes its place":    {strings.Replace(storedRelay, testReference, "x", 1), ProtectedHeaderDecisionRequired, nil},
		"its relay is dropped":              {`{"VisibleName":"r"}`, ProtectedHeaderDecisionRequired, nil},
		"another header is added":           {relayOnlyPayload, ProtectedHeaderDecisionRequired, []ProtectedValueInput{{Header: "X-New", Value: "x"}}},
		"the HTTP/3 URL changes under keep": {strings.Replace(relayOnlyPayload, "relay.example.test", "other.example.test", 1), ProtectedHeaderValueRequired, keep},
		"an HTTP/2 URL is added under keep": {strings.Replace(relayOnlyPayload, `{"HTTP3`, `{"HTTP2RelayURL":"https://other.example.test/","HTTP3`, 1), ProtectedHeaderValueRequired, keep},
		"a relay is inserted before it":     {strings.Replace(relayOnlyPayload, `[{`, `[{"HTTP3RelayURL":"https://other.example.test/"},{`, 1), ProtectedHeaderValueRequired, keep},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := planProtected(protectedRelayType, []byte(test.payload), []byte(storedRelay), test.inputs)
			refused, ok := OperatorProtectedHeaderRefusal(classifyOperatorMutation(err))
			if !ok || refused.Cause != test.cause || refused.KeyPath != "Relays.0.AdditionalHTTPHeaderFields.Authorization" {
				t.Fatalf("refusal = %+v (%v), want %s naming the header", refused, err, test.cause)
			}
		})
	}
	// Supplying the value again is how a changed relay keeps a credential.
	moved := strings.Replace(relayOnlyPayload, "relay.example.test", "other.example.test", 1)
	if _, err := planProtected(protectedRelayType, []byte(moved), []byte(storedRelay), []ProtectedValueInput{value}); err != nil {
		t.Fatalf("new value on a changed relay: %v", err)
	}
}

func TestPlanProtectedRelayRequiresHTTPS(t *testing.T) {
	t.Parallel()
	const http2 = `"HTTP2RelayURL":"http://relay.invalid/"`
	const https2 = `"HTTP2RelayURL":"HTTPS://relay.invalid/"`
	const http3 = `"HTTP3RelayURL":"http://relay.invalid/{target_host}/{target_port}"`
	const https3 = `"HTTP3RelayURL":"https://relay.invalid/{target_host}/{target_port}"`
	// Inert input to exercise a new write, never sent or sealed.
	write := ProtectedValueInput{Header: "Authorization", Value: "x"}
	keep := ProtectedValueInput{Header: "Authorization", Keep: true}
	remove := ProtectedValueInput{Header: "Authorization", Remove: true}
	legacy := `{"Relays":[{` + http2 + `,"AdditionalHTTPHeaderFields":{"Authorization":"` + testReference + `"}}]}`
	for _, tc := range []struct {
		name, relays, current string
		input                 ProtectedValueInput
		refusedKey, reason    string
	}{
		{name: "HTTP2 only", relays: `{` + http2 + `}`, input: write, refusedKey: "HTTP2RelayURL", reason: httpsURLReason},
		{name: "HTTP3 only", relays: `{` + http3 + `}`, input: write, refusedKey: "HTTP3RelayURL", reason: httpsURLReason},
		{name: "both URLs must be HTTPS", relays: `{` + https2 + `,` + http3 + `}`, input: write, refusedKey: "HTTP3RelayURL", reason: httpsURLReason},
		{name: "keep on unchanged legacy HTTP", relays: `{` + http2 + `}`, current: legacy, input: keep, refusedKey: "HTTP2RelayURL", reason: httpsURLReason},
		{name: "malformed HTTPS still refused", relays: `{"HTTP2RelayURL":"https:///"}`, input: write, refusedKey: "HTTP2RelayURL", reason: invalidURLReason},
		{name: "userinfo still refused", relays: `{"HTTP2RelayURL":"https://fixture@relay.invalid/"}`, input: write, refusedKey: "HTTP2RelayURL", reason: credentialKeyReason},
		{name: "HTTPS URL and HTTPS template", relays: `{` + https2 + `,` + https3 + `}`, input: write},
		{name: "unattached HTTP relay", relays: `{` + https3 + `},{` + http2 + `}`, input: write},
		{name: "remove from legacy HTTP", relays: `{` + http2 + `}`, current: legacy, input: remove},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"VisibleName":"Fixture relay","Relays":[` + tc.relays + `]}`)
			_, err := planProtected(protectedRelayType, raw, []byte(tc.current), []ProtectedValueInput{tc.input})
			if tc.refusedKey == "" {
				if err != nil {
					t.Fatal("unexpected write refusal")
				}
				return
			}
			if !errors.Is(err, errDeclarationValidation) || !strings.Contains(err.Error(), "Relays[0]."+tc.refusedKey+": "+tc.reason) {
				t.Fatal("expected a validation refusal naming the URL field and fixed reason")
			}
		})
	}
	t.Run("ordinary HTTP relay", func(t *testing.T) {
		raw := `{"VisibleName":"Fixture relay","Relays":[{` + http2 + `}]}`
		plan, err := planProtected(protectedRelayType, []byte(raw), nil, nil)
		if err != nil || string(plan.payload) != raw {
			t.Fatal("ordinary relay was refused or rewritten")
		}
		target := nestedKeyMacTarget()
		target.OSVersion = "27.0"
		if err := validateSave("configuration", protectedRelayType, "com.example.relay", mustPayload(t, raw), target, false); err != nil {
			t.Fatal("ordinary relay did not pass save validation")
		}
	})
}

// Each decision and value reaches the authenticated input distinctly.
func TestProtectedReceiptInputBindsEveryDecision(t *testing.T) {
	t.Parallel()
	seen := map[string]string{}
	for name, input := range map[string]ProtectedValueInput{
		"base":       {Header: "Authorization", Value: "SYNTHETIC"},
		"value":      {Header: "Authorization", Value: "SYNTHETIC-2"},
		"header":     {Header: "X-Other", Value: "SYNTHETIC"},
		"relay":      {RelayIndex: 1, Header: "Authorization", Value: "SYNTHETIC"},
		"keep":       {Header: "Authorization", Keep: true},
		"remove":     {Header: "Authorization", Remove: true},
		"no meaning": {Header: "Authorization"},
	} {
		encoded, err := encodeProtectedDecisions([]ProtectedValueInput{input})
		if err != nil {
			t.Fatal(err)
		}
		if other, repeated := seen[string(encoded)]; repeated {
			t.Fatalf("%s and %s share an encoding", name, other)
		}
		seen[string(encoded)] = name
	}
	lower, err := encodeProtectedDecisions([]ProtectedValueInput{{Header: "authorization", Value: "SYNTHETIC"}})
	if err != nil || seen[string(lower)] != "base" {
		t.Fatal("header case changed the decision identity")
	}
}

func TestProtectedServeErrorSeparatesPermanentFailures(t *testing.T) {
	t.Parallel()
	permanent := error(&protectedServeError{identifier: "com.example.relay", permanent: true})
	retried := error(&protectedServeError{identifier: "com.example.relay"})
	for name, err := range map[string]error{"permanent": permanent, "retried": retried} {
		if !errors.Is(err, ErrProtectedValueUnavailable) || !strings.Contains(err.Error(), "com.example.relay") {
			t.Fatalf("%s error = %v, want one naming its declaration", name, err)
		}
	}
	if !errors.Is(permanent, ErrDeclarationNotFound) || errors.Is(retried, ErrDeclarationNotFound) {
		t.Fatal("only a permanent failure is answered as an absent declaration")
	}
	if _, ok := protectedReference(protectedReferencePrefix + uuid.Nil.String()); ok {
		t.Fatal("the nil id is not a reference")
	}
}
