package deviceread

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestClassifyDeclarationDriftPrecedence(t *testing.T) {
	one, two := "one", "two"
	valid, invalid := "valid", "invalid"
	yes, no := true, false
	for _, test := range []struct {
		name, want string
		sent       *DeclarationSent
		reported   *DeclarationReported
	}{
		{"unexpected", "unexpected", nil, &DeclarationReported{}}, {"pending", "pending", &DeclarationSent{}, nil}, {"stale token", "stale-token", &DeclarationSent{ServerToken: one}, &DeclarationReported{ServerToken: two}}, {"invalid before inactive", "invalid", &DeclarationSent{ServerToken: one}, &DeclarationReported{ServerToken: one, Valid: invalid, Active: no}}, {"inactive", "inactive", &DeclarationSent{ServerToken: one}, &DeclarationReported{ServerToken: one, Valid: valid, Active: no}}, {"matched", "matched", &DeclarationSent{ServerToken: one}, &DeclarationReported{ServerToken: one, Valid: valid, Active: yes}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := classifyDeclarationDrift(test.sent, test.reported); got != test.want {
				t.Fatalf("got %s want %s", got, test.want)
			}
		})
	}
}

func TestDeclarativePreSyncRefusalIsServerDerived(t *testing.T) {
	supervised := true
	token := strings.Repeat("a", 64)
	channel, err := buildMDMDeclarativeChannel(uuid.New(), "device", nil, nil, true, false, &supervised, schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}, json.RawMessage(`{}`), &token, nil, nil, nil, nil, 0, nil)
	if err != nil || !channel.PreSyncRefusal.Refused || channel.PreSyncRefusal.Reason == nil || *channel.PreSyncRefusal.Reason != "not-enabled" {
		t.Fatalf("channel=%#v err=%v", channel, err)
	}
	unknown, err := buildMDMDeclarativeChannel(uuid.New(), "device", nil, nil, true, false, nil, schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "device", Scope: "system"}, json.RawMessage(`{}`), &token, nil, nil, nil, nil, 0, nil)
	if err != nil || unknown.SupervisionKnown || unknown.Supervised != nil || !unknown.PreSyncRefusal.Refused || unknown.PreSyncRefusal.Reason == nil || *unknown.PreSyncRefusal.Reason != "unsupported-target" {
		t.Fatalf("unknown=%#v err=%v", unknown, err)
	}
}

func TestMalformedReportedDeclarationsCannotDisableTheDeviceRead(t *testing.T) {
	for _, reported := range []json.RawMessage{
		json.RawMessage(`"not-an-object"`),
		json.RawMessage(`{"configurations":[{"identifier":"","server-token":"device-controlled"}]}`),
	} {
		channel, err := buildMDMDeclarativeChannel(uuid.New(), "device", nil, nil, true, false, nil, schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "device", Scope: "system"}, json.RawMessage(`{}`), nil, nil, nil, nil, nil, 0, reported)
		if err != nil {
			t.Fatalf("reported=%s err=%v", reported, err)
		}
		if len(channel.Declarations) != 0 {
			t.Fatalf("reported=%s declarations=%#v", reported, channel.Declarations)
		}
	}
}

// A server token is an unsalted hash of the declaration payload text. Whatever a
// fleet.read caller can see must not let them confirm a guessed payload.
func TestDeclarationReadCarriesNoServerToken(t *testing.T) {
	sentToken := strings.Repeat("a", 64)
	reportedToken := strings.Repeat("b", 64)
	declarationsToken := strings.Repeat("c", 64)
	manifest := json.RawMessage(`{"Declarations":{"Activations":[],"Configurations":[{"Identifier":"com.example.sent","ServerToken":"` + sentToken + `"},{"Identifier":"com.example.matched","ServerToken":"` + reportedToken + `"}],"Assets":[],"Management":[]},"DeclarationsToken":"manifest"}`)
	reported := json.RawMessage(`{"configurations":[{"identifier":"com.example.sent","server-token":"` + reportedToken + `","active":true,"valid":"valid"},{"identifier":"com.example.matched","server-token":"` + reportedToken + `","active":true,"valid":"valid"}]}`)
	channel, err := buildMDMDeclarativeChannel(uuid.New(), "device", nil, nil, true, false, nil, schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "device", Scope: "system"}, json.RawMessage(`{}`), &declarationsToken, manifest, nil, nil, nil, 2, reported)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, declaration := range channel.Declarations {
		states[declaration.Identifier] = declaration.State
	}
	if states["com.example.sent"] != "stale-token" || states["com.example.matched"] != "matched" {
		t.Fatalf("drift must still be classified server-side: %#v", states)
	}
	encoded, err := json.Marshal(channel)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{sentToken, reportedToken, declarationsToken, "sentToken", "reportedToken", "declarationsToken", "queuedToken"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("declarative channel exposes %q: %s", secret, encoded)
		}
	}
}

func TestWithoutServerTokensMasksByKeyAtAnyDepth(t *testing.T) {
	for _, test := range []struct{ name, input, want string }{
		{"declaration lists", `{"configurations":[{"identifier":"a","server-token":"t1","active":true}],"assets":[{"server-token":"t2"}]}`, `{"assets":[{}],"configurations":[{"active":true,"identifier":"a"}]}`},
		{"capitalised manifest key", `{"Declarations":{"Configurations":[{"Identifier":"a","ServerToken":"t4"}]}}`, `{"Declarations":{"Configurations":[{"Identifier":"a"}]}}`},
		{"escaped key", `{"server-token":"t1","kept":1}`, `{"kept":1}`},
		{"background attribution", `[{"launchd":{"device-management":{"asset-identifier":"x","asset-server-token":"t3"}}}]`, `[{"launchd":{"device-management":{"asset-identifier":"x"}}}]`},
		{"large integer is not rounded", `{"server-token":"t","n":12345678901234567890}`, `{"n":12345678901234567890}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := withoutServerTokens(json.RawMessage(test.input))
			if err != nil || string(got) != test.want {
				t.Fatalf("got %s err %v, want %s", got, err, test.want)
			}
		})
	}
	// A fact that never carried a token keeps its stored bytes, whitespace and key order included.
	untouched := json.RawMessage(`{ "z": 1, "a": [true, null] }`)
	if got, err := withoutServerTokens(untouched); err != nil || string(got) != string(untouched) {
		t.Fatalf("untouched fact changed: %s %v", got, err)
	}
	// A value that the database could not have stored is refused rather than passed through.
	for _, malformed := range []string{`{"server-token":`, `{} {}`} {
		if _, err := withoutServerTokens(json.RawMessage(malformed)); err == nil {
			t.Fatalf("malformed fact %q was passed through", malformed)
		}
	}
}

// Apple's data model keeps management declarations out of activation: their
// active state is always false, so a valid one is matched without an activation
// naming it. Every other class keeps its inactive state.
func TestManagementDeclarationsMatchWithoutAnActivation(t *testing.T) {
	manifest := func(class string) json.RawMessage {
		items := map[string]any{"Activations": []any{}, "Configurations": []any{}, "Assets": []any{}, "Management": []any{}}
		items[class] = []any{map[string]string{"Identifier": "com.example.item", "ServerToken": "token"}}
		raw, err := json.Marshal(map[string]any{"Declarations": items, "DeclarationsToken": "manifest"})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, test := range []struct{ class, report, valid, state, drift string }{
		{"Management", "management", "valid", "matched", "converged"},
		{"Management", "management", "invalid", "invalid", "drifting"},
		{"Management", "management", "unknown", "invalid", "drifting"},
		{"Configurations", "configurations", "valid", "inactive", "drifting"},
		{"Assets", "assets", "valid", "inactive", "drifting"},
		{"Activations", "activations", "valid", "inactive", "drifting"},
	} {
		reported := json.RawMessage(`{"` + test.report + `":[{"identifier":"com.example.item","server-token":"token","active":false,"valid":"` + test.valid + `"}]}`)
		channel, err := buildMDMDeclarativeChannel(uuid.New(), "device", nil, nil, true, false, nil, schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "device", Scope: "system"}, json.RawMessage(`{}`), nil, manifest(test.class), nil, nil, nil, 0, reported)
		if err != nil || len(channel.Declarations) != 1 || channel.Declarations[0].State != test.state || channel.Drift != test.drift {
			t.Errorf("%s %s: channel = %+v, %v", test.class, test.valid, channel.Declarations, err)
		}
		if channel.Declarations[0].Active == nil || *channel.Declarations[0].Active {
			t.Errorf("%s: the device's own active report was changed", test.class)
		}
		if drift, sent, err := declarationDrift(manifest(test.class), reported); err != nil || sent != 1 || drift != test.drift {
			t.Errorf("%s %s: fleet drift = %q (%d sent), %v", test.class, test.valid, drift, sent, err)
		}
	}
}

// A failed predicate leaves the activation valid and inactive; the device's
// status reasons say why. The code is a constructed example: Apple's status
// reason codes are free-form strings.
func TestFailedPredicateReasonIsVisible(t *testing.T) {
	manifest := json.RawMessage(`{"Declarations":{"Activations":[{"Identifier":"com.example.activation","ServerToken":"token"}],"Configurations":[],"Assets":[],"Management":[]},"DeclarationsToken":"manifest"}`)
	reported := json.RawMessage(`{"activations":[{"identifier":"com.example.activation","server-token":"token","active":false,"valid":"valid","reasons":[{"code":"Error.PredicateFailed","description":"The predicate evaluated to false."}]}]}`)
	channel, err := buildMDMDeclarativeChannel(uuid.New(), "device", nil, nil, true, false, nil, schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "device", Scope: "system"}, json.RawMessage(`{}`), nil, manifest, nil, nil, nil, 1, reported)
	if err != nil || len(channel.Declarations) != 1 {
		t.Fatalf("channel = %+v, %v", channel, err)
	}
	if row := channel.Declarations[0]; row.State != "inactive" || len(row.ReasonCodes) != 1 || row.ReasonCodes[0] != "Error.PredicateFailed" || channel.Drift != "drifting" {
		t.Fatalf("row = %+v, drift %q", row, channel.Drift)
	}
}
