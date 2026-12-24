package baseline

import (
	"strings"
	"testing"
)

const (
	customLaptopPreferences = "laptop/endpoint-security-preferences"
	customLaptopOnboarding  = "laptop/endpoint-security-onboarding"
)

func customRefusalFor(t *testing.T, mutate func(*Binding)) Evaluation {
	t.Helper()
	m := current(t)
	b := bindingFor(m, TemplateLaptop, 7, syntheticValue)
	mutate(&b)
	return evaluate(t, m, b, validInputs(TemplateLaptop, 7))
}

func setBound(b *Binding, row, placeholder, value string) {
	for i := range b.Values {
		if b.Values[i].Row == row && b.Values[i].Placeholder == placeholder {
			b.Values[i].Value = value
		}
	}
}

func TestCustomPreferenceRowsAreProfileRowsWithPlaceholderOnlyIdentity(t *testing.T) {
	m := current(t)
	for _, key := range []string{customLaptopPreferences, customLaptopOnboarding} {
		row, _ := m.Row(key)
		if row.Editor != EditorCustomPreference || row.Route != RouteProfile || row.PayloadType != "<third-party-domain>" || row.Channel != "device" {
			t.Errorf("%s = %+v", key, row)
		}
		if got := strings.Join(row.PlaceholderNames(), ","); got != "<tenant-value>,<third-party-domain>" {
			t.Errorf("%s placeholders = %s", key, got)
		}
		if len(row.Keys) != 1 || row.Keys[0].Path != CustomPreferenceKey {
			t.Errorf("%s keys = %+v: no vendor key name may be committed", key, row.Keys)
		}
	}
}

func TestCustomPreferenceBindingIsValidatedWithTheBoundedValidator(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Binding)
		reason string
		detail string
	}{
		{"apple domain", func(b *Binding) { setBound(b, customLaptopPreferences, "<third-party-domain>", "com.apple.dock") }, "custom-preference-domain-invalid", "<third-party-domain>"},
		{"generated apple payload type", func(b *Binding) {
			setBound(b, customLaptopOnboarding, "<third-party-domain>", "com.apple.security.firewall")
		}, "custom-preference-domain-invalid", "<third-party-domain>"},
		{"apple domain in another case", func(b *Binding) { setBound(b, customLaptopPreferences, "<third-party-domain>", "COM.Apple.dock") }, "custom-preference-domain-invalid", "<third-party-domain>"},
		{"not reverse dns", func(b *Binding) { setBound(b, customLaptopPreferences, "<third-party-domain>", "nodots") }, "custom-preference-domain-invalid", "<third-party-domain>"},
		{"label with a bad character", func(b *Binding) {
			setBound(b, customLaptopPreferences, "<third-party-domain>", "com.example.bad_label")
		}, "custom-preference-domain-invalid", "<third-party-domain>"},
		{"reserved product namespace", func(b *Binding) { setBound(b, customLaptopPreferences, "<third-party-domain>", "app.brewmdm.agent") }, "custom-preference-domain-invalid", "<third-party-domain>"},
		{"values are not json", func(b *Binding) { setBound(b, customLaptopPreferences, "<tenant-value>", "mode=on") }, "custom-preference-values-invalid", "<tenant-value>"},
		{"values are an array", func(b *Binding) { setBound(b, customLaptopPreferences, "<tenant-value>", `["a"]`) }, "custom-preference-values-invalid", "<tenant-value>"},
		{"empty dictionary", func(b *Binding) { setBound(b, customLaptopPreferences, "<tenant-value>", `{}`) }, "custom-preference-values-invalid", "<tenant-value>"},
		{"null value", func(b *Binding) { setBound(b, customLaptopPreferences, "<tenant-value>", `{"a":null}`) }, "custom-preference-values-invalid", "<tenant-value>"},
		{"duplicate key", func(b *Binding) { setBound(b, customLaptopOnboarding, "<tenant-value>", `{"a":1,"a":2}`) }, "custom-preference-values-invalid", "<tenant-value>"},
		{"profile envelope key", func(b *Binding) {
			setBound(b, customLaptopOnboarding, "<tenant-value>", `{"PayloadType":"com.example.other"}`)
		}, "custom-preference-values-invalid", "<tenant-value>"},
		{"nesting past the limits file bound", func(b *Binding) {
			setBound(b, customLaptopPreferences, "<tenant-value>", `{"a":`+strings.Repeat(`{"a":`, 20)+`1`+strings.Repeat(`}`, 21))
		}, "custom-preference-values-invalid", "<tenant-value>"},
		{"unbound domain", func(b *Binding) {
			b.Values = slicesDeleteBound(b.Values, customLaptopPreferences, "<third-party-domain>")
		}, "binding-missing", "<third-party-domain>"},
		{"unbound values", func(b *Binding) {
			b.Values = slicesDeleteBound(b.Values, customLaptopOnboarding, "<tenant-value>")
		}, "binding-missing", "<tenant-value>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := customRefusalFor(t, tc.mutate)
			var row string
			if strings.Contains(tc.name, "unbound values") || strings.Contains(tc.name, "generated") || strings.Contains(tc.name, "duplicate") || strings.Contains(tc.name, "envelope") {
				row = customLaptopOnboarding
			} else {
				row = customLaptopPreferences
			}
			refusal, ok := refusalFor(e, row, tc.reason)
			if !ok {
				t.Fatalf("refusals %v lack %s on %s", e.Refusals(), tc.reason, row)
			}
			if refusal.Detail != tc.detail || refusal.Outcome != OutcomeRefused {
				t.Errorf("refusal = %+v", refusal)
			}
			if stateOf(e, row) != StateBlocked || e.Publishable() {
				t.Errorf("state %s, publishable %v: a refused custom preference must block", stateOf(e, row), e.Publishable())
			}
			if _, err := e.PreviewToken(); err == nil {
				t.Error("a refused custom preference produced a preview token")
			}
			if text := refusal.Error(); strings.Contains(text, "com.apple") || strings.Contains(text, "nodots") || strings.Contains(text, "mode=on") {
				t.Errorf("refusal text echoes a bound value: %s", text)
			}
		})
	}
}

func slicesDeleteBound(values []BoundValue, row, placeholder string) []BoundValue {
	var out []BoundValue
	for _, v := range values {
		if v.Row == row && v.Placeholder == placeholder {
			continue
		}
		out = append(out, v)
	}
	return out
}

func TestCustomPreferenceValidRowsArePublishableAndOnlyOnTheLaptop(t *testing.T) {
	e := customRefusalFor(t, func(*Binding) {})
	if !e.Publishable() {
		t.Fatalf("refusals: %v", e.Refusals())
	}
	for _, key := range []string{customLaptopPreferences, customLaptopOnboarding} {
		if stateOf(e, key) != StateDesired {
			t.Errorf("%s state = %s, want desired-not-observed", key, stateOf(e, key))
		}
	}
	// The server removes the agent: a value for it is refused, not delivered.
	m := current(t)
	b := bindingFor(m, TemplateServer, 7, syntheticValue)
	b.Values = append(b.Values, BoundValue{Row: "server/endpoint-security-preferences", Placeholder: "<third-party-domain>", Value: syntheticCustomDomain})
	server := evaluate(t, m, b, validInputs(TemplateServer, 7))
	if _, ok := refusalFor(server, "server/endpoint-security-preferences", "binding-unexpected"); !ok || server.Publishable() {
		t.Fatalf("a server custom-preference binding was accepted: %v", server.Refusals())
	}
}

func TestCustomPreferenceRowKindIsLimitedToTheEndpointSecurityFamilies(t *testing.T) {
	m := current(t)
	row, _ := m.Row(customLaptopPreferences)
	cases := map[string]func(*Row){
		"another family":        func(r *Row) { r.Family, r.Key = "managed-preferences", "laptop/managed-preferences" },
		"wrong payload type":    func(r *Row) { r.PayloadType = "com.example.vendor" },
		"an apple payload type": func(r *Row) { r.PayloadType = "com.apple.dock" },
		"a typed key":           func(r *Row) { r.Keys = []KeyIntent{{Path: CustomPreferenceKey, Typed: TypedPPPCGrants}} },
		"a vendor key name":     func(r *Row) { r.Keys = []KeyIntent{bindTo("SomeVendorKey", "<tenant-value>")} },
		"two keys":              func(r *Row) { r.Keys = append(r.Keys, bindTo("Second", "<tenant-value>")) },
		"a literal key":         func(r *Row) { value := int64(1); r.Keys = []KeyIntent{{Path: CustomPreferenceKey, Int: &value}} },
		"a prerequisite":        func(r *Row) { r.Prerequisites = []string{PrereqUserSession} },
		"user channel":          func(r *Row) { r.Channel, r.Scope = "user", "user" },
		"declaration route":     func(r *Row) { r.Route = RouteDeclaration },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			bad := row
			bad.Keys = append([]KeyIntent(nil), row.Keys...)
			mutate(&bad)
			problems := ValidateManifest(Manifest{Format: ManifestFormat, Revision: "2026.10.9", Rows: []Row{bad}})
			if len(problems) == 0 {
				t.Fatal("a malformed custom-preference row validated")
			}
		})
	}
	// A plain supported row may not use a placeholder payload type either.
	plain, _ := m.Row("laptop/firewall")
	plain.PayloadType = "<third-party-domain>"
	if problems := ValidateManifest(Manifest{Format: ManifestFormat, Revision: "2026.10.9", Rows: []Row{plain}}); len(problems) == 0 {
		t.Fatal("a generated-editor row validated with a placeholder payload type")
	}
}

func TestCustomPreferenceTargetIsMacOSOnly(t *testing.T) {
	m := current(t)
	b := bindingFor(m, TemplateLaptop, 7, syntheticValue)
	in := validInputs(TemplateLaptop, 7)
	in.Device.OS, in.Device.Platform, in.Device.ModelFamily = "iOS", "ios", "iPhone"
	e := evaluate(t, m, b, in)
	if _, ok := refusalFor(e, customLaptopPreferences, "target-invalid"); !ok || e.Publishable() {
		t.Fatalf("a non-macOS target was accepted: %v", e.Refusals())
	}
}

// A valid but private-looking domain and dictionary reach no export surface.
func TestCustomPreferenceValuesNeverReachExportDiffOrRefusals(t *testing.T) {
	m := current(t)
	const domain = "canary-host.estate.invalid"
	const values = `{"CanaryRaw":"canary-account-4412","CanaryNestedMetadata":{"path":"/Users/canary-owner/Library/private.db"}}`
	b := bindingFor(m, TemplateLaptop, 41, func(row, placeholder string) string {
		if strings.HasSuffix(row, "/endpoint-security-preferences") || strings.HasSuffix(row, "/endpoint-security-onboarding") {
			if placeholder == "<third-party-domain>" {
				return domain
			}
			return values
		}
		return syntheticValue(row, placeholder)
	})
	e := evaluate(t, m, b, validInputs(TemplateLaptop, 41))
	if !e.Publishable() {
		t.Fatalf("refusals: %v", e.Refusals())
	}
	export, err := Export(m, TemplateLaptop, &e)
	if err != nil {
		t.Fatal(err)
	}
	assertNoCanary(t, "evaluated export", string(export))
	// And the same inputs, broken, still echo nothing in the refusal text.
	setBound(&b, customLaptopPreferences, "<tenant-value>", `{"CanaryRaw":canary-account-4412}`)
	refused := evaluate(t, m, b, validInputs(TemplateLaptop, 41))
	for _, refusal := range refused.Refusals() {
		assertNoCanary(t, "refusal", refusal.Error())
	}
	if refused.Publishable() {
		t.Fatal("malformed values were publishable")
	}
	if _, err := Export(m, TemplateLaptop, &refused); err != nil {
		t.Fatal(err)
	}
}
