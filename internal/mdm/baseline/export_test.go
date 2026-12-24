package baseline

import (
	"bytes"
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateBaselineGolden = flag.Bool("update-baseline-golden", false, "rewrite the macOS baseline export and diff goldens")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	if *updateBaselineGolden {
		if err := os.WriteFile(filepath.Join("testdata", name), got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := fs.ReadFile(os.DirFS("testdata"), name)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from golden; rerun with -update-baseline-golden after reviewing\n%s", name, got)
	}
}

// Canaries seeded into every private input the export path can see. None may
// reach export bytes, filenames, diff bytes, refusal text or error text.
var canaries = []string{
	"CANARY-SECRET-7f3a91",                              // credential reference / password
	"com.canary.leak-app",                               // bundle identifier
	"CANARYTEAM9",                                       // team identifier
	"/Users/canary-owner/Library/private.db",            // private estate path
	"canary-host.estate.invalid",                        // hostname / server address
	"<plist version=\"1.0\"><dict><key>CanaryRaw</key>", // raw payload body
	"-----BEGIN CERTIFICATE-----MIICANARY",              // certificate material
	"canary-account-4412",                               // account / tenant identifier
	"CanaryNestedMetadata",                              // nested metadata value
}

func canaryValue(_, placeholder string) string {
	switch placeholder {
	case "<bundle-id>":
		return "com.canary.leak-app"
	case "<team-id>":
		return "CANARYTEAM9"
	case "<credential-ref>":
		return "CANARY-SECRET-7f3a91"
	case "<server-address>":
		return "https://canary-host.estate.invalid/scep"
	case "<private-path>":
		return "/Users/canary-owner/Library/private.db"
	case "<certificate-ref>":
		return "-----BEGIN CERTIFICATE-----MIICANARY"
	case "<private-domain>":
		return "applinks:canary-host.estate.invalid"
	case "<code-requirement>":
		return `identifier "com.canary.leak-app" and anchor apple generic and certificate leaf[subject.OU] = CANARYTEAM9`
	default:
		return `<plist version="1.0"><dict><key>CanaryRaw</key><string>canary-account-4412 CanaryNestedMetadata</string></dict></plist>`
	}
}

const canaryRequirement = `identifier "com.canary.leak-app" and anchor apple generic and certificate leaf[subject.OU] = CANARYTEAM9`

func canaryEvaluation(t *testing.T, m Manifest, template Template) (Evaluation, Binding) {
	t.Helper()
	b := bindingFor(m, template, 41, canaryValue)
	for i := range b.PPPC {
		b.PPPC[i].Identity = CodeIdentity{Identifier: "com.canary.leak-app", IdentifierType: "bundleID", CodeRequirement: canaryRequirement}
	}
	// A grant naming a canary row key and a mismatched observation make the
	// evaluation carry refusals whose sources are canary-laden.
	b.Values = append(b.Values, BoundValue{Row: "canary-account-4412", Placeholder: "<credential-ref>", Value: "CANARY-SECRET-7f3a91"})
	in := Inputs{
		Template: template,
		Device:   deviceTarget(),
		Facts: DeviceFacts{
			InstalledApps: []InstalledApp{{BundleID: "com.canary.leak-app", TeamID: "CANARYTEAM9"}},
			Observed: []ObservedCode{{
				Identifier: "com.canary.leak-app", IdentifierType: "bundleID", TeamID: "CANARYTEAM9", BindingRevision: 41,
				DesignatedRequirement: `identifier "com.canary.leak-app" and anchor apple generic and certificate leaf[subject.OU] = CANARYTEAM9 and info[CanaryNestedMetadata] = "/Users/canary-owner/Library/private.db"`,
			}},
		},
		Evidence: map[string][]string{string(template) + "/firewall": {"ev-00000000000000a1", "ev-00000000000000a0"}},
	}
	e, err := Evaluate(m, b, in)
	if err != nil {
		t.Fatal(err)
	}
	return e, b
}

func assertNoCanary(t *testing.T, surface string, data string) {
	t.Helper()
	for _, canary := range canaries {
		if strings.Contains(data, canary) {
			t.Errorf("%s leaks canary %q", surface, canary)
		}
	}
	for _, fragment := range []string{"canary", "CANARY", "Canary"} {
		if strings.Contains(data, fragment) {
			t.Errorf("%s leaks a canary fragment %q", surface, fragment)
		}
	}
}

func TestExportIsAllowlistedDeterministicAndGolden(t *testing.T) {
	m := current(t)
	for _, template := range Templates {
		first, err := Export(m, template, nil)
		if err != nil {
			t.Fatal(err)
		}
		second, _ := Export(m, template, nil)
		if !bytes.Equal(first, second) {
			t.Fatal("same-revision export is not byte stable")
		}
		golden(t, "export_"+string(template)+".v1.golden.json", first)
	}
}

func TestExportDiffAndErrorsCarryNoPrivateCanaries(t *testing.T) {
	m := current(t)
	for _, template := range Templates {
		e, _ := canaryEvaluation(t, m, template)
		if e.Publishable() {
			t.Fatalf("%s canary evaluation should carry refusals", template)
		}
		exported, err := Export(m, template, &e)
		if err != nil {
			t.Fatal(err)
		}
		assertNoCanary(t, string(template)+" export bytes", string(exported))
		again, _ := Export(m, template, &e)
		if !bytes.Equal(exported, again) {
			t.Fatal("same-evaluation export is not byte stable")
		}
		golden(t, "export_"+string(template)+"_evaluated.v1.golden.json", exported)
		for _, refusal := range e.Refusals() {
			assertNoCanary(t, "refusal text", refusal.Error())
		}
		name, err := ExportFilename(m, template)
		if err != nil {
			t.Fatal(err)
		}
		assertNoCanary(t, "filename", name)
	}

	// An unredacted evidence id is refused without echoing it.
	b := bindingFor(m, TemplateLaptop, 41, canaryValue)
	_, err := Evaluate(m, b, Inputs{Template: TemplateLaptop, Device: deviceTarget(), Evidence: map[string][]string{"laptop/firewall": {"/Users/canary-owner/Library/private.db"}}})
	if !errors.Is(err, ErrEvidenceID) {
		t.Fatalf("Evaluate() error = %v, want ErrEvidenceID", err)
	}
	assertNoCanary(t, "evidence error", err.Error())
	_, err = Evaluate(m, b, Inputs{Template: TemplateLaptop, Device: deviceTarget(), Evidence: map[string][]string{"canary-account-4412": {"ev-0000000000000001"}}})
	if !errors.Is(err, ErrEvidenceID) {
		t.Fatalf("Evaluate() error = %v, want ErrEvidenceID", err)
	}
	assertNoCanary(t, "evidence row error", err.Error())
	if _, err = Evaluate(m, b, Inputs{Template: TemplateLaptop, Device: deviceTarget(), Evidence: map[string][]string{"server/firewall": {"ev-0000000000000001"}}}); !errors.Is(err, ErrEvidenceID) {
		t.Fatalf("evidence for another template's row: error = %v, want ErrEvidenceID", err)
	}

	// An evaluation of another revision is refused.
	e, _ := canaryEvaluation(t, m, TemplateLaptop)
	if _, err := Export(m, TemplateServer, &e); err == nil {
		t.Fatal("export accepted an evaluation for another template")
	} else {
		assertNoCanary(t, "export error", err.Error())
	}
}

func TestDiffNamesAddedChangedAndWithdrawnRowsWithoutValues(t *testing.T) {
	from := current(t)
	to := from
	to.Revision = "2026.11.1"
	to.Rows = nil
	for _, row := range from.Rows {
		switch row.Key {
		case "server/content-caching":
			continue // withdrawn
		case "server/screen-lock":
			row.Keys = []KeyIntent{literalInt("idleTime", 7313)}
		case "laptop/managed-preferences":
			row.Unsupported = &Unsupported{Missing: "documented-preference-schema", Reason: "awaiting-owner-schema-decision"}
		case "server/firewall":
			row = absent(TemplateServer, "firewall", "server-firewall-owner-decision", "server-role-change")
		}
		to.Rows = append(to.Rows, row)
	}
	to.Rows = append(to.Rows, absent(TemplateLaptop, "content-caching", "laptop-content-caching-off", "server-role-change"))
	diff, err := Diff(from, to)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := Diff(from, to)
	if !bytes.Equal(diff, again) {
		t.Fatal("diff is not byte stable")
	}
	if strings.Contains(string(diff), "7313") || strings.Contains(string(diff), "awaiting-owner-schema-decision") {
		t.Fatalf("diff embeds an old or new value:\n%s", diff)
	}
	golden(t, "diff_2026.10.1_to_example.v1.golden.json", diff)
	if _, err := Diff(from, Manifest{Format: ManifestFormat, Revision: "bad"}); err == nil {
		t.Fatal("diff accepted an invalid revision")
	}
}

func TestCanariesInGrantAndTargetFieldsNeverSurface(t *testing.T) {
	m := current(t)
	variants := map[string]func(*Binding, *Inputs){
		"service": func(b *Binding, _ *Inputs) { b.PPPC[0].Service = "CanaryService-canary-host.estate.invalid" },
		"authorization": func(b *Binding, _ *Inputs) {
			b.PPPC[0].Authorization = "CANARY-SECRET-7f3a91"
		},
		"identifier type": func(b *Binding, _ *Inputs) { b.PPPC[0].Identity.IdentifierType = "canary-account-4412" },
		"receiver": func(b *Binding, _ *Inputs) {
			b.PPPC[0].Service = "AppleEvents"
			b.PPPC[0].Receiver = &CodeIdentity{Identifier: "/Users/canary-owner/Library/private.db", IdentifierType: "CanaryNestedMetadata", CodeRequirement: canaryRequirement}
		},
		"receiver on another service": func(b *Binding, _ *Inputs) {
			b.PPPC[0].Receiver = &CodeIdentity{Identifier: "com.canary.leak-app", IdentifierType: "bundleID", CodeRequirement: canaryRequirement}
		},
		"target os":      func(_ *Binding, in *Inputs) { in.Device.OS = "CanaryOS" },
		"target version": func(_ *Binding, in *Inputs) { in.Device.OSVersion = "canary.1" },
		"target channel": func(_ *Binding, in *Inputs) {
			in.Device.Channel = "canary-host.estate.invalid"
		},
		"target scope":      func(_ *Binding, in *Inputs) { in.Device.Scope = "CanaryNestedMetadata" },
		"target enrollment": func(_ *Binding, in *Inputs) { in.Device.Enrollment = "canary-account-4412" },
		"user target": func(_ *Binding, in *Inputs) {
			user := deviceTarget()
			user.Channel, user.Scope, user.OSVersion = "user", "user", "canary.2"
			in.User = &user
		},
	}
	for name, mutate := range variants {
		t.Run(name, func(t *testing.T) {
			b := bindingFor(m, TemplateLaptop, 41, syntheticValue)
			in := validInputs(TemplateLaptop, 41)
			mutate(&b, &in)
			e, err := Evaluate(m, b, in)
			if err != nil {
				assertNoCanary(t, "evaluate error", err.Error())
				return
			}
			if name != "user target" && e.Publishable() {
				t.Fatal("canary-laden input was publishable")
			}
			exported, err := Export(m, TemplateLaptop, &e)
			if err != nil {
				t.Fatal(err)
			}
			assertNoCanary(t, "export bytes", string(exported))
			for _, refusal := range e.Refusals() {
				assertNoCanary(t, "refusal text", refusal.Error())
			}
		})
	}
}

// A hand-built Evaluation naming the right revision, digest and template but
// carrying no evaluated rows must never be exported as if Evaluate produced it.
func TestExportRefusesHandBuiltAndPartialEvaluations(t *testing.T) {
	m := current(t)
	digest, err := m.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for _, template := range Templates {
		forged := Evaluation{Template: template, ManifestRevision: m.Revision, ManifestDigest: digest, BindingRevision: 77}
		if _, err := Export(m, template, &forged); err == nil {
			t.Errorf("%s: export accepted an empty hand-built evaluation", template)
		}
		genuine, _ := canaryEvaluation(t, m, template)
		if _, err := Export(m, template, &genuine); err != nil {
			t.Fatalf("%s: genuine evaluation refused: %v", template, err)
		}
		// Every mutation of a genuine evaluation that Evaluate could not have
		// produced is refused: missing rows, repeated rows, foreign rows.
		partial := genuine
		partial.rows = partial.rows[1:]
		partial.refusalCount = len(partial.Refusals())
		duplicated := genuine
		duplicated.rows = append(append([]RowResult{}, genuine.rows...), genuine.rows[0])
		duplicated.refusalCount = len(duplicated.Refusals())
		foreign := genuine
		foreign.rows = append(append([]RowResult{}, genuine.rows...), RowResult{Row: "canary-account-4412", Family: "x", State: StateDesired})
		foreign.refusalCount = len(foreign.Refusals())
		unsealed := genuine
		unsealed.bindingDigest = ""
		for name, evaluation := range map[string]Evaluation{"partial": partial, "duplicated": duplicated, "foreign": foreign, "unsealed": unsealed} {
			if _, err := Export(m, template, &evaluation); err == nil {
				t.Errorf("%s: export accepted a %s evaluation", template, name)
			}
		}
	}
}
