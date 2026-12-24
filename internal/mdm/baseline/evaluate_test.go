package baseline

import (
	"errors"
	"strings"
	"testing"
)

func evaluate(t *testing.T, m Manifest, b Binding, in Inputs) Evaluation {
	t.Helper()
	evaluation, err := Evaluate(m, b, in)
	if err != nil {
		t.Fatalf("Evaluate() error = %v", err)
	}
	return evaluation
}

func refusalFor(e Evaluation, row, reason string) (Refusal, bool) {
	for _, refusal := range e.Refusals() {
		if refusal.Row == row && refusal.Reason == reason {
			return refusal, true
		}
	}
	return Refusal{}, false
}

func stateOf(e Evaluation, row string) State {
	for _, result := range e.Rows() {
		if result.Row == row {
			return result.State
		}
	}
	return ""
}

func TestValidBaselineIsPublishable(t *testing.T) {
	m := current(t)
	for _, template := range Templates {
		e := evaluate(t, m, bindingFor(m, template, 7, syntheticValue), validInputs(template, 7))
		if !e.Publishable() {
			t.Fatalf("%s refusals: %v", template, e.Refusals())
		}
		if _, err := e.PreviewToken(); err != nil {
			t.Fatal(err)
		}
		for _, result := range e.Rows() {
			if result.State == "" || result.State == StateBlocked {
				t.Errorf("%s state %q", result.Row, result.State)
			}
		}
	}
}

func TestPPPCCodeIdentityAndGrantValidation(t *testing.T) {
	m := current(t)
	const row = "laptop/privacy-permissions"
	grant := func(mutate func(*PPPCGrant)) func(*Binding, *Inputs) {
		return func(b *Binding, _ *Inputs) {
			for i := range b.PPPC {
				if b.PPPC[i].Row == row {
					mutate(&b.PPPC[i])
				}
			}
		}
	}
	cases := []struct {
		name    string
		mutate  func(*Binding, *Inputs)
		reason  string
		outcome Outcome
	}{
		{"observed designated requirement differs", func(_ *Binding, in *Inputs) {
			in.Facts.Observed[0].DesignatedRequirement = `identifier "com.example.baseline-app" and anchor apple generic and certificate leaf[subject.OU] = OTHER999`
		}, "code-requirement-mismatch", OutcomeRefused},
		{"bundle ID alone is not signing proof", grant(func(g *PPPCGrant) { g.Identity.CodeRequirement = "  " }), "code-requirement-missing", OutcomeRefused},
		{"requirement names another identifier", grant(func(g *PPPCGrant) {
			g.Identity.CodeRequirement = `identifier "com.example.other" and anchor apple generic`
		}), "code-requirement-identifier-mismatch", OutcomeRefused},
		{"requirement without an anchor", grant(func(g *PPPCGrant) { g.Identity.CodeRequirement = `identifier "com.example.baseline-app"` }), "code-requirement-malformed", OutcomeRefused},
		{"unbalanced quotes", grant(func(g *PPPCGrant) {
			g.Identity.CodeRequirement = `identifier "com.example.baseline-app" and anchor apple generic and info["x] = "y"`
		}), "code-requirement-malformed", OutcomeRefused},
		{"observation captured for an older binding", func(_ *Binding, in *Inputs) { in.Facts.Observed[0].BindingRevision = 6 }, "code-identity-stale", OutcomeRefused},
		{"two conflicting observations", func(_ *Binding, in *Inputs) {
			in.Facts.Observed = append(in.Facts.Observed, ObservedCode{Identifier: testBundle, IdentifierType: "bundleID", DesignatedRequirement: `identifier "com.example.baseline-app" and anchor apple`, BindingRevision: 7})
		}, "code-identity-ambiguous", OutcomeRefused},
		{"never observed on a Mac", func(_ *Binding, in *Inputs) { in.Facts.Observed = in.Facts.Observed[1:] }, "code-identity-unobserved", OutcomeRefused},
		{"observed team differs from the requirement", func(_ *Binding, in *Inputs) { in.Facts.Observed[0].TeamID = "OTHER999" }, "code-requirement-team-mismatch", OutcomeRefused},
		{"path identity must be absolute", grant(func(g *PPPCGrant) { g.Identity.IdentifierType = "path" }), "identity-type-invalid", OutcomeRefused},
		{"camera cannot be granted by MDM", grant(func(g *PPPCGrant) { g.Service = "Camera" }), "pppc-grant-not-available-to-mdm", OutcomeUnsupportedGrant},
		{"screen capture needs the user", grant(func(g *PPPCGrant) { g.Service = "ScreenCapture" }), "pppc-grant-requires-user-consent", OutcomeUserActionRequired},
		{"standard-user authorization only for its services", grant(func(g *PPPCGrant) { g.Authorization = "AllowStandardUserToSetSystemService" }), "pppc-authorization-not-in-service-range", OutcomeRefused},
		{"microphone cannot be granted by MDM", grant(func(g *PPPCGrant) { g.Service = "Microphone" }), "pppc-grant-not-available-to-mdm", OutcomeUnsupportedGrant},
		{"listen event needs the user", grant(func(g *PPPCGrant) { g.Service = "ListenEvent" }), "pppc-grant-requires-user-consent", OutcomeUserActionRequired},
		{"unknown authorization", grant(func(g *PPPCGrant) { g.Authorization = "Always" }), "pppc-authorization-invalid", OutcomeRefused},
		{"unknown service", grant(func(g *PPPCGrant) { g.Service = "Telepathy" }), "pppc-service-unknown", OutcomeRefused},
		{"apple events need a receiver", grant(func(g *PPPCGrant) { g.Service = "AppleEvents" }), "pppc-receiver-identity-required", OutcomeRefused},
		{"receiver only for apple events", grant(func(g *PPPCGrant) {
			g.Receiver = &CodeIdentity{Identifier: testReceiver, IdentifierType: "bundleID", CodeRequirement: testReceiverReq}
		}), "pppc-receiver-identity-forbidden", OutcomeRefused},
		{"apple events receiver identity mismatch", grant(func(g *PPPCGrant) {
			g.Service = "AppleEvents"
			g.Receiver = &CodeIdentity{Identifier: testReceiver, IdentifierType: "bundleID", CodeRequirement: `identifier "com.example.receiver" and anchor apple generic`}
		}), "receiver-code-requirement-mismatch", OutcomeRefused},
		{"privacy row with no grants", func(b *Binding, _ *Inputs) { b.PPPC = nil }, "pppc-grants-missing", OutcomeRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := bindingFor(m, TemplateLaptop, 7, syntheticValue)
			in := validInputs(TemplateLaptop, 7)
			tc.mutate(&b, &in)
			e := evaluate(t, m, b, in)
			refusal, ok := refusalFor(e, row, tc.reason)
			if !ok {
				t.Fatalf("refusals %v lack %s", e.Refusals(), tc.reason)
			}
			if refusal.Outcome != tc.outcome || refusal.Target != "laptop/device" {
				t.Fatalf("refusal = %+v, want outcome %s on laptop/device", refusal, tc.outcome)
			}
			if stateOf(e, row) != StateBlocked || e.Publishable() {
				t.Fatal("refused row did not block publication")
			}
			if _, err := e.PreviewToken(); !errors.Is(err, ErrNotPublishable) {
				t.Fatalf("PreviewToken() error = %v, want ErrNotPublishable (no assignment, command or manifest change)", err)
			}
		})
	}
	t.Run("apple events with a matching receiver", func(t *testing.T) {
		b := bindingFor(m, TemplateLaptop, 7, syntheticValue)
		grant(func(g *PPPCGrant) {
			g.Service = "AppleEvents"
			g.Receiver = &CodeIdentity{Identifier: testReceiver, IdentifierType: "bundleID", CodeRequirement: testReceiverReq}
		})(&b, nil)
		if e := evaluate(t, m, b, validInputs(TemplateLaptop, 7)); !e.Publishable() {
			t.Fatalf("refusals %v", e.Refusals())
		}
	})
	t.Run("screen capture delegated to a standard user", func(t *testing.T) {
		b := bindingFor(m, TemplateLaptop, 7, syntheticValue)
		grant(func(g *PPPCGrant) {
			g.Service, g.Authorization = "ScreenCapture", "AllowStandardUserToSetSystemService"
		})(&b, nil)
		if e := evaluate(t, m, b, validInputs(TemplateLaptop, 7)); !e.Publishable() {
			t.Fatalf("refusals %v", e.Refusals())
		}
	})
}

func TestPrerequisitesChannelAndTargetValidation(t *testing.T) {
	m := current(t)
	cases := []struct {
		name     string
		template Template
		mutate   func(*Binding, *Inputs)
		row      string
		reason   string
	}{
		{"system extension app not installed", TemplateServer, func(_ *Binding, in *Inputs) { in.Facts.InstalledApps = nil }, "server/system-extensions", "prerequisite-app-missing"},
		{"only the extension id is installed, not its containing app", TemplateLaptop, func(_ *Binding, in *Inputs) {
			in.Facts.InstalledApps = []InstalledApp{{BundleID: testExtension, TeamID: testTeam}}
		}, "laptop/system-extensions", "prerequisite-app-missing"},
		{"duplicate app reports disagree on the team", TemplateLaptop, func(_ *Binding, in *Inputs) {
			in.Facts.InstalledApps = append(in.Facts.InstalledApps, InstalledApp{BundleID: testBundle, TeamID: "OTHER999"})
		}, "laptop/system-extensions", "prerequisite-app-ambiguous"},
		{"raw value bound to the privacy Services key", TemplateLaptop, func(b *Binding, _ *Inputs) {
			b.Values = append(b.Values, BoundValue{Row: "laptop/privacy-permissions", Placeholder: "<code-requirement>", Value: "<dict><key>Camera</key><array><dict><key>Authorization</key><string>Allow</string></dict></array></dict>"})
		}, "laptop/privacy-permissions", "binding-unexpected"},
		{"system extension team differs", TemplateLaptop, func(_ *Binding, in *Inputs) { in.Facts.InstalledApps[0].TeamID = "OTHER999" }, "laptop/system-extensions", "prerequisite-team-mismatch"},
		{"background item team has no installed app", TemplateLaptop, func(_ *Binding, in *Inputs) { in.Facts.InstalledApps = nil }, "laptop/background-items", "prerequisite-team-missing"},
		{"content filter provider not installed", TemplateLaptop, func(_ *Binding, in *Inputs) { in.Facts.InstalledApps = nil }, "laptop/web-content-filter", "prerequisite-app-missing"},
		{"device rows assigned through a user-channel target", TemplateLaptop, func(_ *Binding, in *Inputs) { in.Device.Channel, in.Device.Scope = "user", "user" }, "laptop/firewall", "channel-mismatch"},
		{"wrong profile scope", TemplateLaptop, func(_ *Binding, in *Inputs) { in.Device.Scope = "user" }, "laptop/firewall", "scope-mismatch"},
		{"OS below the declaration floor", TemplateLaptop, func(_ *Binding, in *Inputs) { in.Device.OSVersion = "14.6" }, "laptop/software-update", "not-legal-for-target"},
		{"unsupervised Mac cannot take supervised settings", TemplateServer, func(_ *Binding, in *Inputs) { in.Device.Supervised, in.Device.Enrollment = false, "device" }, "server/software-update", "not-legal-for-target"},
		{"unknown target metadata blocks", TemplateLaptop, func(_ *Binding, in *Inputs) { in.Device.OS = "" }, "laptop/gatekeeper", "target-invalid"},
		{"non-macOS target blocks", TemplateLaptop, func(_ *Binding, in *Inputs) {
			in.Device.OS, in.Device.Platform, in.Device.ModelFamily = "iOS", "ios", "iPhone"
		}, "laptop/gatekeeper", "target-invalid"},
		{"unbound placeholder", TemplateServer, func(b *Binding, _ *Inputs) { b.Values = b.Values[1:] }, "", "binding-missing"},
		{"placeholder bound twice", TemplateServer, func(b *Binding, _ *Inputs) { b.Values = append(b.Values, b.Values[0]) }, "", "binding-ambiguous"},
		{"value for an undeclared placeholder", TemplateLaptop, func(b *Binding, _ *Inputs) {
			b.Values = append(b.Values, BoundValue{Row: "laptop/firewall", Placeholder: "<server-address>", Value: "x"})
		}, "laptop/firewall", "binding-unexpected"},
		{"value for an excluded row", TemplateServer, func(b *Binding, _ *Inputs) {
			b.Values = append(b.Values, BoundValue{Row: "server/endpoint-security-preferences", Placeholder: "<bundle-id>", Value: "x"})
		}, "server/endpoint-security-preferences", "binding-unexpected"},
		{"value for the other template", TemplateServer, func(b *Binding, _ *Inputs) {
			b.Values = append(b.Values, BoundValue{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: "x"})
		}, "binding", "binding-unexpected"},
		{"grant for a non-privacy row", TemplateLaptop, func(b *Binding, _ *Inputs) {
			extra := b.PPPC[0]
			extra.Row = "laptop/firewall"
			b.PPPC = append(b.PPPC, extra)
		}, "laptop/firewall", "pppc-grant-unexpected"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := bindingFor(m, tc.template, 7, syntheticValue)
			in := validInputs(tc.template, 7)
			tc.mutate(&b, &in)
			e := evaluate(t, m, b, in)
			found := false
			for _, refusal := range e.Refusals() {
				if refusal.Reason == tc.reason && (tc.row == "" || refusal.Row == tc.row) {
					found = true
				}
			}
			if !found {
				t.Fatalf("refusals %v lack %s on %q", e.Refusals(), tc.reason, tc.row)
			}
			if _, err := e.PreviewToken(); !errors.Is(err, ErrNotPublishable) {
				t.Fatalf("refused evaluation produced a preview token: %v", err)
			}
		})
	}
}

func TestUnattendedServerReportsPendingUserSessionNotApplied(t *testing.T) {
	m := current(t)
	in := validInputs(TemplateServer, 7)
	in.Facts.UserSession = false
	e := evaluate(t, m, bindingFor(m, TemplateServer, 7, syntheticValue), in)
	if !e.Publishable() {
		t.Fatalf("refusals %v", e.Refusals())
	}
	for _, row := range []string{"server/notifications", "server/platform-sso"} {
		if got := stateOf(e, row); got != StatePendingUserSession {
			t.Errorf("%s state = %s, want %s", row, got, StatePendingUserSession)
		}
	}
	for row, want := range map[string]State{
		"server/power":                         StateDesired,
		"server/screen-lock":                   StateDesired,
		"server/software-update":               StateReduced,
		"server/endpoint-security-preferences": StateExcluded,
		"server/endpoint-security-onboarding":  StateExcluded,
		"server/disk-encryption":               StateExcluded,
		"server/managed-preferences":           StateUnsupported,
	} {
		if got := stateOf(e, row); got != want {
			t.Errorf("%s state = %s, want %s", row, got, want)
		}
	}
}

func TestPublishRefusesBindingChangedSincePreview(t *testing.T) {
	m := current(t)
	b := bindingFor(m, TemplateLaptop, 7, syntheticValue)
	e := evaluate(t, m, b, validInputs(TemplateLaptop, 7))
	token, err := e.PreviewToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckPublish(token, m, b, TemplateLaptop); err != nil {
		t.Fatalf("unchanged binding refused: %v", err)
	}
	changed := b
	changed.Values = append([]BoundValue(nil), b.Values...)
	changed.Values[0].Value = "changed-after-preview"
	if err := CheckPublish(token, m, changed, TemplateLaptop); !errors.Is(err, ErrPreviewStale) {
		t.Fatalf("changed binding value: error = %v, want ErrPreviewStale", err)
	}
	reordered := b
	reordered.PPPC = append([]PPPCGrant{{Row: "laptop/privacy-permissions", Service: "AppleEvents", Authorization: "Deny", Identity: CodeIdentity{Identifier: testBundle, IdentifierType: "bundleID", CodeRequirement: testRequirement}, Receiver: &CodeIdentity{Identifier: testReceiver, IdentifierType: "bundleID", CodeRequirement: testReceiverReq}}}, b.PPPC...)
	swapped := reordered
	swapped.PPPC = []PPPCGrant{reordered.PPPC[1], reordered.PPPC[0]}
	reorderedEval := evaluate(t, m, reordered, validInputs(TemplateLaptop, 7))
	reorderedToken, err := reorderedEval.PreviewToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckPublish(reorderedToken, m, swapped, TemplateLaptop); err != nil {
		t.Fatalf("grant order changed the binding digest: %v", err)
	}
	bumped := b
	bumped.Revision = 8
	if err := CheckPublish(token, m, bumped, TemplateLaptop); !errors.Is(err, ErrPreviewStale) {
		t.Fatalf("changed binding revision: error = %v, want ErrPreviewStale", err)
	}
	if err := CheckPublish(token, m, b, TemplateServer); !errors.Is(err, ErrPreviewStale) {
		t.Fatalf("other template: error = %v, want ErrPreviewStale", err)
	}
	if err := CheckPublish("", m, b, TemplateLaptop); !errors.Is(err, ErrPreviewStale) {
		t.Fatalf("empty token: error = %v, want ErrPreviewStale", err)
	}
	edited := m
	edited.Rows = append([]Row(nil), m.Rows...)
	edited.Rows[0].Evidence = "edited-evidence"
	if err := CheckPublish(token, edited, b, TemplateLaptop); !errors.Is(err, ErrPreviewStale) {
		t.Fatalf("edited manifest: error = %v, want ErrPreviewStale", err)
	}
}

func TestRefusalMessagesNameRowTargetAndReasonOnly(t *testing.T) {
	refusal := Refusal{Row: "laptop/privacy-permissions", Target: "laptop/device", Reason: "pppc-grant-requires-user-consent", Detail: "ScreenCapture", Outcome: OutcomeUserActionRequired}
	if got, want := refusal.Error(), "baseline row laptop/privacy-permissions (laptop/device): pppc-grant-requires-user-consent ScreenCapture [user-action-required]"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
	if _, err := Evaluate(current(t), Binding{}, Inputs{Template: "kiosk"}); err == nil || strings.Contains(err.Error(), "kiosk") {
		t.Fatalf("unknown template error = %v", err)
	}
}

func TestExtensionIdentifierIsDistinctFromContainingApp(t *testing.T) {
	m := current(t)
	b := bindingFor(m, TemplateLaptop, 7, syntheticValue)
	for _, key := range []string{"laptop/system-extensions", "laptop/platform-sso", "laptop/web-content-filter"} {
		extension, _ := b.value(key, "<extension-bundle-id>")
		app, _ := b.value(key, "<containing-app-bundle-id>")
		if extension == "" || extension == app {
			t.Fatalf("%s: extension id %q must be bound separately from containing app %q", key, extension, app)
		}
	}
	// The containing app is installed; the extension id is not an installed app
	// and must not need to be.
	if e := evaluate(t, m, b, validInputs(TemplateLaptop, 7)); !e.Publishable() {
		t.Fatalf("refusals %v", e.Refusals())
	}
}

func TestEvaluationCannotBeForgedIntoAPublishOrExport(t *testing.T) {
	m := current(t)
	b := bindingFor(m, TemplateLaptop, 7, syntheticValue)
	in := validInputs(TemplateLaptop, 7)
	in.Facts.Observed = nil
	refused := evaluate(t, m, b, in)
	refused.rows = nil
	if _, err := refused.PreviewToken(); !errors.Is(err, ErrNotPublishable) {
		t.Fatalf("stripped refused evaluation produced a token: %v", err)
	}
	if _, err := Export(m, TemplateLaptop, &refused); err == nil {
		t.Fatal("export accepted an evaluation altered after Evaluate")
	}
	for name, forge := range map[string]func(*Evaluation){
		"free-text detail": func(e *Evaluation) {
			e.rows[0].Refusals = []Refusal{{Row: e.rows[0].Row, Target: "laptop/device", Reason: "binding-missing", Detail: "/Users/secret/host.example", Outcome: OutcomeRefused}}
			e.refusalCount = 1
		},
		"unknown reason": func(e *Evaluation) {
			e.rows[0].Refusals = []Refusal{{Row: e.rows[0].Row, Target: "laptop/device", Reason: "host.example", Outcome: OutcomeRefused}}
			e.refusalCount = 1
		},
		"unknown state": func(e *Evaluation) { e.rows[0].State = "installed-on-host.example" },
	} {
		e := evaluate(t, m, b, validInputs(TemplateLaptop, 7))
		forge(&e)
		if out, err := Export(m, TemplateLaptop, &e); err == nil || strings.Contains(string(out), "host.example") {
			t.Errorf("%s: export accepted a forged evaluation", name)
		}
	}
	rows := evaluate(t, m, b, validInputs(TemplateLaptop, 7)).Rows()
	rows[0].Refusals = append(rows[0].Refusals, Refusal{Reason: "x"})
	if again := evaluate(t, m, b, validInputs(TemplateLaptop, 7)); !again.Publishable() {
		t.Fatal("Rows() exposes internal state")
	}
}
