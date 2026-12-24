package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func agentBinariesTarget() schema.Target {
	target := nestedKeyMacTarget()
	target.OSVersion = "27.0"
	return target
}

func TestAllowListAlwaysCarriesTheAgentTeam(t *testing.T) {
	t.Parallel()
	const agent = `{"TeamID":"YU65KTP3N8"}`
	for _, test := range []struct{ name, raw, want string }{
		{"another team", `{"Allowed":{"AllowedBinaries":[{"TeamID":"EXAMPLE123"}]}}`, `{"Allowed":{"AllowedBinaries":[{"TeamID":"EXAMPLE123"},` + agent + `]}}`},
		{"empty list", `{"Allowed":{"AllowedBinaries":[]}}`, `{"Allowed":{"AllowedBinaries":[` + agent + `]}}`},
		{"already there", `{"Allowed":{"AllowedBinaries":[` + agent + `,{"TeamID":"EXAMPLE123"}]}}`, `{"Allowed":{"AllowedBinaries":[` + agent + `,{"TeamID":"EXAMPLE123"}]}}`},
		// A rule that allows one component is not the rule every policy shares.
		{"one component only", `{"Allowed":{"AllowedBinaries":[{"TeamID":"YU65KTP3N8","SigningID":"app.brewmdm.daemon"}]}}`, `{"Allowed":{"AllowedBinaries":[{"TeamID":"YU65KTP3N8","SigningID":"app.brewmdm.daemon"},` + agent + `]}}`},
		{"other keys are kept", `{"Allowed":{"AllowedBinaries":[],"AlwaysAllowManagedApps":true,"DeniedBinaries":[{"SigningID":"com.example.tool"}]}}`, `{"Allowed":{"AllowedBinaries":[` + agent + `],"AlwaysAllowManagedApps":true,"DeniedBinaries":[{"SigningID":"com.example.tool"}]}}`},
		// An allow list that was not asked for would stop every other binary.
		{"deny only", `{"Allowed":{"DeniedBinaries":[{"SigningID":"com.example.tool"}]}}`, `{"Allowed":{"DeniedBinaries":[{"SigningID":"com.example.tool"}]}}`},
		{"nothing allowed or denied", `{"Allowed":{"AlwaysAllowManagedApps":true}}`, `{"Allowed":{"AlwaysAllowManagedApps":true}}`},
		{"app launch policy", `{"Allowed":{"AllowedApps":["com.example.app"]}}`, `{"Allowed":{"AllowedApps":["com.example.app"]}}`},
		{"not a list", `{"Allowed":{"AllowedBinaries":{}}}`, `{"Allowed":{"AllowedBinaries":{}}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := withAgentBinaries(appSettingsType, []byte(test.raw))
			if !reflect.DeepEqual(mustPayload(t, string(got)), mustPayload(t, test.want)) {
				t.Fatalf("payload = %s, want %s", got, test.want)
			}
		})
	}
	for _, raw := range []string{`{"Allowed":{"AllowedBinaries":[]}}`, `not JSON`, `null`} {
		if got := withAgentBinaries("com.apple.configuration.package", []byte(raw)); string(got) != raw {
			t.Errorf("another declaration type became %s", got)
		}
	}
	for _, raw := range []string{`not JSON`, `null`, `[]`} {
		if got := withAgentBinaries(appSettingsType, []byte(raw)); string(got) != raw {
			t.Errorf("an unreadable payload became %s", got)
		}
	}
}

func TestDenyRulesNeverMatchTheAgent(t *testing.T) {
	t.Parallel()
	const hash = `"CDHash":"0123456789012345678901234567890123456789"`
	judge := func(t *testing.T, rule string) *schema.PayloadError {
		t.Helper()
		// A harmless rule first, so the refusal has to name the second.
		payload := mustPayload(t, `{"Allowed":{"DeniedBinaries":[{"SigningID":"com.example.tool"},`+rule+`]}}`)
		err := validateSave("configuration", appSettingsType, "com.example.binary-policy", payload, agentBinariesTarget(), false)
		var refused *schema.PayloadError
		if err != nil && (!errors.Is(err, errDeclarationValidation) || !errors.As(err, &refused)) {
			t.Fatalf("rule %s: error = %v, want a payload refusal", rule, err)
		}
		return refused
	}
	require := func(t *testing.T, rule, key, reason string) {
		t.Helper()
		refused := judge(t, rule)
		want := schema.PayloadError{Path: "Allowed.DeniedBinaries.BinaryIdentifier." + key, KeyPath: "Allowed.DeniedBinaries.1." + key, Reason: reason}
		if refused == nil || *refused != want {
			t.Errorf("rule %s: refusal = %+v, want %+v", rule, refused, want)
		}
	}

	// Every signed component of the production and the test build.
	for _, prefix := range []string{"app.brewmdm", "uk.brewmdm"} {
		for _, component := range []string{"daemon", "root-helper", "containment", "apply", "endpoint-apply", "user-agent", "install-lifecycle", "command-observer", "cli", "app"} {
			signing := `"SigningID":"` + prefix + "." + component + `"`
			require(t, `{`+signing+`}`, "SigningID", schema.PayloadAgentDenied)
			require(t, `{"TeamID":"YU65KTP3N8",`+signing+`}`, "SigningID", schema.PayloadAgentDenied)
		}
	}
	for _, test := range []struct{ rule, key, reason string }{
		{`{"TeamID":"YU65KTP3N8"}`, "TeamID", schema.PayloadAgentDenied},
		{`{"TeamID":" yu65ktp3n8 "}`, "TeamID", schema.PayloadAgentDenied},
		{`{"SigningID":"App.BrewMDM.Daemon"}`, "SigningID", schema.PayloadAgentDenied},
		// A path, a signing state or a hash beside the signature exempts nothing.
		{`{"TeamID":"YU65KTP3N8","PathPrefix":"/opt/homebrew"}`, "TeamID", schema.PayloadAgentDenied},
		{`{"TeamID":"YU65KTP3N8","SigningState":"AppStore"}`, "TeamID", schema.PayloadAgentDenied},
		{`{"TeamID":"YU65KTP3N8",` + hash + `}`, "TeamID", schema.PayloadAgentDenied},
		{`{"SigningID":"app.brewmdm.daemon","PathPrefix":"/opt/homebrew"}`, "SigningID", schema.PayloadAgentDenied},
		// A hash alone cannot be shown to be some other binary's.
		{`{` + hash + `}`, "CDHash", schema.PayloadAgentIdentity},
		{`{` + hash + `,"PathPrefix":"/opt/homebrew"}`, "CDHash", schema.PayloadAgentIdentity},
		// Neither can a value that might be read as a wildcard.
		{`{"TeamID":"*"}`, "TeamID", schema.PayloadAgentIdentity},
		{`{"TeamID":"YU65*"}`, "TeamID", schema.PayloadAgentIdentity},
		{`{"TeamID":"*apple*"}`, "TeamID", schema.PayloadAgentIdentity},
		{`{"SigningID":"*"}`, "SigningID", schema.PayloadAgentIdentity},
		{`{"SigningID":"app.*"}`, "SigningID", schema.PayloadAgentIdentity},
		{`{"SigningID":"*APPLE*"}`, "SigningID", schema.PayloadAgentIdentity},
		{`{"SigningID":"*",` + hash + `}`, "SigningID", schema.PayloadAgentIdentity},
		{`{"TeamID":"*","SigningID":"app.brewmdm.daemon"}`, "SigningID", schema.PayloadAgentDenied},
		{`{"TeamID":"YU65KTP3N8","SigningID":"app.*"}`, "TeamID", schema.PayloadAgentDenied},
		{`{"TeamID":"*APPLE","SigningID":"*.daemon"}`, "SigningID", schema.PayloadAgentIdentity},
	} {
		require(t, test.rule, test.key, test.reason)
	}

	for _, rule := range []string{
		`{"TeamID":"EXAMPLE123"}`,
		`{"TeamID":"*APPLE*","SigningID":"com.apple.iCal"}`,
		`{"TeamID":"*APPLE*","SigningID":"*"}`,
		`{"TeamID":"*","SigningID":"com.example.tool"}`,
		`{"TeamID":"EXAMPLE123","SigningID":"*"}`,
		`{"SigningID":"com.example.tool","PathPrefix":"/opt/homebrew/Cellar"}`,
		`{"SigningID":"app.brewmdmish.tool"}`,
		`{"SigningID":"jq",` + hash + `}`,
		`{"TeamID":"EXAMPLE123",` + hash + `}`,
		// Every identifier in a rule has to match, so one that is not BrewMDM's
		// makes the rule harmless.
		`{"TeamID":"YU65KTP3N8","SigningID":"com.example.tool"}`,
		`{"TeamID":"EXAMPLE123","SigningID":"app.brewmdm.daemon"}`,
	} {
		if refused := judge(t, rule); refused != nil {
			t.Errorf("rule %s refused: %v", rule, refused)
		}
	}
}

func TestOperatorAppSettingsKeepsTheAgentRunning(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, true)
	ctx := context.Background()
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0'`); err != nil {
		t.Fatal(err)
	}
	s := newOperatorFixtureService(f)
	mac := []string{f.enrolmentA.String()}
	save := func(id, identifier, payload string, enrolments []string, key string) (OperatorResult, error) {
		return s.Save(ctx, f.session, OperatorSaveRequest{DeclarationID: id, DeclarationClass: "configuration", DeclarationType: appSettingsType, Identifier: identifier, Payload: []byte(payload), EnrolmentIDs: enrolments}, key)
	}
	requireStored := func(id, want string) {
		t.Helper()
		var raw []byte
		if err := f.harness.AdminPool().QueryRow(ctx, `SELECT r.payload FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id=$1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var got, expected map[string]any
		if err := errors.Join(json.Unmarshal(raw, &got), json.Unmarshal([]byte(want), &expected)); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, expected) {
			t.Fatalf("stored payload = %s, want %s", raw, want)
		}
	}

	// The stored and served allow list carries the agent, whatever was sent.
	const allowList = `{"Allowed":{"AllowedBinaries":[{"TeamID":"EXAMPLE123"}]}}`
	result, err := save("", "com.example.allow", allowList, mac, "agent-binaries-allow-save")
	allowID := savedID(t, result, err)
	requireStored(allowID, `{"Allowed":{"AllowedBinaries":[{"TeamID":"EXAMPLE123"},{"TeamID":"YU65KTP3N8"}]}}`)
	before := operatorEffects(t, f)
	if _, err := save(allowID, "com.example.allow", allowList, nil, "agent-binaries-allow-again"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("unchanged revision error = %v, want a conflict", err)
	}
	requireOperatorEffectsUnchanged(t, f, before)
	result, err = save(allowID, "com.example.allow", `{"Allowed":{"AllowedBinaries":[]}}`, nil, "agent-binaries-allow-empty")
	savedID(t, result, err)
	requireStored(allowID, `{"Allowed":{"AllowedBinaries":[{"TeamID":"YU65KTP3N8"}]}}`)

	// A deny list stays a deny list.
	const denyList = `{"Allowed":{"DeniedBinaries":[{"SigningID":"com.example.tool","PathPrefix":"/opt/homebrew/Cellar"}]}}`
	result, err = save("", "com.example.deny", denyList, mac, "agent-binaries-deny-save")
	requireStored(savedID(t, result, err), denyList)

	before = operatorEffects(t, f)
	_, err = save("", "com.example.deny.agent", `{"Allowed":{"DeniedBinaries":[{"TeamID":"YU65KTP3N8"}]}}`, mac, "agent-binaries-deny-agent")
	requirePayloadRefusal(t, err, PayloadRefusal{Cause: schema.PayloadAgentDenied, KeyPath: "Allowed.DeniedBinaries.0.TeamID"})
	_, err = save("", "com.example.deny.hash", `{"Allowed":{"DeniedBinaries":[{"CDHash":"0123456789012345678901234567890123456789"}]}}`, mac, "agent-binaries-deny-hash")
	requirePayloadRefusal(t, err, PayloadRefusal{Cause: schema.PayloadAgentIdentity, KeyPath: "Allowed.DeniedBinaries.0.CDHash"})
	requireOperatorEffectsUnchanged(t, f, before)
}

// A policy stored before the server protected the agent is not handed to
// another device and is reported. Saving an allow list again repairs it, even
// with the payload it already has, because the server adds the rule; a second
// save then changes nothing and conflicts.
func TestStoredAppSettingsWithoutTheAgentHasARepairPath(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, true)
	ctx := context.Background()
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0'`); err != nil {
		t.Fatal(err)
	}
	s := newOperatorFixtureService(f)
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false)
	const raw = `{"Allowed":{"AllowedBinaries":[{"TeamID":"EXAMPLE123"}]}}`
	id := insertUnvalidatedDeclaration(ctx, t, f.harness, "configuration", appSettingsType, "com.example.stored.allow", []byte(raw))
	if _, err := f.harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), id, f.enrolmentA); err != nil {
		t.Fatal(err)
	}
	requireReport := func(want []StoredPayloadRefusal) {
		t.Helper()
		findings, err := engine.ReportPayloadRefusals(ctx)
		if err != nil || !reflect.DeepEqual(findings, want) {
			t.Fatalf("report = %+v error = %v, want %+v", findings, err, want)
		}
	}
	requireReport([]StoredPayloadRefusal{{DeclarationID: id, EnrolmentID: f.enrolmentA, Identifier: "com.example.stored.allow", KeyPath: "Allowed.AllowedBinaries", Reason: schema.PayloadAgentNotAllowed}})

	refusal := PayloadRefusal{Cause: schema.PayloadAgentNotAllowed, KeyPath: "Allowed.AllowedBinaries", Identifier: "com.example.stored.allow"}
	before := operatorEffects(t, f)
	_, err := s.Assign(ctx, f.session, id.String(), f.enrolmentB.String(), "agent-binaries-assign-refused")
	requirePayloadRefusal(t, err, refusal)
	_, err = s.Enable(ctx, f.session, f.enrolmentA.String(), "agent-binaries-enable-refused")
	requirePayloadRefusal(t, err, refusal)
	requireOperatorEffectsUnchanged(t, f, before)

	result, err := s.Save(ctx, f.session, OperatorSaveRequest{DeclarationID: id.String(), DeclarationClass: "configuration", DeclarationType: appSettingsType, Identifier: "com.example.stored.allow", Payload: []byte(raw)}, "agent-binaries-repair-save")
	if saved := savedID(t, result, err); saved != id.String() {
		t.Fatalf("repair saved %s, want a revision of %s", saved, id)
	}
	requireReport(nil)
	before = operatorEffects(t, f)
	for key, payload := range map[string]string{
		"agent-binaries-repair-same-payload":   raw,
		"agent-binaries-repair-stored-payload": `{"Allowed":{"AllowedBinaries":[{"TeamID":"EXAMPLE123"},{"TeamID":"YU65KTP3N8"}]}}`,
	} {
		if _, err := s.Save(ctx, f.session, OperatorSaveRequest{DeclarationID: id.String(), DeclarationClass: "configuration", DeclarationType: appSettingsType, Identifier: "com.example.stored.allow", Payload: []byte(payload)}, key); !errors.Is(err, ErrOperatorConflict) {
			t.Fatalf("unchanged save %s = %v, want a conflict", key, err)
		}
	}
	requireOperatorEffectsUnchanged(t, f, before)
	if _, err := s.Assign(ctx, f.session, id.String(), f.enrolmentB.String(), "agent-binaries-assign-now"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enable(ctx, f.session, f.enrolmentA.String(), "agent-binaries-enable-now"); err != nil {
		t.Fatal(err)
	}
}

// The server cannot repair a stored deny rule that matches the agent: the same
// payload stays refused, and a revision without the rule is what repairs it.
func TestStoredDenyRuleOnTheAgentNeedsACorrectedRevision(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, true)
	ctx := context.Background()
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0'`); err != nil {
		t.Fatal(err)
	}
	s := newOperatorFixtureService(f)
	const identifier = "com.example.stored.deny"
	const raw = `{"Allowed":{"DeniedBinaries":[{"SigningID":"app.brewmdm.daemon"},{"SigningID":"com.example.tool"}]}}`
	id := insertUnvalidatedDeclaration(ctx, t, f.harness, "configuration", appSettingsType, identifier, []byte(raw))
	if _, err := f.harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), id, f.enrolmentA); err != nil {
		t.Fatal(err)
	}
	save := func(payload, key string) (OperatorResult, error) {
		return s.Save(ctx, f.session, OperatorSaveRequest{DeclarationID: id.String(), DeclarationClass: "configuration", DeclarationType: appSettingsType, Identifier: identifier, Payload: []byte(payload)}, key)
	}
	refusal := PayloadRefusal{Cause: schema.PayloadAgentDenied, KeyPath: "Allowed.DeniedBinaries.0.SigningID"}
	stored := refusal
	stored.Identifier = identifier
	before := operatorEffects(t, f)
	_, err := s.Assign(ctx, f.session, id.String(), f.enrolmentB.String(), "agent-binaries-deny-assign")
	requirePayloadRefusal(t, err, stored)
	if _, err := save(raw, "agent-binaries-deny-unchanged"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("unchanged save = %v, want a conflict", err)
	}
	_, err = save(`{"Allowed":{"AlwaysAllowManagedApps":true,"DeniedBinaries":[{"SigningID":"app.brewmdm.daemon"}]}}`, "agent-binaries-deny-kept")
	requirePayloadRefusal(t, err, refusal)
	requireOperatorEffectsUnchanged(t, f, before)
	result, err := save(`{"Allowed":{"DeniedBinaries":[{"SigningID":"com.example.tool"}]}}`, "agent-binaries-deny-corrected")
	if saved := savedID(t, result, err); saved != id.String() {
		t.Fatalf("correction saved %s, want a revision of %s", saved, id)
	}
	if _, err := s.Assign(ctx, f.session, id.String(), f.enrolmentB.String(), "agent-binaries-deny-assign-now"); err != nil {
		t.Fatal(err)
	}
}
