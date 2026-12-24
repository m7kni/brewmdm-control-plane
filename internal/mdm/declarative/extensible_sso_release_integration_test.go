package declarative

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestExtensibleSSOReleaseSaveAndAssign(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startDeclarativeEngineHarness(t)
	system := seedDeclarativeEngineEnrolment(ctx, t, h)
	pool := h.ApplicationPool()
	engine := NewPostgresEngine(pool, false)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const channel = "declarative-engine"
	exec(`INSERT INTO mdm_enrolment_declarative_state (enrolment_id, enabled_by) VALUES ($1, 'fixture')`, system)
	report := func(version, build string) {
		t.Helper()
		items := fmt.Sprintf(`"device.operating-system.version":%q`, version)
		if build != "" {
			items += fmt.Sprintf(`,"device.operating-system.build-version":%q`, build)
		}
		wire := []byte(`{"StatusItems":{` + items + `},"Errors":[]}`)
		if _, err := engine.Serve(ctx, declarativeRequest(system, "status", wire)); err != nil {
			t.Fatalf("accept system status: %v", err)
		}
	}
	checkTarget := func(enrolment uuid.UUID, version, build string) {
		t.Helper()
		got, err := validationtarget.Read(ctx, mdmdb.New(pool), enrolment)
		if err != nil || got.OSVersion != version || got.BuildVersion != build {
			t.Fatalf("persisted target version/build = %q/%q, want %q/%q; error=%v", got.OSVersion, got.BuildVersion, version, build, err)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		many, err := validationtarget.ReadMany(ctx, tx, []uuid.UUID{enrolment})
		if err != nil || many[enrolment] != got {
			t.Fatalf("set read of the target = %+v, want %+v; error=%v", many[enrolment], got, err)
		}
	}
	check := func(name string, target uuid.UUID, platformSSO, refusal string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			base := `{"ExtensionComposedIdentifier":"com.example.app.sso-extension (ABCD1234)","Type":"Redirect","URLs":["https://login.example.invalid/"]`
			if platformSSO != "" {
				base += `,"PlatformSSO":` + platformSSO
			}
			payload := []byte(base + `}`)
			identifier := "com.example.sso." + name
			checkResult := func(operation string, err error) {
				t.Helper()
				if refusal == "" {
					if err != nil {
						t.Errorf("%s unexpectedly refused: %v", operation, err)
					}
				} else if !errors.Is(err, errDeclarationValidation) || !strings.Contains(err.Error(), refusal) {
					t.Errorf("%s error = %v, want declaration validation refusal naming %q", operation, err, refusal)
				}
			}
			savedID, err := engine.Save(ctx, SaveRequest{
				DeclarationClass: "configuration", DeclarationType: extensibleSSOType, Identifier: identifier,
				Payload: payload, EnrolmentIDs: []uuid.UUID{target},
			})
			checkResult("Save", err)
			if err == nil {
				if err := engine.Unassign(ctx, savedID, target); err != nil {
					t.Fatal(err)
				}
			}

			// Assignment must recheck a revision that was already stored.
			stored := insertUnvalidatedDeclaration(ctx, t, h, "configuration", extensibleSSOType, identifier+".stored", payload)
			checkResult("Assign", engine.Assign(ctx, stored, target))
			var saved, assigned bool
			if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declarations WHERE identifier=$1),
				EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE declaration_id=$2 AND enrolment_id=$3)`, identifier, stored, target).Scan(&saved, &assigned); err != nil {
				t.Fatal(err)
			}
			if want := refusal == ""; saved != want || assigned != want {
				t.Errorf("persisted save/assignment = %v/%v, want %v/%v", saved, assigned, want, want)
			}
			if assigned {
				if err := engine.Unassign(ctx, stored, target); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	const openID = `{"AuthenticationMethod":"OpenID"}`
	const openIDFalse = `{"AuthenticationMethod":"OpenID","UseSharedDeviceKeys":false}`
	const sharedKeys = "PlatformSSO.UseSharedDeviceKeys"
	const macBuild = "26C100"

	check("older-mac", system, openID, extensibleSSOType)
	exec(`UPDATE mdm_devices SET os_version='27.2' WHERE device_channel_id=$1`, channel)
	check("release", system, openIDFalse, "")
	report("27.3", "")
	checkTarget(system, "27.3", "")
	check("missing-build", system, openID, sharedKeys)
	report("27.3", "26C110")
	checkTarget(system, "27.3", "26C110")
	check("other-build", system, openIDFalse, sharedKeys)
	report("27.3", macBuild)
	checkTarget(system, "27.3", macBuild)
	check("release-omitted", system, openID, sharedKeys)
	check("release-false", system, openIDFalse, sharedKeys)
	check("release-true", system, `{"AuthenticationMethod":"OpenID","UseSharedDeviceKeys":true}`, "")
	check("release-password", system, `{"AuthenticationMethod":"Password","UseSharedDeviceKeys":false}`, "")

	user := seedPlatformSSOUser(t, h, system)
	checkTarget(user, "27.3", macBuild)
	check("release-user-scope", user, openID, "")
	first, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "configuration", DeclarationType: extensibleSSOType, Identifier: "com.example.sso.first",
		Payload:      []byte(`{"ExtensionComposedIdentifier":"com.example.app.sso-extension (ABCD1234)","Type":"Redirect","URLs":["https://login.example.invalid/"],"PlatformSSO":{"AuthenticationMethod":"Password"}}`),
		EnrolmentIDs: []uuid.UUID{system},
	})
	if err != nil {
		t.Fatal(err)
	}
	check("second-system", system, `{"AuthenticationMethod":"Password"}`, "only one PlatformSSO")
	check("second-user", user, openID, "only one PlatformSSO")
	check("ordinary-extension", system, "", "")
	if err := engine.Unassign(ctx, first, system); err != nil {
		t.Fatal(err)
	}

	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel)
	checkTarget(system, "27.3", "")
	check("stale-build", system, openIDFalse, sharedKeys)

	exec(`UPDATE mdm_devices SET operating_system='iOS', platform='ios', model_family='iPhone' WHERE device_channel_id=$1`, channel)
	report("27.3", "24C100")
	checkTarget(system, "27.3", "24C100")
	check("ios-release", system, "", "")
	check("ios-release-platform-sso", system, openID, "PlatformSSO")
}

func seedPlatformSSOUser(t *testing.T, h *testdb.Harness, system uuid.UUID) uuid.UUID {
	t.Helper()
	user := uuid.New()
	if _, err := h.MigrationPool().Exec(t.Context(), `INSERT INTO mdm_users(user_channel_id, device_channel_id) VALUES ('sso-fixture-user', 'declarative-engine')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(t.Context(), `INSERT INTO mdm_enrolments(id, normalised_id, device_channel_id, user_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised)
		SELECT $1, device_channel_id || ':sso-fixture-user', device_channel_id, 'sso-fixture-user', 'user', topic, push_magic, token_hex, true, 1, true
		FROM mdm_enrolments WHERE id=$2`, user, system); err != nil {
		t.Fatal(err)
	}
	return user
}

func TestExtensibleSSOReleaseEditAfterUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startDeclarativeEngineHarness(t)
	system := seedDeclarativeEngineEnrolment(ctx, t, h)
	engine := NewPostgresEngine(h.ApplicationPool(), false)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.2' WHERE device_channel_id='declarative-engine'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state (enrolment_id, enabled_by) VALUES ($1, 'fixture')`, system); err != nil {
		t.Fatal(err)
	}
	request := func(name, method string) SaveRequest {
		return SaveRequest{
			DeclarationClass: "configuration", DeclarationType: extensibleSSOType, Identifier: "com.example.sso." + name,
			Payload:      []byte(fmt.Sprintf(`{"ExtensionComposedIdentifier":"com.example.app.sso-extension (ABCD1234)","Type":"Redirect","URLs":["https://login.example.invalid/"],"PlatformSSO":{"AuthenticationMethod":%q}}`, method)),
			EnrolmentIDs: []uuid.UUID{system},
		}
	}
	// The first identifier becomes invalid on upgrade. The remaining three
	// are valid in isolation, and only the first of those may be served.
	winner := request("b", "Password")
	other := request("c", "Password")
	user := seedPlatformSSOUser(t, h, system)
	if err := engine.Enable(ctx, user, "fixture"); err != nil {
		t.Fatal(err)
	}
	personal := request("d", "Password")
	personal.EnrolmentIDs = []uuid.UUID{user}
	for _, req := range []*SaveRequest{&other, &winner, &personal} {
		id, err := engine.Save(ctx, *req)
		if err != nil {
			t.Fatal(err)
		}
		req.DeclarationID = id
	}
	if _, err := engine.Save(ctx, request("a", "OpenID")); err != nil {
		t.Fatal(err)
	}
	activation := SaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: personal.Identifier + ".activation",
		Payload: []byte(fmt.Sprintf(`{"StandardConfigurations":[%q]}`, personal.Identifier)), EnrolmentIDs: []uuid.UUID{user},
	}
	if _, err := engine.Save(ctx, activation); err != nil {
		t.Fatal(err)
	}
	userRequest := func(endpoint string, data []byte) Request {
		r := declarativeRequest(user, endpoint, data)
		r.Channel.Type, r.Channel.UserChannelID, r.Channel.NormalisedID = "user", "sso-fixture-user", "declarative-engine:sso-fixture-user"
		return r
	}
	capabilities := []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.extensible-sso"],"activations":["com.apple.activation.simple"]}}}},"Errors":[]}`)
	if _, err := engine.Serve(ctx, userRequest("status", capabilities)); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(ctx, declarativeRequest(system, "status", capabilities)); err != nil {
		t.Fatal(err)
	}
	listed := func(r Request) Declarations {
		t.Helper()
		response, err := engine.Serve(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		var manifest Manifest
		if err := json.Unmarshal(response.Body, &manifest); err != nil {
			t.Fatal(err)
		}
		return manifest.Declarations
	}
	deviceItems := declarativeRequest(system, "declaration-items", nil)
	userItems := userRequest("declaration-items", nil)
	deviceBefore, userBefore := listed(deviceItems), listed(userItems)
	if len(deviceBefore.Configurations) != 3 || deviceBefore.Configurations[1].Identifier != winner.Identifier ||
		len(userBefore.Configurations) != 1 || userBefore.Configurations[0].Identifier != personal.Identifier ||
		len(userBefore.Activations) != 1 || userBefore.Activations[0].Identifier != activation.Identifier {
		t.Fatalf("expected both channels to serve Platform SSO before upgrade, got device %v and user %v", deviceBefore, userBefore)
	}
	status := []byte(`{"StatusItems":{"device":{"operating-system":{"version":"27.3"}},"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.extensible-sso"]},"status-items":["device.operating-system.version"]}}}},"Errors":[]}`)
	if _, err := engine.Serve(ctx, declarativeRequest(system, "status", status)); err != nil {
		t.Fatal(err)
	}
	current := func() string {
		t.Helper()
		rows := listed(deviceItems).Configurations
		if len(rows) != 1 || rows[0].Identifier != winner.Identifier {
			t.Fatalf("expected only the first eligible Platform SSO declaration, got %v", rows)
		}
		return rows[0].ServerToken
	}
	before := current()
	if got := listed(userItems); len(got.Configurations) != 0 || len(got.Activations) != 0 {
		t.Fatalf("device serves %s but user channel still serves %v after upgrade", winner.Identifier, got)
	}
	for _, endpoint := range []string{"declaration/configuration/" + personal.Identifier, "declaration/activation/" + activation.Identifier} {
		if _, err := engine.Serve(ctx, userRequest(endpoint, nil)); !errors.Is(err, ErrDeclarationNotFound) {
			t.Fatalf("withheld %s fetch returned %v", endpoint, err)
		}
	}
	winner.Payload = []byte(strings.Replace(string(winner.Payload), "login.example.invalid", "updated.example.invalid", 1))
	if _, err := engine.Save(ctx, winner); err != nil {
		t.Fatalf("edit retained Platform SSO declaration: %v", err)
	}
	if _, err := engine.Save(ctx, other); !errors.Is(err, errDeclarationValidation) || !strings.Contains(err.Error(), "only one PlatformSSO") {
		t.Fatalf("expected conflict for the withheld declaration, got %v", err)
	}
	if current() == before {
		t.Fatal("retained Platform SSO revision did not change")
	}
}
