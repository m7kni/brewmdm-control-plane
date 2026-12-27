package declarative

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestOperatorManagedAppRequiresOneSource(t *testing.T) {
	t.Parallel()
	f, service := payloadFixture(t)
	ctx := t.Context()
	save := func(id, target, name, payload, key string) (OperatorResult, error) {
		t.Helper()
		var enrolments []string
		if target != "" {
			enrolments = []string{target}
		}
		return service.Save(ctx, f.session, OperatorSaveRequest{
			DeclarationID: id, DeclarationClass: "configuration", DeclarationType: managedAppType,
			Identifier: "com.example.source-" + name, Payload: []byte(payload), EnrolmentIDs: enrolments,
		}, key)
	}
	const optionalStore = `{"AppStoreID":"123456","InstallBehavior":{"Install":"Optional","License":{"Assignment":"Device"},"Version":123},"UpdateBehavior":{"AutomaticAppUpdates":"AlwaysOff"}}`
	const optionalManifest = `{"ManifestURL":"https://downloads.example.test/app.plist","InstallBehavior":{"Install":"Optional"}}`
	const requiredStore = `{"BundleID":"com.example.app","InstallBehavior":{"Install":"Required","License":{"Assignment":"Device"}}}`
	const requiredTakeover = `{"AppComposedIdentifier":"com.example.existing (ABCDE12345)","InstallBehavior":{"Install":"Required"}}`
	const bothSources = `{"AppStoreID":"123456","ManifestURL":"https://downloads.example.test/app.plist","InstallBehavior":{"Install":"Optional","License":{"Assignment":"Device"}}}`
	phone, mac := f.enrolmentB.String(), f.enrolmentA.String()
	before := operatorEffects(t, f)
	_, err := save("", phone, "ambiguous", bothSources, "managed-source-ambiguous")
	requirePayloadRefusal(t, err, PayloadRefusal{Cause: schema.PayloadCondition, KeyPath: "ManifestURL"})
	_, err = save("", phone, "blank", `{"AppStoreID":"  ","InstallBehavior":{"Install":"Optional","License":{"Assignment":"Device"}}}`, "managed-source-blank")
	requirePayloadRefusal(t, err, PayloadRefusal{Cause: schema.PayloadCondition, KeyPath: "AppStoreID"})
	// Apple needs the licence type to install or update any Store app, even
	// when the user chooses when to install it and no version is pinned.
	for _, app := range []struct{ name, payload string }{
		{"optional-unlicensed", `{"AppStoreID":"123456","InstallBehavior":{"Install":"Optional"}}`},
		{"required-unlicensed", `{"BundleID":"com.example.app","InstallBehavior":{"Install":"Required","License":{}}}`},
	} {
		_, err = save("", phone, app.name, app.payload, "managed-source-"+app.name)
		requirePayloadRefusal(t, err, PayloadRefusal{Cause: schema.PayloadCondition, KeyPath: "InstallBehavior.License.Assignment"})
	}
	requireOperatorEffectsUnchanged(t, f, before)

	var storeID string
	for _, app := range []struct{ name, target, payload string }{
		{"optional-store", phone, optionalStore}, {"optional-manifest", phone, optionalManifest},
		{"required-store", phone, requiredStore}, {"required-takeover", mac, requiredTakeover},
	} {
		result, err := save("", app.target, app.name, app.payload, "managed-source-"+app.name)
		id := savedID(t, result, err)
		var persisted bool
		err = f.harness.ApplicationPool().QueryRow(ctx, `SELECT revision.payload=$3::jsonb
FROM mdm_declarations AS declaration
JOIN mdm_declaration_revisions AS revision ON revision.id=declaration.current_revision_id
JOIN mdm_declaration_assignments AS assignment ON assignment.declaration_id=declaration.id
WHERE declaration.id::text=$1 AND assignment.enrolment_id::text=$2`, id, app.target, app.payload).Scan(&persisted)
		if err != nil || !persisted {
			t.Fatalf("%s did not preserve its payload and assignment: %v", app.name, err)
		}
		if app.name == "optional-store" {
			storeID = id
		}
	}

	before = operatorEffects(t, f)
	_, err = save(storeID, "", "optional-store", bothSources, "managed-source-invalid-revision")
	requirePayloadRefusal(t, err, PayloadRefusal{Cause: schema.PayloadCondition, KeyPath: "ManifestURL"})
	requireOperatorEffectsUnchanged(t, f, before)

	// Report an existing unlicensed offer without withdrawing it. Assigning
	// it to another device requires a corrected revision.
	const legacy = "com.example.source-existing"
	id := insertUnvalidatedDeclaration(ctx, t, f.harness, "configuration", managedAppType, legacy, []byte(`{"BundleID":"com.example.previous","InstallBehavior":{"Install":"Optional"}}`))
	if _, err := f.harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), id, f.enrolmentB); err != nil {
		t.Fatal(err)
	}
	before = operatorEffects(t, f)
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false)
	findings, err := engine.ReportPayloadRefusals(ctx)
	if err != nil || len(findings) != 1 || findings[0].DeclarationID != id || findings[0].KeyPath != "InstallBehavior.License.Assignment" {
		t.Fatalf("existing app findings = %+v, error = %v", findings, err)
	}
	_, err = service.Assign(ctx, f.session, id.String(), mac, "managed-source-existing-assign")
	requirePayloadRefusal(t, err, PayloadRefusal{Cause: schema.PayloadCondition, KeyPath: "InstallBehavior.License.Assignment", Identifier: legacy})
	requireOperatorEffectsUnchanged(t, f, before)
	const repaired = `{"BundleID":"com.example.previous","InstallBehavior":{"Install":"Optional","License":{"Assignment":"Device"}}}`
	result, err := save(id.String(), "", "existing", repaired, "managed-source-existing-repair")
	if savedID(t, result, err) != id.String() {
		t.Fatal("licence repair replaced the existing declaration")
	}
	if _, err := service.Assign(ctx, f.session, id.String(), mac, "managed-source-repaired-assign"); err != nil {
		t.Fatal(err)
	}
}

func TestOperatorOptionalStoreVersionPublication(t *testing.T) {
	t.Parallel()
	f, service := payloadFixture(t)
	ctx := t.Context()
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false)
	const capabilities = `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.app.managed"]}}}`
	// The before-floor controls differ only by Version. UpdateBehavior has
	// its own 26.0 floor, so exercise its preservation on other eligible targets.
	const storeInstall = `{"AppStoreID":"123456","InstallBehavior":{"Install":"Optional","License":{"Assignment":"Device"}`
	const unpinned = storeInstall + `}}`
	const pinnedStoreInstall = storeInstall + `,"Version":9007199254740991}`
	const pinnedStoreID = pinnedStoreInstall + `}`
	const pinnedStoreWithUpdates = pinnedStoreInstall + `,"UpdateBehavior":{"AutomaticAppUpdates":"AlwaysOn"}}`
	const pinnedBundleID = `{"BundleID":"com.example.app","InstallBehavior":{"License":{"Assignment":"User"},"Version":9007199254740991}}`
	var iphonePin uuid.UUID
	for _, tc := range []struct {
		name, os, platform, model, version, payload string
		id                                          uuid.UUID
	}{
		{"mac", "macOS", "macos", "Mac", "26.0", pinnedBundleID, f.enrolmentA},
		{"iphone", "iOS", "ios", "iPhone", "26.0", pinnedStoreID, f.enrolmentB},
		{"ipad", "iPadOS", "ios", "iPad", "26.0", pinnedStoreWithUpdates, seedOperatorTarget(t, f.harness, "operator-device-ipad")},
		{"vision", "visionOS", "visionos", "Apple Vision", "26.0", pinnedStoreWithUpdates, seedOperatorTarget(t, f.harness, "operator-device-vision")},
		{"older-iphone", "iOS", "ios", "iPhone", "18.4", unpinned, seedOperatorTarget(t, f.harness, "operator-device-older-iphone")},
		{"older-vision", "visionOS", "visionos", "Apple Vision", "2.4", unpinned, seedOperatorTarget(t, f.harness, "operator-device-older-vision")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			channel := "operator-device-" + tc.name
			switch tc.id {
			case f.enrolmentA:
				channel = "operator-device-a"
			case f.enrolmentB:
				channel = "operator-device-b"
			}
			admin := f.harness.AdminPool()
			if _, err := admin.Exec(ctx, `UPDATE mdm_devices SET operating_system=$2, platform=$3, model_family=$4, os_version=$5 WHERE device_channel_id=$1`, channel, tc.os, tc.platform, tc.model, tc.version); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$2::jsonb WHERE id=$1`, tc.id, capabilities); err != nil {
				t.Fatal(err)
			}
			seedCapabilityReport(ctx, t, f.harness, tc.id)
			if err := engine.Enable(ctx, tc.id, f.session.UserID); err != nil {
				t.Fatal(err)
			}
			identifier := "com.example.optional-store." + tc.name
			activation := identifier + ".activation"
			target := []string{tc.id.String()}
			request := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: managedAppType, Identifier: identifier, Payload: []byte(tc.payload), EnrolmentIDs: target}
			result, err := service.Save(ctx, f.session, request, "store-pin-save-"+tc.name)
			id := savedID(t, result, err)
			activationPayload := `{"StandardConfigurations":["` + identifier + `"]}`
			result, err = service.Save(ctx, f.session, OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: activation, Payload: []byte(activationPayload), EnrolmentIDs: target}, "store-pin-activation-"+tc.name)
			savedID(t, result, err)

			read := func(class, identifier, want string) {
				t.Helper()
				req := declarativeRequest(tc.id, "declaration/"+class+"/"+identifier, nil)
				req.Channel.NormalisedID, req.Channel.DeviceChannelID = channel, channel
				response, err := engine.Serve(ctx, req)
				if err != nil {
					t.Fatal(err)
				}
				var item struct {
					Identifier string
					Payload    json.RawMessage
				}
				if err := json.Unmarshal(response.Body, &item); err != nil || item.Identifier != identifier || !sameDocumentPayload(item.Payload, want) {
					t.Fatalf("served %s = %s, error = %v; want %s", class, response.Body, err, want)
				}
				if want == pinnedStoreID || want == pinnedStoreWithUpdates || want == pinnedBundleID {
					var pinned struct {
						InstallBehavior struct{ Version json.RawMessage }
					}
					if err := json.Unmarshal(item.Payload, &pinned); err != nil || string(pinned.InstallBehavior.Version) != "9007199254740991" {
						t.Fatalf("published Version = %s, error = %v; want the exact integer", pinned.InstallBehavior.Version, err)
					}
				}
			}
			read("configuration", identifier, tc.payload)
			read("activation", activation, activationPayload)

			refuse := func(name, payload, reason, key string) {
				t.Helper()
				before := operatorEffects(t, f)
				request.DeclarationID, request.EnrolmentIDs = id, nil
				request.Payload = []byte(payload)
				_, err := service.Save(ctx, f.session, request, "store-pin-refused-"+tc.name+"-"+name)
				if reason != "" {
					requirePayloadRefusal(t, err, PayloadRefusal{Cause: reason, KeyPath: key})
				} else {
					if !errors.Is(err, ErrOperatorInvalidRequest) {
						t.Fatalf("%s: error = %v; want the generic invalid request refusal", name, err)
					}
					if refusal, ok := OperatorPayloadRefusal(err); ok {
						t.Fatalf("%s: exposed payload refusal %+v; want the generic invalid request refusal", name, refusal)
					}
				}
				requireOperatorEffectsUnchanged(t, f, before)
				read("configuration", identifier, tc.payload)
			}
			switch tc.name {
			case "iphone":
				iphonePin, err = uuid.Parse(id)
				if err != nil {
					t.Fatal(err)
				}
				refuse("manifest", strings.Replace(pinnedStoreID, `"AppStoreID":"123456"`, `"ManifestURL":"https://downloads.example.test/app.plist"`, 1), schema.PayloadCondition, "InstallBehavior.Version")
				refuse("unlicensed", strings.Replace(pinnedStoreID, `"License":{"Assignment":"Device"},`, "", 1), schema.PayloadCondition, "InstallBehavior.License.Assignment")
				refuse("decimal", strings.Replace(pinnedStoreID, "9007199254740991", "123.5", 1), schema.PayloadValueType, "InstallBehavior.Version")
				quoted := strings.Replace(pinnedStoreID, "9007199254740991", `"123"`, 1)
				// A string fails the closed-schema walk before the numeric value
				// validator. The operator boundary does not expose that walk's path.
				ios := nestedKeyIOSTarget()
				ios.OSVersion = tc.version
				refusals, err := NestedKeyRefusals(managedAppType, mustPayload(t, quoted), ios)
				if err != nil || len(refusals) != 1 || refusals[0].KeyPath != "InstallBehavior.Version" || refusals[0].Reason != undescribedValueReason {
					t.Fatalf("quoted Version refusals = %v, error = %v; want just a type refusal at InstallBehavior.Version", refusals, err)
				}
				refuse("quoted", quoted, "", "")
			case "mac":
				refuse("composed", strings.Replace(pinnedBundleID, `"BundleID":"com.example.app"`, `"AppComposedIdentifier":"com.example.app (ABCDE12345)"`, 1), schema.PayloadCondition, "InstallBehavior.Version")
			case "older-iphone", "older-vision":
				refuse("pre-floor", pinnedStoreID, "", "")
				before := operatorEffects(t, f)
				err := engine.Assign(ctx, iphonePin, tc.id)
				var unsupported *nestedKeyError
				if !errors.As(err, &unsupported) || !strings.Contains(unsupported.Error(), `"InstallBehavior.Version"`) {
					t.Fatalf("additional assignment error = %v; want unsupported Version", err)
				}
				requireOperatorEffectsUnchanged(t, f, before)
				read("configuration", identifier, unpinned)
				read("activation", activation, activationPayload)
			}
		})
	}
}

func TestManagedIOSAppConfigReferencesCredentialAssets(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	ctx := t.Context()
	const channel = "operator-device-a"
	const capabilities = `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"assets":["com.apple.asset.data","com.apple.asset.credential.userpassword"],"configurations":["com.apple.configuration.app.managed"]}}}`
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='18.4' WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$2::jsonb WHERE id=$1`, fixture.enrolmentA, capabilities); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, fixture.harness, fixture.enrolmentA)
	pool := fixture.harness.ApplicationPool()
	cipher := fixtureHostedAssetCipher(t, fixture.harness)
	f := accountCredentialFixture{
		operatorFixture: fixture,
		service:         NewOperatorService(pool, audit.NewPostgresAppender(), false, accountAssetOrigin).WithHostedAssetCipher(cipher),
		engine:          NewPostgresEngine(pool, false, accountAssetOrigin),
		cipher:          cipher,
		user:            fixture.enrolmentA,
		channel:         mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"},
	}
	if err := f.engine.Enable(ctx, f.user, "test"); err != nil {
		t.Fatal(err)
	}
	secret := "fixture-" + uuid.NewString()
	content := `{"UserName":"fixture-user","Password":"` + secret + `"}`
	for _, asset := range []struct {
		id, kind string
		input    *OperatorAssetInput
	}{
		{"com.example.app.credential", userPasswordAssetType, credentialAsset(content)},
		{"com.example.app.data", "com.apple.asset.data", &OperatorAssetInput{ContentType: "application/octet-stream", Content: []byte("fixture data")}},
	} {
		if _, err := f.save(t, OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: asset.kind, Identifier: asset.id, Payload: []byte(`{}`), EnrolmentIDs: []string{f.user.String()}, Asset: asset.input}, "managed-"+asset.id); err != nil {
			t.Fatalf("save %s: %v", asset.id, err)
		}
	}
	request := OperatorSaveRequest{
		DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.app.managed", Identifier: "com.example.app.config", EnrolmentIDs: []string{f.user.String()},
	}
	for name, config := range map[string]string{
		"inline-password":  `{"Passwords":[{"Identifier":"login","AssetReference":"com.example.app.credential","Password":"` + secret + `"}]}`,
		"wrong-asset-type": `{"Passwords":[{"Identifier":"login","AssetReference":"com.example.app.data"}]}`,
	} {
		request.Payload = []byte(`{"AppStoreID":"123456","InstallBehavior":{"License":{"Assignment":"Device"}},"AppConfig":` + config + `}`)
		if _, err := f.save(t, request, "managed-app-invalid-"+name); !errors.Is(err, ErrOperatorInvalidRequest) {
			t.Fatalf("managed app accepted %s or returned the wrong error class", name)
		}
	}
	request.Payload = []byte(`{"ManifestURL":"http://downloads.example.test/app.plist"}`)
	if _, err := f.save(t, request, "managed-app-insecure-manifest"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatal("managed app accepted a non-HTTPS manifest or returned the wrong error class")
	}
	request.Payload = []byte(`{"ManifestURL":"https://downloads.example.test/app.plist","Attributes":{"Hideable":false,"VPNUUID":"22222222-2222-4222-8222-222222222222"},"AppConfig":{"Passwords":[{"Identifier":"login","AssetReference":"com.example.app.credential"}]}}`)
	if _, err := f.save(t, request, "managed-app-valid-config"); err != nil {
		t.Fatalf("save managed app with attributes and a credential reference: %v", err)
	}
	app := f.serve(t, "declaration/configuration/com.example.app.config")
	if !bytes.Contains(app, []byte("com.example.app.credential")) || !bytes.Contains(app, []byte(`"Hideable":false`)) || bytes.Contains(app, []byte(secret)) {
		t.Fatal("served app did not carry its attributes and reference alone")
	}
	assetDeclaration := f.serve(t, "declaration/asset/com.example.app.credential")
	if !bytes.Contains(assetDeclaration, []byte(`"Type":"MDM"`)) || bytes.Contains(assetDeclaration, []byte(`"Hash-SHA-256"`)) || bytes.Contains(assetDeclaration, []byte(secret)) {
		t.Fatal("served credential declaration did not protect the asset bytes")
	}
	assertStoredHostedAsset(t, f.harness, f.cipher, "com.example.app.credential", "application/json", []byte(content))
}
