package declarative

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// An Apple TV, Apple Watch or Apple Vision device channel, from its first
// DeviceInformation answer to withdrawal: the target is derived, capabilities
// are negotiated, the status subscription and an eligible configuration with
// its asset are served, an unsupported declaration is refused and an unassigned
// one is withdrawn. Constructed from the pinned Apple schema, not a recording.
func TestApplePlatformTargetsNegotiateServeAndWithdraw(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, product, reportedFamily, operatingSystem, platform, family string
		unsupportedType, unsupportedPayload                              string
		subscribed                                                       []string
	}{
		{"apple-tv", "AppleTV14,1", "AppleTV", "tvOS", "tvos", "Apple TV", "com.apple.configuration.passcode.settings", `{"RequirePasscode":true}`, []string{"device.model.family"}},
		{"apple-watch", "Watch7,1", "Watch", "watchOS", "watchos", "Apple Watch", "com.apple.configuration.safari.settings", `{}`, []string{"device.model.family", "passcode.is-present"}},
		{"apple-vision", "RealityDevice14,1", "RealityDevice", "visionOS", "visionos", "Apple Vision", "com.apple.configuration.package", `{"ManifestURL":"https://example.test/manifest.plist"}`, []string{"device.model.family", "passcode.is-present"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h := startDeclarativeEngineHarness(t)
			id := seedDeclarativeEngineEnrolment(ctx, t, h)
			cipher := fixtureHostedAssetCipher(t, h)
			engine := NewPostgresEngine(h.ApplicationPool(), false, "https://assets.example.test").WithStatusSubscriptionsEnabled(true).WithHostedAssetCipher(cipher)
			if err := engine.Enable(ctx, id, "apple-platform-test"); err != nil {
				t.Fatal(err)
			}
			establishStatusDeviceInformation(ctx, t, h, id, tc.product, "27.0")
			report := fmt.Sprintf(`{"StatusItems":{"device.model.family":%q,"device.model.identifier":%q,"device.operating-system.family":%q,"device.operating-system.version":"27.0","management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"assets":["com.apple.asset.credential.certificate"],"configurations":["com.apple.configuration.management.status-subscriptions","com.apple.configuration.security.certificate","com.apple.configuration.passcode.settings","com.apple.configuration.safari.settings","com.apple.configuration.package"]},"status-items":["device.model.family","package.list","passcode.is-present"]}}},"Errors":[]}`, tc.reportedFamily, tc.product, tc.operatingSystem)
			if err := serveStatus(ctx, t, engine, id, report); err != nil {
				t.Fatal(err)
			}
			target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
			if err != nil || target.OS != tc.operatingSystem || target.Platform != tc.platform || target.ModelFamily != tc.family || target.OSVersion != "27.0" || target.Enrollment != "supervised" {
				t.Fatalf("target=%+v err=%v", target, err)
			}

			manifest := func() Manifest {
				t.Helper()
				response, err := engine.Serve(ctx, declarativeRequest(id, endpointDeclarationItems, nil))
				if err != nil {
					t.Fatal(err)
				}
				var m Manifest
				if err := json.Unmarshal(response.Body, &m); err != nil {
					t.Fatal(err)
				}
				return m
			}
			identifiers := func(m Manifest) []string {
				names := []string{}
				for _, item := range m.Declarations.Configurations {
					names = append(names, item.Identifier)
				}
				for _, item := range m.Declarations.Assets {
					names = append(names, item.Identifier)
				}
				slices.Sort(names)
				return names
			}
			subscription := statusSubscriptionPrefix + id.String()
			if got := identifiers(manifest()); !reflect.DeepEqual(got, []string{subscription}) {
				t.Fatalf("manifest before assignment = %v, want only the subscription", got)
			}
			response, err := engine.Serve(ctx, declarativeRequest(id, "declaration/configuration/"+subscription, nil))
			if err != nil {
				t.Fatal(err)
			}
			var envelope struct {
				Payload json.RawMessage
			}
			if err := json.Unmarshal(response.Body, &envelope); err != nil {
				t.Fatal(err)
			}
			if got := subscribedNames(t, envelope.Payload); !reflect.DeepEqual(got, tc.subscribed) {
				t.Fatalf("subscription = %v, want %v", got, tc.subscribed)
			}

			content := []byte("fixture anchor certificate")
			asset, err := engine.Save(ctx, SaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.certificate", Identifier: "com.example.anchor", Payload: []byte(`{"Authentication":{"Type":"MDM"}}`), EnrolmentIDs: []uuid.UUID{id}, Asset: &AssetInput{ContentType: "application/octet-stream", Content: content}})
			if err != nil {
				t.Fatalf("save asset: %v", err)
			}
			configuration, err := engine.Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.security.certificate", Identifier: "com.example.certificate", Payload: []byte(`{"CredentialAssetReference":"com.example.anchor"}`), EnrolmentIDs: []uuid.UUID{id}})
			if err != nil {
				t.Fatalf("save configuration: %v", err)
			}
			activation, err := engine.Save(ctx, SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.certificate.activation", Payload: []byte(`{"StandardConfigurations":["com.example.certificate"]}`), EnrolmentIDs: []uuid.UUID{id}})
			if err != nil {
				t.Fatalf("save activation: %v", err)
			}
			if got := identifiers(manifest()); !reflect.DeepEqual(got, []string{subscription, "com.example.anchor", "com.example.certificate"}) {
				t.Fatalf("manifest = %v", got)
			}
			if _, err := engine.Serve(ctx, declarativeRequest(id, "declaration/configuration/com.example.certificate", nil)); err != nil {
				t.Fatalf("serve configuration: %v", err)
			}
			assertStoredHostedAsset(t, h, cipher, "com.example.anchor", "application/octet-stream", content)

			// The device advertises the type, but Apple's schema does not offer it.
			if _, err := engine.Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: tc.unsupportedType, Identifier: "com.example.unsupported", Payload: []byte(tc.unsupportedPayload), EnrolmentIDs: []uuid.UUID{id}}); err == nil {
				t.Fatalf("%s was accepted on %s", tc.unsupportedType, tc.operatingSystem)
			}

			for _, declaration := range []uuid.UUID{activation, configuration, asset} {
				if err := engine.Unassign(ctx, declaration, id); err != nil {
					t.Fatalf("withdraw: %v", err)
				}
			}
			if got := identifiers(manifest()); !reflect.DeepEqual(got, []string{subscription}) {
				t.Fatalf("manifest after withdrawal = %v, want only the subscription", got)
			}
		})
	}
}

// This synthetic fixture starts after enrolment. It exercises the engine on
// the persisted User Enrollment device channel, not the check-in transport.
func TestVisionOSUserEnrollmentDeviceChannelServesDeclarationsAndTypedStatus(t *testing.T) {
	t.Parallel()
	const (
		enrolmentType = "user-enrollment-device"
		certificate   = "com.apple.configuration.security.certificate"
		configID      = "com.example.certificate"
		assetID       = "com.example.anchor"
		activationID  = "com.example.certificate.activation"
		capabilities  = `{
			"StatusItems": {"management.client-capabilities": {"supported-payloads": {
				"declarations": {
					"activations": ["com.apple.activation.simple"],
					"assets": ["com.apple.asset.credential.certificate"],
					"configurations": ["com.apple.configuration.management.status-subscriptions", "com.apple.configuration.security.certificate"]
				},
				"status-items": ["device.identifier.serial-number", "device.identifier.udid", "device.model.family",
					"mdm.enrollment-type", "passcode.is-present", "softwareupdate.install-state"]
			}}},
			"Errors": []
		}`
	)
	ctx := t.Context()
	h := startDeclarativeEngineHarness(t)
	id := seedDeclarativeEngineDeviceChannel(ctx, t, h, enrolmentType, false)
	pool := h.ApplicationPool()
	cipher := fixtureHostedAssetCipher(t, h)
	engine := NewPostgresEngine(pool, false, "https://assets.example.test").WithStatusSubscriptionsEnabled(true).WithHostedAssetCipher(cipher)
	if err := engine.Enable(ctx, id, "visionos-user-enrolment-fixture"); err != nil {
		t.Fatal(err)
	}
	establishStatusDeviceInformationWithIdentity(ctx, t, h, id, "EnrollmentID", "RealityDevice14,1", "27.0")
	serve := func(endpoint, data string) []byte {
		t.Helper()
		request := declarativeRequest(id, endpoint, []byte(data))
		request.Channel.Type = enrolmentType
		response, err := engine.Serve(ctx, request)
		if err != nil {
			t.Fatalf("serve %s: %v", endpoint, err)
		}
		return response.Body
	}
	serve(endpointStatus, capabilities)

	subscription := statusSubscriptionPrefix + id.String()
	var subscriptionEnvelope struct{ Payload json.RawMessage }
	if err := json.Unmarshal(serve("declaration/configuration/"+subscription, ""), &subscriptionEnvelope); err != nil {
		t.Fatal(err)
	}
	// The capabilities above advertise serial number, UDID and update install
	// state. Only the User Enrollment items belong in the served subscription.
	want := []string{"device.model.family", "mdm.enrollment-type", "passcode.is-present"}
	if got := subscribedNames(t, subscriptionEnvelope.Payload); !slices.Equal(got, want) {
		t.Fatalf("served User Enrollment subscription = %v, want %v", got, want)
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(pool), id)
	if err != nil || target.OS != "visionOS" || target.Platform != "visionos" || target.ModelFamily != "Apple Vision" || target.OSVersion != "27.0" ||
		target.Enrollment != "user" || target.Channel != "device" || target.Scope != "system" || target.Supervised {
		t.Fatalf("want a visionOS User Enrollment device channel at system scope, got %+v, %v", target, err)
	}

	const contentType = "application/octet-stream"
	content := []byte("fixture anchor certificate")
	for _, request := range []SaveRequest{
		{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.certificate", Identifier: assetID, Payload: []byte(`{"Authentication":{"Type":"MDM"}}`), Asset: &AssetInput{ContentType: contentType, Content: content}},
		{DeclarationClass: "configuration", DeclarationType: certificate, Identifier: configID, Payload: []byte(`{"CredentialAssetReference":"com.example.anchor"}`)},
		{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: activationID, Payload: []byte(`{"StandardConfigurations":["com.example.certificate"]}`)},
	} {
		request.EnrolmentIDs = []uuid.UUID{id}
		if _, err := engine.Save(ctx, request); err != nil {
			t.Fatalf("save %s: %v", request.DeclarationClass, err)
		}
	}
	var manifest Manifest
	if err := json.Unmarshal(serve(endpointDeclarationItems, ""), &manifest); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []struct {
		id    string
		items []Item
	}{
		{subscription, manifest.Declarations.Configurations},
		{configID, manifest.Declarations.Configurations},
		{activationID, manifest.Declarations.Activations},
		{assetID, manifest.Declarations.Assets},
	} {
		if !slices.ContainsFunc(expected.items, func(item Item) bool { return item.Identifier == expected.id }) {
			t.Fatalf("manifest omitted %s: %+v", expected.id, manifest.Declarations)
		}
	}
	var config struct {
		Type, Identifier string
		Payload          struct{ CredentialAssetReference string }
	}
	if err := json.Unmarshal(serve("declaration/configuration/"+configID, ""), &config); err != nil || config.Type != certificate || config.Identifier != configID || config.Payload.CredentialAssetReference != assetID {
		t.Fatalf("served certificate configuration = %+v, %v", config, err)
	}
	// Hosted credential bytes are sealed. Check the exact fixture bytes in
	// storage without exercising delivery.
	assertStoredHostedAsset(t, h, cipher, config.Payload.CredentialAssetReference, contentType, content)

	serve(endpointStatus, `{"StatusItems":{"passcode":{"is-present":true},"device.identifier.serial-number":"FIXTURE-SERIAL","device.identifier.udid":"fixture-device-id","softwareupdate.install-state":"prepared"},"Errors":[]}`)
	var facts statusfacts.DeviceFacts
	if err := store.WithTx(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		facts, err = statusfacts.ReadEnrolment(ctx, tx, id)
		return err
	}); err != nil {
		t.Fatalf("read current typed status: %v", err)
	}
	assertAppleTypedStatus(t, facts, "passcode.is-present", "reported", "true")
	for _, name := range []string{"device.identifier.serial-number", "device.identifier.udid", "softwareupdate.install-state"} {
		assertAppleTypedStatus(t, facts, name, "unreported", "")
	}
}

func assertAppleTypedStatus(t *testing.T, facts statusfacts.DeviceFacts, name, state, value string) {
	t.Helper()
	for _, item := range facts.Items {
		if item.StatusItem != name {
			continue
		}
		if item.State != state {
			t.Fatalf("typed %s state = %s, want %s", name, item.State, state)
		}
		if state == "reported" && (string(item.Value) != value || item.ReportID == nil || item.ObservedAt == nil) {
			t.Fatalf("typed %s = %+v, want %s with provenance", name, item, value)
		}
		return
	}
	t.Fatalf("current typed status omitted %s", name)
}

// Identical capabilities and reports do not make update install state
// available on tvOS before its release floor. Check both the served
// subscription and the typed status consumed by device inventory.
func TestTVOSServedStatusSubscriptionFollowsRelease(t *testing.T) {
	t.Parallel()
	const product = "AppleTV14,1"
	const report = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.management.status-subscriptions"]},"status-items":["device.model.family","softwareupdate.install-state"]}}},"Errors":[]}`
	const installState = "softwareupdate.install-state"
	const updateReport = `{"StatusItems":{"softwareupdate":{"install-state":"prepared"}},"Errors":[]}`
	for _, tc := range []struct {
		version   string
		want      []string
		wantState string
	}{
		{"18.3", []string{"device.model.family"}, "unreported"},
		{"18.4", []string{"device.model.family", installState}, "reported"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			ctx := t.Context()
			h := startDeclarativeEngineHarness(t)
			id := seedDeclarativeEngineEnrolment(ctx, t, h)
			engine := NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
			if err := engine.Enable(ctx, id, "tvos-release-test"); err != nil {
				t.Fatal(err)
			}
			establishStatusDeviceInformation(ctx, t, h, id, product, tc.version)
			if err := serveStatus(ctx, t, engine, id, report); err != nil {
				t.Fatal(err)
			}

			target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
			if err != nil || target.OS != "tvOS" || target.OSVersion != tc.version || target.Enrollment != "supervised" {
				t.Fatalf("target = %+v, %v; want supervised tvOS %s", target, err, tc.version)
			}
			response, err := engine.Serve(ctx, declarativeRequest(id, "declaration/configuration/"+statusSubscriptionPrefix+id.String(), nil))
			if err != nil {
				t.Fatal(err)
			}
			var envelope struct{ Payload json.RawMessage }
			if err := json.Unmarshal(response.Body, &envelope); err != nil {
				t.Fatal(err)
			}
			if got := subscribedNames(t, envelope.Payload); !slices.Equal(got, tc.want) {
				t.Errorf("served subscription items = %v, want %v", got, tc.want)
			}
			if err := serveStatus(ctx, t, engine, id, updateReport); err != nil {
				t.Fatal(err)
			}
			var facts statusfacts.DeviceFacts
			var available bool
			if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
				var err error
				facts, available, err = statusfacts.ReadEnrolmentWithAvailability(ctx, tx, id)
				return err
			}); err != nil || !available {
				t.Fatalf("read current typed status: available=%t, err=%v", available, err)
			}
			index := slices.IndexFunc(facts.Items, func(item statusfacts.Item) bool { return item.StatusItem == installState })
			if index < 0 {
				t.Fatalf("typed status omitted %s", installState)
			}
			item := facts.Items[index]
			if item.State != tc.wantState {
				t.Fatalf("typed install state on tvOS %s = %s, want %s", tc.version, item.State, tc.wantState)
			}
			if tc.wantState == "reported" && (string(item.Value) != `"prepared"` || item.ReportID == nil || item.ObservedAt == nil) {
				t.Fatalf("typed install state = %+v, want prepared with provenance", item)
			}
		})
	}
}

// The pairing policy belongs to a supervised iPhone from iOS 17, not every
// iOS-class device that reports the declaration in its capabilities.
func TestWatchPairingDeclarationOnlyServedToEligibleIPhone(t *testing.T) {
	t.Parallel()
	const kind = "com.apple.configuration.watch.enrollment"
	const payload = `{"EnrollmentProfileURL":"https://enrol.example.test/watch","AnchorCertificateAssetReferences":["com.example.anchor"]}`
	const capabilityReport = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.watch.enrollment"]}}}},"Errors":[]}`
	for _, tc := range []struct {
		name, model, family, version string
		wantSaveErr                  error
	}{
		{"iPhone at the supported release", "iPhone15,2", "iPhone", "17.0", nil},
		{"iPhone below the supported release", "iPhone15,2", "iPhone", "16.7", errDeclarationValidation},
		{"iPad at the supported release", "iPad14,3", "iPad", "17.0", schema.ErrUnavailableOnPlatform},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h := startDeclarativeEngineHarness(t)
			id := seedDeclarativeEngineEnrolment(ctx, t, h)
			engine := NewPostgresEngine(h.ApplicationPool(), false)
			if err := engine.Enable(ctx, id, "watch-pairing-test"); err != nil {
				t.Fatal(err)
			}
			establishStatusDeviceInformation(ctx, t, h, id, tc.model, tc.version)
			target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
			if err != nil || target.ModelFamily != tc.family || target.OSVersion != tc.version || target.Enrollment != "supervised" {
				t.Fatalf("target = %+v, %v; want supervised %s on %s", target, err, tc.family, tc.version)
			}
			if err := serveStatus(ctx, t, engine, id, capabilityReport); err != nil {
				t.Fatal(err)
			}

			// Insert a pre-existing assignment separately from Save to exercise
			// the serving gate even when the write gate refuses the target.
			const stored = "com.example.stored-watch-pairing"
			decl := insertUnvalidatedDeclaration(ctx, t, h, "configuration", kind, stored, []byte(payload))
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), decl, id); err != nil {
				t.Fatal(err)
			}
			response, err := engine.Serve(ctx, declarativeRequest(id, endpointDeclarationItems, nil))
			if err != nil {
				t.Fatal(err)
			}
			var manifest Manifest
			if err := json.Unmarshal(response.Body, &manifest); err != nil {
				t.Fatal(err)
			}
			listed := slices.ContainsFunc(manifest.Declarations.Configurations, func(item Item) bool { return item.Identifier == stored })
			wantServed := tc.wantSaveErr == nil
			if listed != wantServed {
				t.Errorf("manifest lists pairing declaration = %t, want %t", listed, wantServed)
			}
			response, err = engine.Serve(ctx, declarativeRequest(id, "declaration/configuration/"+stored, nil))
			if wantServed {
				if err != nil || !bytes.Contains(response.Body, []byte(`"com.example.anchor"`)) {
					t.Errorf("fetch pairing declaration with anchor reference: %s, %v", response.Body, err)
				}
			} else if !errors.Is(err, ErrDeclarationNotFound) {
				t.Errorf("fetch ineligible pairing declaration: %v, want not found", err)
			}

			_, err = engine.Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: kind, Identifier: "com.example.new-watch-pairing", Payload: []byte(payload), EnrolmentIDs: []uuid.UUID{id}})
			if !errors.Is(err, tc.wantSaveErr) {
				t.Errorf("save pairing declaration: %v, want %v", err, tc.wantSaveErr)
			}
			if wantServed {
				// Apple's anchor array accepts only credential.certificate. A data
				// declaration at a different reference must not become a trust anchor.
				insertUnvalidatedDeclaration(ctx, t, h, "asset", "com.apple.asset.data", "com.example.not-a-certificate", []byte(`{}`))
				for _, bad := range []struct{ name, payload string }{
					{"non-certificate anchor", `{"EnrollmentProfileURL":"https://enrol.example.test/watch","AnchorCertificateAssetReferences":["com.example.anchor","com.example.not-a-certificate"]}`},
					{"non-HTTPS profile", `{"EnrollmentProfileURL":"http://enrol.example.test/watch"}`},
				} {
					_, err := engine.Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: kind, Identifier: "com.example.invalid-watch-pairing", Payload: []byte(bad.payload), EnrolmentIDs: []uuid.UUID{id}})
					if !errors.Is(err, errDeclarationValidation) {
						t.Errorf("watch pairing with a %s: %v, want validation refusal", bad.name, err)
					}
				}
			}
		})
	}
}

// A watch can advertise Lockdown Mode before watchOS supports it, but that
// cannot make a volunteered value into typed inventory. The same report on
// a supervised watch at the release floor must still appear with provenance.
func TestWatchOSLockdownStatusFollowsRelease(t *testing.T) {
	t.Parallel()
	const item = "security.lockdown-mode"
	const report = `{"StatusItems":{"security.lockdown-mode":true,"passcode.is-present":true},"Errors":[]}`
	for _, tc := range []struct{ version, want string }{{"26.4", "unreported"}, {"27.0", "reported"}} {
		t.Run(tc.version, func(t *testing.T) {
			ctx, h, engine, id := statusEngine(t)
			engine.WithStatusSubscriptionsEnabled(true)
			establishStatusDeviceInformation(ctx, t, h, id, "Watch7,1", tc.version)
			if err := serveStatus(ctx, t, engine, id, report); err != nil {
				t.Fatal(err)
			}
			var facts statusfacts.DeviceFacts
			if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
				var err error
				facts, err = statusfacts.ReadEnrolment(ctx, tx, id)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			assertAppleTypedStatus(t, facts, "passcode.is-present", "reported", "true")
			assertAppleTypedStatus(t, facts, item, tc.want, "true")
		})
	}
}

// The first report with an eligible target must carry its own typed facts.
// Conversely, a report that lowers or withdraws eligibility may not store a
// new value against the target it just superseded.
func TestAppleFamilyTypedStatusUsesTargetFromSameReport(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, model, initial, report, wantOS, wantVersion, item, state, value string
	}{
		{"tvOS upgrade", "AppleTV14,1", "18.3", `{"StatusItems":{"device.operating-system.version":"18.4","softwareupdate.install-state":"prepared"},"Errors":[]}`, "tvOS", "18.4", "softwareupdate.install-state", "reported", `"prepared"`},
		{"tvOS downgrade", "AppleTV14,1", "18.4", `{"StatusItems":{"device.operating-system.version":"18.3","softwareupdate.install-state":"prepared"},"Errors":[]}`, "tvOS", "18.3", "softwareupdate.install-state", "unreported", `"prepared"`},
		{"watchOS unresolved version", "Watch7,1", "27.0", `{"StatusItems":{"security.lockdown-mode":true},"Errors":[{"StatusItem":"device.operating-system.version","Reasons":[{"Code":"unavailable"}]}]}`, "watchOS", "", "security.lockdown-mode", "unreported", "true"},
		{"visionOS first resolved target", "", "", `{"StatusItems":{"device.model.family":"Apple Vision","device.model.identifier":"RealityDevice14,1","device.operating-system.family":"visionOS","device.operating-system.version":"26.0","softwareupdate.install-state":"prepared"},"Errors":[]}`, "visionOS", "26.0", "softwareupdate.install-state", "reported", `"prepared"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, h, engine, id := statusEngine(t)
			engine.WithStatusSubscriptionsEnabled(true)
			if tc.model == "" {
				// Start with an authenticated enrolment but no physical evidence,
				// not the harness's default preclassified Mac.
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET platform=NULL, model_family=NULL, operating_system=NULL, os_version=NULL WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id); err != nil {
					t.Fatal(err)
				}
			} else {
				establishStatusDeviceInformation(ctx, t, h, id, tc.model, tc.initial)
			}
			if err := serveStatus(ctx, t, engine, id, tc.report); err != nil {
				t.Fatal(err)
			}
			target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
			if err != nil || target.OS != tc.wantOS || target.OSVersion != tc.wantVersion {
				t.Fatalf("target = %+v, %v; want %s %q", target, err, tc.wantOS, tc.wantVersion)
			}
			if got := factValue(ctx, t, h, id, tc.item); got != tc.value {
				t.Fatalf("raw %s = %s, want %s", tc.item, got, tc.value)
			}
			var facts statusfacts.DeviceFacts
			if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
				var err error
				facts, err = statusfacts.ReadEnrolment(ctx, tx, id)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			assertAppleTypedStatus(t, facts, tc.item, tc.state, tc.value)
		})
	}
}

// A report that contradicts the enrolled hardware withdraws the target rather
// than moving it to another platform.
func TestApplePlatformReportContradictingTheHardwareWithdrawsTheTarget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, product, report string }{
		{"apple-tv-reporting-ios", "AppleTV14,1", `{"StatusItems":{"device.model.family":"AppleTV","device.model.identifier":"AppleTV14,1","device.operating-system.family":"iOS"},"Errors":[]}`},
		{"watch-reporting-vision", "Watch7,1", `{"StatusItems":{"device.model.family":"RealityDevice","device.model.identifier":"RealityDevice14,1"},"Errors":[]}`},
		{"vision-reporting-ipados", "RealityDevice14,1", `{"StatusItems":{"device.model.family":"RealityDevice","device.model.identifier":"RealityDevice14,1","device.operating-system.family":"iPadOS"},"Errors":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, h, engine, id := statusEngine(t)
			establishStatusDeviceInformation(ctx, t, h, id, tc.product, "27.0")
			if err := serveStatus(ctx, t, engine, id, tc.report); err != nil {
				t.Fatal(err)
			}
			target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
			if err != nil || target.Platform != "" || target.ModelFamily != "" || target.OS != "" || target.OSVersion != "" {
				t.Fatalf("target=%+v err=%v, want withdrawn", target, err)
			}
		})
	}
}
