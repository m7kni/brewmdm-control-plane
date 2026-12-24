package declarative

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const softwareUpdateSettingsType = "com.apple.configuration.softwareupdate.settings"

func nestedKeyMacTarget() schema.Target {
	return schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "supervised", Scope: "system", Platform: "macos", ModelFamily: "Mac", SupervisionKnown: true, Supervised: true}
}

func nestedKeyIOSTarget() schema.Target {
	return schema.Target{OS: "iOS", OSVersion: "18.4", Channel: "device", Enrollment: "supervised", Scope: "system", Platform: "ios", ModelFamily: "iPhone", SupervisionKnown: true, Supervised: true}
}

func mustPayload(t *testing.T, raw string) map[string]any {
	t.Helper()
	payload, err := decodeDeclarationPayload([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// Deferrals.CombinedPeriodInDays is "Introduced n/a" on macOS in the pinned
// Apple schema; the top-level Deferrals key is supported there.
func TestValidateSaveRefusesNestedKeyUnsupportedOnTargetPlatform(t *testing.T) {
	t.Parallel()
	err := validateSave("configuration", softwareUpdateSettingsType, "com.example.update.settings", mustPayload(t, `{"Deferrals":{"CombinedPeriodInDays":10}}`), nestedKeyMacTarget(), false)
	if !errors.Is(err, errDeclarationValidation) {
		t.Fatalf("validateSave() error = %v, want a declaration validation refusal", err)
	}
	if !strings.Contains(err.Error(), "Deferrals.CombinedPeriodInDays") {
		t.Fatalf("validateSave() error = %q, want it to name the key path Deferrals.CombinedPeriodInDays", err)
	}
}

func TestValidateSaveAcceptsNestedKeysSupportedOnTargetPlatform(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		target  schema.Target
		payload string
	}{
		{name: "macOS per-class deferral", target: nestedKeyMacTarget(), payload: `{"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":10,"SystemPeriodInDays":10}}`},
		{name: "iOS combined deferral", target: nestedKeyIOSTarget(), payload: `{"Deferrals":{"CombinedPeriodInDays":10}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateSave("configuration", softwareUpdateSettingsType, "com.example.update.settings", mustPayload(t, test.payload), test.target, false); err != nil {
				t.Fatalf("validateSave() error = %v, want nil", err)
			}
		})
	}
}

func TestValidateSaveBetaProgramEnrollmentAlwaysOffRequiresSupervision(t *testing.T) {
	t.Parallel()
	const identifier = "com.example.update.settings"
	payload := mustPayload(t, `{"Beta":{"ProgramEnrollment":"AlwaysOff"}}`)
	supervised := iosAuthoringTarget("27.2", "supervised")
	if err := validateSave("configuration", softwareUpdateSettingsType, identifier, payload, supervised, false); err != nil {
		t.Fatalf("supervised iPhone: validateSave() error = %v, want nil", err)
	}

	unsupervised := iosAuthoringTarget("27.2", "device")
	err := validateSave("configuration", softwareUpdateSettingsType, identifier, payload, unsupervised, false)
	if !errors.Is(err, errDeclarationValidation) || !errors.Is(err, schema.ErrSupervisionRequired) || !strings.Contains(err.Error(), `"Beta.ProgramEnrollment"`) {
		t.Fatalf("unsupervised iPhone: validateSave() error = %v, want a supervision refusal at Beta.ProgramEnrollment", err)
	}
}

func TestValidateSaveAccountNetworkEndpoints(t *testing.T) {
	t.Parallel()
	const (
		calendar = "com.apple.configuration.account.subscribed-calendar"
		mail     = "com.apple.configuration.account.mail"
		dns      = "com.apple.configuration.network.dns-settings"
		relay    = "com.apple.configuration.network.relay"
		filter   = "com.apple.configuration.webcontent-filter.plugin"
	)
	target := nestedKeyMacTarget()
	target.OSVersion = "27.0"
	const fixtureMarker = "sample-value"
	userinfo := url.UserPassword("sample-user", fixtureMarker).String()
	for _, test := range []struct {
		name, kind, payload string
		refusedPath, value  string
	}{
		{name: "calendar URL with at signs outside authority", kind: calendar, payload: `{"CalendarURL":"https://calendar.example.test:8443/shared@events.ics?group=@team#@holidays"}`},
		{name: "calendar URL with userinfo", kind: calendar, payload: `{"CalendarURL":"https://` + userinfo + `@calendar.example.test/events.ics"}`, refusedPath: "CalendarURL", value: fixtureMarker},
		{name: "malformed URL escape", kind: calendar, payload: `{"CalendarURL":"https://calendar.example.test/fixture%zz"}`, refusedPath: "CalendarURL", value: "fixture%zz"},
		{name: "malformed query escape", kind: calendar, payload: `{"CalendarURL":"https://calendar.example.test/?group=fixture%zz"}`, refusedPath: "CalendarURL", value: "fixture%zz"},
		{name: "network URL without host", kind: calendar, payload: `{"CalendarURL":"https:///fixture.ics"}`, refusedPath: "CalendarURL", value: "fixture.ics"},
		{name: "calendar requires HTTPS", kind: calendar, payload: `{"CalendarURL":"http://calendar.example.test/events.ics"}`, refusedPath: "CalendarURL", value: "calendar.example.test"},
		{name: "server port outside its range", kind: calendar, payload: `{"CalendarURL":"https://calendar.example.test:70000/events.ics"}`, refusedPath: "CalendarURL", value: "70000"},
		{name: "mail with hostname and IPv6", kind: mail, payload: `{"IncomingServer":{"ServerType":"IMAP","HostName":"imap.example.test.","Port":993,"AuthenticationMethod":"None"},"OutgoingServer":{"HostName":"2001:db8::25","AuthenticationMethod":"None"}}`},
		{name: "mail without authentication carries a blank reference", kind: mail, payload: `{"IncomingServer":{"ServerType":"IMAP","HostName":"imap.example.test","AuthenticationMethod":"None","AuthenticationCredentialsAssetReference":""},"OutgoingServer":{"HostName":"smtp.example.test","AuthenticationMethod":"None","AuthenticationCredentialsAssetReference":""}}`},
		{name: "literal DNS label accepts internal hyphens", kind: mail, payload: `{"IncomingServer":{"ServerType":"IMAP","HostName":"imap.example.test","AuthenticationMethod":"None"},"OutgoingServer":{"HostName":"mx--primary.example.test","AuthenticationMethod":"None"}}`},
		{name: "ordinary and encoded DNS labels can share a hostname", kind: mail, payload: `{"IncomingServer":{"ServerType":"IMAP","HostName":"imap.example.test","AuthenticationMethod":"None"},"OutgoingServer":{"HostName":"mx--primary.xn--bcher-kva.example.test","AuthenticationMethod":"None"}}`},
		{name: "literal DNS label refuses leading hyphen", kind: mail, payload: `{"OutgoingServer":{"HostName":"-mail.example.test"}}`, refusedPath: "OutgoingServer.HostName", value: "-mail.example.test"},
		{name: "nested host with userinfo", kind: mail, payload: `{"IncomingServer":{"ServerType":"IMAP","HostName":"` + userinfo + `@imap.example.test"}}`, refusedPath: "IncomingServer.HostName", value: fixtureMarker},
		{name: "host does not contain port", kind: mail, payload: `{"OutgoingServer":{"HostName":"smtp.example.test:587"}}`, refusedPath: "OutgoingServer.HostName", value: "smtp.example.test"},
		{name: "DNS URL template and IP address list", kind: dns, payload: `{"VisibleName":"Fixture DNS","DNSSettings":{"DNSProtocol":"HTTPS","ServerURL":"https://[2001:db8::53]/dns-query{?dns}","ServerAddresses":["192.0.2.53","2001:db8::53"]}}`},
		{name: "DNS TLS hostname", kind: dns, payload: `{"VisibleName":"Fixture DNS","DNSSettings":{"DNSProtocol":"TLS","ServerName":"dns.example.test"}}`},
		{name: "malformed DNS TLS hostname", kind: dns, payload: `{"DNSSettings":{"DNSProtocol":"TLS","ServerName":"fixture.example.test/path"}}`, refusedPath: "DNSSettings.ServerName", value: "fixture.example.test"},
		{name: "DNS address list refuses non-IP entry", kind: dns, payload: `{"DNSSettings":{"DNSProtocol":"TLS","ServerName":"dns.example.test","ServerAddresses":["192.0.2.53","fixture.example.test"]}}`, refusedPath: "DNSSettings.ServerAddresses[1]", value: "fixture.example.test"},
		{name: "relay URI template", kind: relay, payload: `{"VisibleName":"Fixture relay","Relays":[{"HTTP3RelayURL":"https://relay.example.test/.well-known/masque/udp/{target_host}/{target_port}/"}]}`},
		{name: "relay optional query after a literal host", kind: relay, payload: `{"VisibleName":"Fixture relay","Relays":[{"HTTP3RelayURL":"https://relay.example.test{?query}"}]}`},
		{name: "relay optional expansion does not end the literal authority", kind: relay, payload: `{"Relays":[{"HTTP3RelayURL":"https://relay.example.test{?query}{path}"}]}`, refusedPath: "Relays[0].HTTP3RelayURL", value: "relay.example.test"},
		{name: "malformed relay URI template", kind: relay, payload: `{"Relays":[{"HTTP3RelayURL":"https://relay.example.test/proxy/{fixture"}]}`, refusedPath: "Relays[0].HTTP3RelayURL", value: "relay.example.test"},
		{name: "filter server URL", kind: filter, payload: `{"VisibleName":"Fixture filter","PluginBundleID":"com.example.filter","ServerAddress":"https://filter.example.test/probe"}`},
		{name: "filter server IP address", kind: filter, payload: `{"VisibleName":"Fixture filter","PluginBundleID":"com.example.filter","ServerAddress":"192.0.2.25"}`},
		{name: "filter server hostname", kind: filter, payload: `{"VisibleName":"Fixture filter","PluginBundleID":"com.example.filter","ServerAddress":"filter.example.test"}`},
		{name: "filter server URL with userinfo", kind: filter, payload: `{"ServerAddress":"https://` + userinfo + `@filter.example.test/probe"}`, refusedPath: "ServerAddress", value: fixtureMarker},
	} {
		t.Run(test.name, func(t *testing.T) {
			testTarget := target
			if test.kind == calendar || test.kind == mail {
				testTarget.Channel, testTarget.Scope = "user", "user"
			}
			err := validateSave("configuration", test.kind, "com.example.endpoint", mustPayload(t, test.payload), testTarget, false)
			if test.refusedPath == "" {
				if err != nil {
					t.Fatalf("well-formed endpoint was refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted an invalid endpoint at %s", test.refusedPath)
			}
			if !errors.Is(err, errDeclarationValidation) || !strings.Contains(err.Error(), `"`+test.refusedPath+`"`) {
				t.Fatalf("want declaration validation refusal for %s", test.refusedPath)
			}
			if strings.Contains(err.Error(), test.value) {
				t.Fatal("refusal echoed the endpoint value")
			}
		})
	}
}

func TestNestedKeyIndexCoversEveryGeneratedDeclarationType(t *testing.T) {
	t.Parallel()
	index, err := loadNestedKeyIndex()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, item := range schema.Items {
		// "any" is Apple's declaration envelope (declarationbase), not a payload type.
		if item.Family != schema.FamilyDeclaration || item.Path != "" || item.Name == "any" {
			continue
		}
		seen++
		if _, ok := index[item.Name]; !ok {
			t.Errorf("declaration type %s is in the generated support table but not in the builder catalogue, so its nested keys would go unchecked", item.Name)
		}
	}
	if seen == 0 {
		t.Fatal("no generated declaration types found")
	}
}

func TestNestedKeyRefusalsNameEveryUnsupportedPathInOrder(t *testing.T) {
	t.Parallel()
	payload := mustPayload(t, `{"Allowed":{"DeniedApps":[],"AllowedApps":[],"AllowedBinaries":[]}}`)
	for version, want := range map[string]string{
		"27.0": "Allowed.AllowedApps,Allowed.DeniedApps",
		// The type and all its keys start at 27.0, so AllowedBinaries joins.
		"26.0": "Allowed.AllowedApps,Allowed.AllowedBinaries,Allowed.DeniedApps",
	} {
		target := nestedKeyMacTarget()
		target.OSVersion = version
		refusals, err := NestedKeyRefusals("com.apple.configuration.app.settings", payload, target)
		if err != nil {
			t.Fatal(err)
		}
		if got := refusedPaths(refusals); got != want {
			t.Fatalf("macOS %s refused paths = %q, want %q", version, got, want)
		}
	}
}

func refusedPaths(refusals []NestedKeyRefusal) string {
	paths := make([]string, 0, len(refusals))
	for _, refusal := range refusals {
		paths = append(paths, refusal.KeyPath)
	}
	return strings.Join(paths, ",")
}

func TestNestedKeyRefusalsLeaveTopLevelKeysToValidateKey(t *testing.T) {
	t.Parallel()
	refusals, err := NestedKeyRefusals(softwareUpdateSettingsType, mustPayload(t, `{"Notifications":true,"Deferrals":{"MajorPeriodInDays":3}}`), nestedKeyMacTarget())
	if err != nil || len(refusals) != 0 {
		t.Fatalf("NestedKeyRefusals() = %v, %v, want none", refusals, err)
	}
	if refusals, err := NestedKeyRefusals("com.apple.configuration.not-generated", mustPayload(t, `{"Deferrals":{"CombinedPeriodInDays":1}}`), nestedKeyMacTarget()); err != nil || len(refusals) != 0 {
		t.Fatalf("unknown type NestedKeyRefusals() = %v, %v, want none", refusals, err)
	}
}

func TestNestedKeyWalkArraysWildcardsAndMissingSupport(t *testing.T) {
	t.Parallel()
	supported := []schema.BuilderSupport{{OS: "macOS", Introduced: "15.0"}}
	unavailable := []schema.BuilderSupport{{OS: "macOS", Introduced: "n/a"}}
	field := func(path, wireKey, valueType string, arrayItem bool, support []schema.BuilderSupport) schema.BuilderField {
		return schema.BuilderField{Path: path, WireKey: wireKey, ValueType: valueType, ArrayItem: arrayItem, Support: support}
	}
	children := map[string][]schema.BuilderField{
		"":     {field("List", "List", "array", false, supported), field("Map", "Map", "dictionary", false, supported), field("Gone", "Gone", "dictionary", false, supported)},
		"List": {field("List.Entry", "Entry", "dictionary", true, supported)},
		"List.Entry": {
			field("List.Entry.Ok", "Ok", "string", false, supported),
			field("List.Entry.Bad", "Bad", "string", false, unavailable),
			field("List.Entry.NoMac", "NoMac", "string", false, []schema.BuilderSupport{{OS: "iOS", Introduced: "18.0"}}),
		},
		"Map": {field("Map.ANY", "ANY", "dictionary", false, supported), field("Map.Pinned", "Pinned", "string", false, unavailable)},
		"Map.ANY": {
			field("Map.ANY.Inner", "Inner", "string", false, unavailable),
		},
		"Gone": {field("Gone.Child", "Child", "dictionary", false, unavailable)},
	}
	walk := nestedKeyWalk{children: indexNestedKeys(children), target: nestedKeyMacTarget()}
	walk.object("", "", map[string]any{
		"List": []any{map[string]any{"Ok": "x"}, map[string]any{"Ok": "x", "Bad": "y", "NoMac": "z"}, "not an object", nil},
		"Map":  map[string]any{"first": map[string]any{"Inner": 1}, "Pinned": "v", "second": "wrong shape"},
		"Gone": map[string]any{"Child": map[string]any{"Deeper": 1}, "Unknown": 1},
	})
	var got []string
	for _, refusal := range walk.refusals {
		got = append(got, refusal.KeyPath)
	}
	want := []string{"Gone.Child", "List[1].Bad", "List[1].NoMac", "Map.Pinned", "Map.first.Inner"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("refused paths = %v, want %v", got, want)
	}
	if err := schema.ValidateSupport("the key", []schema.BuilderSupport{{OS: "iOS", Introduced: "18.0"}}, nestedKeyMacTarget()); !errors.Is(err, schema.ErrUnavailableOnPlatform) {
		t.Fatal("a support list with no entry for the target OS must be refused")
	}
}

const managedAppType = "com.apple.configuration.app.managed"

// Every case pairs a permitted and a withheld nested key, element or choice of
// one declaration type on the same target, so the type itself never decides.
func TestNestedKeysFollowTheCompleteTarget(t *testing.T) {
	t.Parallel()
	const exchange, update = "com.apple.configuration.account.exchange", softwareUpdateSettingsType
	ios := func(change func(*schema.Target)) schema.Target {
		target := nestedKeyIOSTarget()
		if change != nil {
			change(&target)
		}
		return target
	}
	unsupervised := func(target *schema.Target) { target.Enrollment, target.Supervised = "device", false }
	macUser := nestedKeyMacTarget()
	macUser.Channel, macUser.Scope = "user", "user"
	for _, test := range []struct {
		name, kind          string
		target              schema.Target
		permitted, withheld string
		refused             string
		cause               error
	}{
		{"introduction floor", managedAppType, ios(func(target *schema.Target) { target.OSVersion = "18.0" }),
			`{"Attributes":{"TapToPayScreenLock":true}}`, `{"Attributes":{"TapToPayScreenLock":true,"Hideable":true}}`, "Attributes.Hideable", nil},
		{"floor compares numbers, not text", managedAppType, ios(func(target *schema.Target) { target.OSVersion = "18.10" }),
			`{"Attributes":{"Hideable":true}}`, `{"InstallBehavior":{"Version":1}}`, "InstallBehavior.Version", nil},
		{"enrolment override", managedAppType, ios(func(target *schema.Target) { unsupervised(target); target.OSVersion = "26.0" }),
			`{"InstallBehavior":{"Version":1}}`, `{"InstallBehavior":{"Version":1,"AllowDownloadsOverCellular":"AlwaysOn"}}`, "InstallBehavior.AllowDownloadsOverCellular", schema.ErrSupervisionRequired},
		{"inherited enrolment inside an overridden parent", update, ios(unsupervised),
			`{"Beta":{}}`, `{"Deferrals":{"CombinedPeriodInDays":1}}`, "Deferrals.CombinedPeriodInDays", schema.ErrSupervisionRequired},
		{"scope override", "com.apple.configuration.app.settings", func() schema.Target {
			target := macUser
			target.OSVersion = "27.0"
			return target
		}(), `{"Privacy":{"PermissionDefaults":{"com.example.app":{"OrganizationJustification":"x"}}}}`, `{"Allowed":{"DeniedBinaries":[]}}`, "Allowed.DeniedBinaries", nil},
		{"wildcard member of any name", "com.apple.configuration.app.settings", ios(func(target *schema.Target) { target.OSVersion = "27.0" }),
			`{"Privacy":{"PermissionDefaults":{"com.example.app":{"Location":"Always"}}}}`, `{"Privacy":{"PermissionDefaults":{"com.example.app":{"Accessibility":"Allow"}}}}`, "Privacy.PermissionDefaults.com.example.app.Accessibility", nil},
		{"array element choice", exchange, macUser,
			`{"EnabledProtocolTypes":["EWS"]}`, `{"EnabledProtocolTypes":["EWS","Graph"]}`, "EnabledProtocolTypes[1]", nil},
		{"choice added after its key", "com.apple.configuration.management.test", ios(func(target *schema.Target) { target.OSVersion = "15.3" }),
			`{"Echo":"x","ReturnStatus":"Failed"}`, `{"Echo":"x","ReturnStatus":"Unlocked"}`, "ReturnStatus", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			judge := func(raw string) string {
				t.Helper()
				refusals, err := NestedKeyRefusals(test.kind, mustPayload(t, raw), test.target)
				if err != nil {
					t.Fatal(err)
				}
				return refusedPaths(refusals)
			}
			if got := judge(test.permitted); got != "" {
				t.Fatalf("permitted payload refused at %q", got)
			}
			if got := judge(test.withheld); got != test.refused {
				t.Fatalf("refused paths = %q, want %q", got, test.refused)
			}
			err := validateNestedKeySupport(test.kind, mustPayload(t, test.withheld), test.target)
			if test.cause != nil && !errors.Is(err, test.cause) {
				t.Fatalf("error = %v, want cause %v", err, test.cause)
			}
			class := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["` + test.kind + `"]}}}`))
			for raw, want := range map[string]int{test.permitted: 1, test.withheld: 0} {
				rows, err := EligibleManifestRows([]mdmdb.GetMDMDeclarativeManifestRow{{DeclarationClass: "configuration", DeclarationType: test.kind, Identifier: "com.example.row", Payload: []byte(raw)}}, class, test.target)
				if err != nil || len(rows) != want {
					t.Fatalf("manifest rows for %s = %d, %v; want %d", raw, len(rows), err, want)
				}
			}
		})
	}
}

// Apple allows an offer on this unsupervised target, but that support does
// not give the server authority to serve an organisational credential.
func TestManifestWithholdsSchemaSupportedInlineBetaOffer(t *testing.T) {
	t.Parallel()
	const offer = `{"Beta":{"OfferPrograms":[{"Token":"x","Description":"y"}]}}`
	target := nestedKeyIOSTarget()
	target.Enrollment, target.Supervised = "device", false
	refusals, err := NestedKeyRefusals(softwareUpdateSettingsType, mustPayload(t, offer), target)
	if err != nil || len(refusals) != 0 {
		t.Fatalf("Apple schema refused the offer at %q, error %v", refusedPaths(refusals), err)
	}
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["` + softwareUpdateSettingsType + `"]}}}`))
	rows, err := EligibleManifestRows([]mdmdb.GetMDMDeclarativeManifestRow{{
		DeclarationClass: "configuration", DeclarationType: softwareUpdateSettingsType,
		Identifier: "com.example.row", Payload: []byte(offer),
	}}, capabilities, target)
	if err != nil || len(rows) != 0 {
		t.Fatalf("manifest returned %d inline beta offer rows, error %v; want none", len(rows), err)
	}
}

// An element placeholder carries its own support list, whatever its array's is.
func TestNestedKeyWalkJudgesArrayElements(t *testing.T) {
	t.Parallel()
	element := schema.BuilderField{Path: "List.Entry", WireKey: "Entry", ValueType: "string", ArrayItem: true, Support: []schema.BuilderSupport{{OS: "macOS", Introduced: "26.1"}}}
	children := map[string][]schema.BuilderField{
		"":     {{Path: "List", WireKey: "List", ValueType: "array", Support: []schema.BuilderSupport{{OS: "macOS", Introduced: "15.0"}}}},
		"List": {element},
	}
	for version, want := range map[string]string{"26.0": "List[0],List[1]", "26.1": ""} {
		target := nestedKeyMacTarget()
		target.OSVersion = version
		walk := nestedKeyWalk{children: indexNestedKeys(children), target: target}
		walk.object("", "", map[string]any{"List": []any{"a", "b"}})
		if got := refusedPaths(walk.refusals); got != want {
			t.Fatalf("macOS %s refused paths = %q, want %q", version, got, want)
		}
	}
}

// What save refuses for a reason other than Apple's support rules does not
// withdraw a declaration already delivered; a payload nobody can read does.
func TestManifestWithholdsOnlySupportRefusals(t *testing.T) {
	t.Parallel()
	const mail = "com.apple.configuration.account.mail"
	target := nestedKeyMacTarget()
	target.OSVersion, target.Channel, target.Scope = "27.0", "user", "user"
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["` + mail + `"]}}}`))
	for raw, want := range map[string]int{
		`{"IncomingServer":{"ServerType":"IMAP","HostName":"imap.example.test:993"}}`: 1,
		`{"IncomingServer":{"ServerType":"IMAP","NotDescribed":true}}`:                1,
		`{"IncomingServer":{"ServerType":"NNTP"}}`:                                    0,
		`["not an object"]`: 0,
	} {
		rows, err := EligibleManifestRows([]mdmdb.GetMDMDeclarativeManifestRow{{DeclarationClass: "configuration", DeclarationType: mail, Identifier: "com.example.mail", Payload: []byte(raw)}}, capabilities, target)
		if err != nil || len(rows) != want {
			t.Fatalf("rows for %s = %d, %v; want %d", raw, len(rows), err, want)
		}
	}
}
