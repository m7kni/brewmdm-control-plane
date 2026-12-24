package schema

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func payloadTarget(os, scope string) Target {
	target := Target{OS: os, OSVersion: "27.2", Channel: "device", Enrollment: "supervised", Scope: scope, SupervisionKnown: true, Supervised: true}
	if scope == "user" {
		target.Channel = "user"
	}
	switch os {
	case "macOS":
		target.Platform, target.ModelFamily = "macos", "Mac"
	case "iOS":
		target.Platform, target.ModelFamily = "ios", "iPhone"
	}
	return target
}

func decodePayload(t *testing.T, raw string) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestValidateDeclarationPayload(t *testing.T) {
	mac, macUser, phone := payloadTarget("macOS", "system"), payloadTarget("macOS", "user"), payloadTarget("iOS", "system")
	userEnrolled := phone
	userEnrolled.Enrollment, userEnrolled.Supervised = "user", false
	bookmark := func(entry string) string {
		return `{"ManagedBookmarks":[{"GroupIdentifier":"com.example.links","Title":"Links","Bookmarks":[` + entry + `]}]}`
	}
	nested := func(entry string) string {
		return bookmark(`{"Title":"Level one","Folder":[{"Title":"Level two","Folder":[` + entry + `]}]}`)
	}
	ikev2 := func(authentication string) string {
		return `{"VisibleName":"VPN","HostName":"vpn.example.test","LocalIdentifier":"a","RemoteIdentifier":"b","Authentication":` + authentication + `}`
	}
	alwaysOn := func(authentication string) string {
		return `{"VisibleName":"VPN","TunnelConfigurations":[{"ProtocolType":"IKEv2","IKEV2":{"HostName":"vpn.example.test","LocalIdentifier":"a","RemoteIdentifier":"b","Authentication":` + authentication + `}}]}`
	}
	ipsec := func(authentication, more string) string {
		return `{"VisibleName":"VPN","HostName":"vpn.example.test","Authentication":` + authentication + more + `}`
	}
	const inner = "ManagedBookmarks.0.Bookmarks.0.Folder.0.Folder.0"
	for _, test := range []struct {
		name, kind, payload string
		target              Target
		reason, keyPath     string
	}{
		// Required keys.
		{"package without its manifest", "package", `{}`, mac, PayloadKeyRequired, "ManifestURL"},
		{"package with a blank manifest", "package", `{"ManifestURL":"  "}`, mac, PayloadKeyRequired, "ManifestURL"},
		{"package with only its required key", "package", `{"ManifestURL":"https://example.test/package.plist"}`, mac, "", ""},
		{"package with every key", "package", `{"ManifestURL":"https://example.test/package.plist","InstallBehavior":{"Install":"Required"},"UninstallBehavior":{"Remove":true}}`, mac, "", ""},
		{"a required key counts only where its dictionary is present", "passcode.settings", `{"MinimumLength":6}`, mac, "", ""},
		{"a present dictionary needs its required key", "passcode.settings", `{"CustomRegex":{}}`, mac, PayloadKeyRequired, "CustomRegex.Regex"},
		{"a required key in an array element", "softwareupdate.settings", `{"Beta":{"OfferPrograms":[{"Token":"a","Description":"b"},{"Token":"a"}]}}`, mac, PayloadKeyRequired, "Beta.OfferPrograms.1.Description"},
		{"a key Apple does not offer on the target is not required", "math.settings", `{"Calculator":{"InputModes":{"UnitConversion":true}}}`, phone, "", ""},
		{"the same key is required where Apple offers it", "math.settings", `{"Calculator":{"InputModes":{"UnitConversion":true}}}`, macUser, PayloadKeyRequired, "Calculator.InputModes.RPN"},
		// Wire types.
		{"number for a string", "package", `{"ManifestURL":7}`, mac, PayloadValueType, "ManifestURL"},
		{"null for a string", "package", `{"ManifestURL":null}`, mac, PayloadValueType, "ManifestURL"},
		{"string for a boolean", "package", `{"ManifestURL":"https://example.test/p","UninstallBehavior":{"Remove":"true"}}`, mac, PayloadValueType, "UninstallBehavior.Remove"},
		{"array for a dictionary", "package", `{"ManifestURL":"https://example.test/p","InstallBehavior":[]}`, mac, PayloadValueType, "InstallBehavior"},
		{"dictionary for an array", "security.passkey.attestation", `{"AttestationIdentityAssetReference":"com.example.identity","RelyingParties":{}}`, macUser, PayloadValueType, "RelyingParties"},
		{"fraction for an integer", "passcode.settings", `{"MinimumLength":6.5}`, mac, PayloadValueType, "MinimumLength"},
		{"undecodable data", "network.vpn.ikev2", `{"VisibleName":"VPN","HostName":"vpn.example.test","LocalIdentifier":"a","RemoteIdentifier":"b","Authentication":{"Method":"None"},"PostQuantumKeyExchange":{"PPK":"not base64","PPKIdentifier":"a"}}`, mac, PayloadValueRefused, "PostQuantumKeyExchange.PPK"},
		// Choices and bounds.
		{"beta enrolment accepts the release enum", "softwareupdate.settings", `{"Beta":{"ProgramEnrollment":"Allowed"}}`, phone, "", ""},
		{"beta enrolment refuses a mis-cased enum", "softwareupdate.settings", `{"Beta":{"ProgramEnrollment":"allowed"}}`, phone, PayloadValueRefused, "Beta.ProgramEnrollment"},
		{"value outside the choices", "package", `{"ManifestURL":"https://example.test/p","InstallBehavior":{"Install":"Sometimes"}}`, mac, PayloadValueRefused, "InstallBehavior.Install"},
		{"value below the minimum", "softwareupdate.settings", `{"Deferrals":{"MajorPeriodInDays":0}}`, mac, PayloadValueRefused, "Deferrals.MajorPeriodInDays"},
		{"value above the maximum", "softwareupdate.settings", `{"Deferrals":{"MajorPeriodInDays":91}}`, mac, PayloadValueRefused, "Deferrals.MajorPeriodInDays"},
		{"values at both bounds", "softwareupdate.settings", `{"Deferrals":{"MajorPeriodInDays":90,"MinorPeriodInDays":1}}`, mac, "", ""},
		// Open dictionaries and nested keys the schema does not describe.
		{"an arbitrary dictionary takes any name", "webcontent-filter.plugin", `{"VisibleName":"Filter","PluginBundleID":"com.example.filter","VendorConfig":{"any":{"depth":[1,true]}}}`, mac, "", ""},
		{"an undescribed nested key stays open", "package", `{"ManifestURL":"https://example.test/p","InstallBehavior":{"Later":true}}`, mac, "", ""},
		{"an undescribed nested key in a closed type", "safari.bookmarks", bookmark(`{"Title":"A","URL":"https://example.test","Colour":"red"}`), phone, PayloadKeyUnknown, "ManagedBookmarks.0.Bookmarks.0.Colour"},
		// Recursion.
		{"multi-level folders", "safari.bookmarks", bookmark(`{"Title":"Top","URL":"https://example.test"},{"Title":"One","Folder":[{"Title":"A","URL":"https://a.example.test"},{"Title":"Two","Folder":[{"Title":"B","URL":"https://b.example.test"},{"Title":"Three","Folder":[{"Title":"C","URL":"https://c.example.test"}]}]}]}`), phone, "", ""},
		{"an empty folder", "safari.bookmarks", nested(`{"Title":"Empty","Folder":[]}`), phone, "", ""},
		{"nested number title", "safari.bookmarks", nested(`{"Title":7,"URL":"https://example.test"}`), phone, PayloadValueType, inner + ".Title"},
		{"nested boolean URL", "safari.bookmarks", nested(`{"Title":"A","URL":true}`), phone, PayloadValueType, inner + ".URL"},
		{"nested entry without a title", "safari.bookmarks", nested(`{"URL":"https://example.test"}`), phone, PayloadKeyRequired, inner + ".Title"},
		{"nested unknown key", "safari.bookmarks", nested(`{"Title":"A","URL":"https://example.test","Colour":"red"}`), phone, PayloadKeyUnknown, inner + ".Colour"},
		{"nested entry that is not a dictionary", "safari.bookmarks", nested(`"https://example.test"`), phone, PayloadValueType, inner},
		{"nested folder that is not an array", "safari.bookmarks", nested(`{"Title":"A","Folder":{}}`), phone, PayloadValueType, inner + ".Folder"},
		{"nested URL and folder", "safari.bookmarks", nested(`{"Title":"A","URL":"https://example.test","Folder":[]}`), phone, PayloadCondition, inner + ".Folder"},
		{"nested neither URL nor folder", "safari.bookmarks", nested(`{"Title":"A"}`), phone, PayloadCondition, inner + ".URL"},
		{"top-level neither URL nor folder", "safari.bookmarks", bookmark(`{"Title":"A"}`), phone, PayloadCondition, "ManagedBookmarks.0.Bookmarks.0.URL"},
		// Presence conditions.
		{"home page without its URL", "safari.settings", `{"NewTabStartPage":{"PageType":"Home"}}`, macUser, PayloadCondition, "NewTabStartPage.HomepageURL"},
		{"start page needs no URL", "safari.settings", `{"NewTabStartPage":{"PageType":"Start"}}`, macUser, "", ""},
		{"both beta programme keys", "softwareupdate.settings", `{"Beta":{"RequireProgram":{"Token":"a","Description":"b"},"OfferPrograms":[]}}`, mac, PayloadCondition, "Beta.OfferPrograms"},
		{"app without any identifier", "app.managed", `{"InstallBehavior":{"Install":"Required"}}`, phone, PayloadCondition, "BundleID"},
		{"relay without a URL", "network.relay", `{"VisibleName":"Relay","Relays":[{}]}`, mac, PayloadCondition, "Relays.0.HTTP2RelayURL"},
		{"relay on User Enrollment needs its UUID", "network.relay", `{"VisibleName":"Relay","Relays":[{"HTTP2RelayURL":"https://relay.example.test"}]}`, userEnrolled, PayloadCondition, "RelayUUID"},
		{"relay elsewhere does not", "network.relay", `{"VisibleName":"Relay","Relays":[{"HTTP2RelayURL":"https://relay.example.test"}]}`, phone, "", ""},
		{"DNS over TLS server name with HTTPS", "network.dns-settings", `{"VisibleName":"DNS","DNSSettings":{"DNSProtocol":"HTTPS","ServerURL":"https://dns.example.test","ServerName":"dns.example.test"}}`, mac, PayloadCondition, "DNSSettings.ServerName"},
		{"mail password method without credentials", "account.mail", `{"IncomingServer":{"ServerType":"IMAP","HostName":"a.example.test","AuthenticationMethod":"Password"},"OutgoingServer":{"HostName":"b.example.test","AuthenticationMethod":"None"}}`, macUser, PayloadCondition, "IncomingServer.AuthenticationCredentialsAssetReference"},
		{"pairing enabled without its configuration", "audio-accessory.settings", `{"TemporaryPairing":{"Disabled":false}}`, phone, PayloadCondition, "TemporaryPairing.Configuration"},
		{"pairing disabled without it", "audio-accessory.settings", `{"TemporaryPairing":{"Disabled":true}}`, phone, "", ""},
		// Presence rules read no wider than Apple's sentence.
		{"mail without authentication and a blank reference on both servers", "account.mail", `{"IncomingServer":{"ServerType":"IMAP","HostName":"a.example.test","AuthenticationMethod":"None","AuthenticationCredentialsAssetReference":""},"OutgoingServer":{"HostName":"b.example.test","AuthenticationMethod":"None","AuthenticationCredentialsAssetReference":" "}}`, macUser, "", ""},
		{"incoming mail without authentication but with a reference", "account.mail", `{"IncomingServer":{"ServerType":"IMAP","HostName":"a.example.test","AuthenticationMethod":"None","AuthenticationCredentialsAssetReference":"com.example.credential"},"OutgoingServer":{"HostName":"b.example.test","AuthenticationMethod":"None"}}`, macUser, PayloadCondition, "IncomingServer.AuthenticationCredentialsAssetReference"},
		{"outgoing mail without authentication but with a reference", "account.mail", `{"IncomingServer":{"ServerType":"IMAP","HostName":"a.example.test","AuthenticationMethod":"None"},"OutgoingServer":{"HostName":"b.example.test","AuthenticationMethod":"None","AuthenticationCredentialsAssetReference":"com.example.credential"}}`, macUser, PayloadCondition, "OutgoingServer.AuthenticationCredentialsAssetReference"},
		{"outgoing mail password method without credentials", "account.mail", `{"IncomingServer":{"ServerType":"IMAP","HostName":"a.example.test","AuthenticationMethod":"None"},"OutgoingServer":{"HostName":"b.example.test","AuthenticationMethod":"Password"}}`, macUser, PayloadCondition, "OutgoingServer.AuthenticationCredentialsAssetReference"},
		{"OAuth with a blank sign-in URL keeps autodiscovery", "account.exchange", `{"EnabledProtocolTypes":["EAS"],"OAuth":{"Enabled":true,"SignInURL":""}}`, macUser, "", ""},
		{"OAuth off ignores its sign-in URL", "account.exchange", `{"EnabledProtocolTypes":["EAS"],"OAuth":{"Enabled":false,"SignInURL":"https://login.example.test"}}`, macUser, "", ""},
		{"OAuth with a sign-in URL and no host", "account.exchange", `{"EnabledProtocolTypes":["EAS"],"OAuth":{"Enabled":true,"SignInURL":"https://login.example.test"}}`, macUser, PayloadCondition, "HostName"},
		{"IKEv2 EAP-TLS with an identity", "network.vpn.ikev2", ikev2(`{"Method":"None","IdentityAssetReference":"com.example.identity","ExtendedAuth":{"Enabled":true}}`), mac, "", ""},
		{"IKEv2 EAP with credentials", "network.vpn.ikev2", ikev2(`{"Method":"None","ExtendedAuth":{"Enabled":true,"CredentialsAssetReference":"com.example.credential"}}`), mac, "", ""},
		{"IKEv2 EAP with neither", "network.vpn.ikev2", ikev2(`{"Method":"None","IdentityAssetReference":"","ExtendedAuth":{"Enabled":true}}`), mac, PayloadCondition, "Authentication.ExtendedAuth.CredentialsAssetReference"},
		{"IKEv2 EAP off with neither", "network.vpn.ikev2", ikev2(`{"Method":"None","ExtendedAuth":{"Enabled":false}}`), mac, "", ""},
		{"always-on EAP-TLS with an identity", "network.vpn.always-on", alwaysOn(`{"Method":"Certificate","IdentityAssetReference":"com.example.identity","ExtendedAuth":{"Enabled":true}}`), phone, "", ""},
		{"always-on EAP with neither", "network.vpn.always-on", alwaysOn(`{"Method":"None","ExtendedAuth":{"Enabled":true}}`), phone, PayloadCondition, "TunnelConfigurations.0.IKEV2.Authentication.ExtendedAuth.CredentialsAssetReference"},
		{"IPSec credentials beside the certificate method", "network.vpn.ipsec", ipsec(`{"Method":"Certificate","IdentityAssetReference":"com.example.identity","CredentialsAssetReference":"com.example.credential"}`, ""), mac, "", ""},
		{"IPSec identity beside the shared secret method", "network.vpn.ipsec", ipsec(`{"Method":"SharedSecret","IdentityAssetReference":"com.example.identity"}`, ""), mac, "", ""},
		{"IPSec extended authentication without credentials", "network.vpn.ipsec", ipsec(`{"Method":"SharedSecret","XAuth":{"Enabled":true}}`, ""), mac, PayloadCondition, "Authentication.XAuth.CredentialsAssetReference"},
		{"proxy with a blank host", "network.vpn.ipsec", ipsec(`{"Method":"SharedSecret"}`, `,"Proxies":{"Protocol":{"HTTP":{"HostName":""},"HTTPS":{"HostName":" "}}}`), mac, "", ""},
		{"proxy with a host and no port", "network.vpn.ipsec", ipsec(`{"Method":"SharedSecret"}`, `,"Proxies":{"Protocol":{"HTTPS":{"HostName":"proxy.example.test"}}}`), mac, PayloadCondition, "Proxies.Protocol.HTTPS.Port"},
	} {
		t.Run(test.name, func(t *testing.T) {
			kind := "com.apple.configuration." + test.kind
			if err := Validate(FamilyDeclaration, kind, test.target); err != nil {
				t.Fatalf("the target does not admit the type: %v", err)
			}
			err := ValidateDeclarationPayload(kind, decodePayload(t, test.payload), test.target)
			if test.reason == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var refused *PayloadError
			if !errors.As(err, &refused) || refused.Reason != test.reason || refused.KeyPath != test.keyPath {
				t.Fatalf("error = %v, want %s at %s", err, test.reason, test.keyPath)
			}
		})
	}
}

// A server-derived key is excused before it is derived, and only that key.
func TestValidateDeclarationPayloadExcusesServerKeys(t *testing.T) {
	const kind = "com.apple.asset.data"
	target := payloadTarget("macOS", "system")
	if err := ValidateDeclarationPayload(kind, map[string]any{}, target, "Reference"); err != nil {
		t.Fatalf("underived asset refused: %v", err)
	}
	if err := ValidateDeclarationPayload(kind, map[string]any{}, target); err == nil {
		t.Fatal("an asset without its Reference was admitted")
	}
	if err := ValidateDeclarationPayload(kind, map[string]any{"Reference": map[string]any{}}, target, "Reference"); err == nil {
		t.Fatal("a present Reference skipped its own required keys")
	}
}

// Every one of Apple's own published examples must pass on every target whose
// schema admits its type and keys: a rule that refuses one is wrong.
func TestAppleDeclarationExamplesAreAdmitted(t *testing.T) {
	raw, err := os.ReadFile("testdata/apple_declaration_examples_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Revision string
		Notice   string
		Examples []struct {
			Source, Type string
			Payload      json.RawMessage
		}
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.Revision != AppleDeviceManagementRevision {
		t.Fatalf("examples are from %s, the schema is pinned at %s", corpus.Revision, AppleDeviceManagementRevision)
	}
	for _, version := range []string{"27.2", "27.3"} {
		checked := 0
		for _, example := range corpus.Examples {
			payload := decodePayload(t, string(example.Payload))
			for _, target := range []Target{payloadTarget("macOS", "system"), payloadTarget("macOS", "user"), payloadTarget("iOS", "system")} {
				target.OSVersion = version
				if Validate(FamilyDeclaration, example.Type, target) != nil {
					continue
				}
				err := ValidateDeclarationPayload(example.Type, payload, target)
				var refused *PayloadError
				if errors.As(err, &refused) {
					t.Errorf("%s on %s %s: %v", example.Source, target.OS, target.Scope, err)
					continue
				}
				if err != nil {
					continue // Apple does not offer one of the example's keys there.
				}
				checked++
				if err := ValidateProductivityRawNumbers(example.Type, example.Payload); err != nil {
					t.Errorf("%s numbers: %v", example.Source, err)
				}
			}
		}
		if len(corpus.Examples) < 95 || checked < 90 {
			t.Fatalf("%s checked %d targets over %d examples", version, checked, len(corpus.Examples))
		}
	}
}

// A rule naming a type, dictionary or key the pinned schema lost would never be
// applied, or would be applied to nothing.
func TestDeclarationConditionsNamePinnedKeys(t *testing.T) {
	shapes, err := loadDeclarationShapes()
	if err != nil {
		t.Fatal(err)
	}
	for kind, conditions := range declarationConditions {
		shape, found := shapes[kind]
		if !found {
			t.Errorf("%s is not a pinned declaration type", kind)
			continue
		}
		for _, condition := range conditions {
			if condition.parent != "" && shape.fields[condition.parent].ValueType != "dictionary" {
				t.Errorf("%s %s is not a pinned dictionary", kind, condition.parent)
			}
			for _, key := range condition.keys {
				if _, found := shape.fields[joinKeyPath(condition.parent, key)]; !found {
					t.Errorf("%s %s has no pinned key %s", kind, condition.parent, key)
				}
			}
		}
	}
	shape := shapes["com.apple.configuration.account.mail"]
	for _, path := range []string{"IncomingServer.AuthenticationMethod", "OutgoingServer.AuthenticationMethod"} {
		methods := []string{"None"}
		for _, method := range mailMethods {
			methods = append(methods, method.(string))
		}
		pinned := slices.Clone(shape.fields[path].Range)
		slices.Sort(methods)
		slices.Sort(pinned)
		if !slices.Equal(methods, pinned) {
			t.Errorf("%s choices = %v, the rule covers %v", path, pinned, methods)
		}
	}
}

// Every rule rests on a sentence of the pinned text, listed in rule order. A rule
// added without its sentence, or a sentence Apple rewords, fails here and has to
// be read again.
func TestDeclarationConditionsQuotePinnedText(t *testing.T) {
	type quote struct{ path, sentence string }
	quotes := map[string][][]quote{
		"safari.bookmarks": {
			{{"ManagedBookmarks.BookmarkGroup.Bookmarks", "Either a `URL` or `Folder` key must be present in each item."}},
			{{"ManagedBookmarks.BookmarkGroup.Bookmarks.bookmarks-item.URL", "Only one of `URL` or `Folder` must be present."}, {"ManagedBookmarks.BookmarkGroup.Bookmarks.bookmarks-item.Folder", "Only one of `URL` or `Folder` must be present."}},
		},
		"safari.settings": {
			{{"NewTabStartPage.HomepageURL", "Required when setting `PageType` to `Home`."}},
			{{"NewTabStartPage.ExtensionIdentifier", "Required when setting `PageType` to `Extension`."}},
		},
		"legacy": {
			{{"ProfileURL", "One of `ProfileURL` or `ProfileAssetReference` needs to be present."}, {"ProfileAssetReference", "One of `ProfileURL` or `ProfileAssetReference` needs to be present."}},
		},
		"app.managed": {
			{{"AppStoreID", "Only one of `AppStoreID`, `BundleID`, `ManifestURL`, or `AppComposedIdentifier` needs to be present."}, {"AppComposedIdentifier", "In macOS, only one of `AppStoreID`, `BundleID`, or `AppComposedIdentifier` needs to be present."}},
		},
		"account.mail": {
			{{"IncomingServer.AuthenticationCredentialsAssetReference", "Otherwise, the declaration must contain this field."}},
			{{"IncomingServer.AuthenticationCredentialsAssetReference", "If the `AuthenticationMethod` is `None`, this field must be blank."}},
			{{"OutgoingServer.AuthenticationCredentialsAssetReference", "Otherwise, the declaration must contain this field."}},
			{{"OutgoingServer.AuthenticationCredentialsAssetReference", "If the `AuthenticationMethod` is `None`, this field must be blank."}},
		},
		"account.exchange": {
			{{"OAuth.SignInURL", "The system ignores this value unless `Enabled` is `true`. The system doesn't use autodiscovery when a declaration contains this URL, so the declaration must also contain a `HostName`."}},
		},
		"audio-accessory.settings": {
			{{"TemporaryPairing.Configuration", "Required if `Disabled` isn't present or is `false`."}},
			{{"TemporaryPairing.Configuration.UnpairingTime.Hour", "Required when setting the `Policy` key to `Hour`."}},
		},
		"content-cache.settings": {
			{{"ManagementStatusCertificateReference", "Required when `ManagementSecurityConfig` is set to `signedByCACert` or `specificServerCert`."}},
			{{"AllowSharedCaching", "At least one of the `AllowPersonalCaching` or `AllowSharedCaching` keys need to be `true`."}},
		},
		"network.dns-settings": {
			{{"DNSSettings.ServerURL", "Required if `DNSProtocol` is `HTTPS`."}},
			{{"DNSSettings.ServerName", "This key must be present only if the DNSProtocol is `TLS`."}},
		},
		"network.dns-proxy": {
			{{"DNSProxyUUID", "This key is required for user enrollment."}},
		},
		"network.relay": {
			{{"RelayUUID", "This key is required for user enrollment."}},
			{{"Relays.Relay.HTTP2RelayURL", "Each relay needs to include either `HTTP2RelayURL` or `HTTP3RelayURL`, or it can include both."}},
		},
		"network.vpn.always-on": {
			{{"TunnelConfigurations.TunnelConfigurationElement.IKEV2.Authentication.CredentialsAssetReference", "Required when `Authentication.Method` is set to `SharedSecret`."}},
			{{"TunnelConfigurations.TunnelConfigurationElement.IKEV2.Authentication.IdentityAssetReference", "Required when `Authentication.Method` is set to `Certificate`."}},
			{{"TunnelConfigurations.TunnelConfigurationElement.IKEV2.Authentication.ExtendedAuth.CredentialsAssetReference", "Required when `Enabled` is set to `true`. Implies the use of EAP-MSCHAPv2."}, {"TunnelConfigurations.TunnelConfigurationElement.IKEV2.Authentication.IdentityAssetReference", "If extended authentication (EAP) is used, the system sends this certificate out for EAP-TLS authentication."}},
			{{"TunnelConfigurations.TunnelConfigurationElement.IKEV2.PostQuantumKeyExchange.PPK", "If this key is present `PPKIdentifier` must also be present."}},
			{{"TunnelConfigurations.TunnelConfigurationElement.IKEV2.PostQuantumKeyExchange.PPKIdentifier", "If this key is present `PPK` must also be present."}},
		},
		"network.vpn.ikev2": {
			{{"Authentication.CredentialsAssetReference", "Required when `Authentication.Method` is set to `SharedSecret`."}},
			{{"Authentication.IdentityAssetReference", "Required when `Authentication.Method` is set to `Certificate`."}},
			{{"Authentication.ExtendedAuth.CredentialsAssetReference", "Required when `Enabled` is set to `true`. Implies the use of EAP-MSCHAPv2."}, {"Authentication.IdentityAssetReference", "If extended authentication (EAP) is used, the system sends this certificate out for EAP-TLS authentication."}},
			{{"PostQuantumKeyExchange.PPK", "If this key is present `PPKIdentifier` must also be present."}},
			{{"PostQuantumKeyExchange.PPKIdentifier", "If this key is present `PPK` must also be present."}},
			{{"Proxies.Protocol.HTTP.Port", "This field is required if `HostName` is specified."}},
			{{"Proxies.Protocol.HTTPS.Port", "This field is required if `HostName` is specified."}},
		},
		"network.vpn.ipsec": {
			{{"Authentication.XAuth.CredentialsAssetReference", "Required when `Enabled` key is set to `true`."}},
			{{"Proxies.Protocol.HTTP.Port", "This field is required if `HostName` is specified."}},
			{{"Proxies.Protocol.HTTPS.Port", "This field is required if `HostName` is specified."}},
		},
		"network.vpn.vpn-plugin": {
			{{"Authentication.CredentialsAssetReference", "Required when `Authentication.Method` is set to `Password`."}},
			{{"Authentication.IdentityAssetReference", "Required when `Authentication.Method` is set to `Certificate`."}},
			{{"Proxies.Protocol.HTTP.Port", "This field is required if `HostName` is specified."}},
			{{"Proxies.Protocol.HTTPS.Port", "This field is required if `HostName` is specified."}},
		},
		"softwareupdate.settings": {
			{{"Beta.OfferPrograms", "This key must not be present if the `RequireProgram` key is present."}, {"Beta.RequireProgram", "The `OfferPrograms` key must not be present if this key is present."}},
		},
		"webcontent-filter.plugin": {
			{{"ContentFilterUUID", "This key must be present for unsupervised devices and user enrollment."}},
			{{"Filter.Packets.ProviderComposedIdentifier", "Required when Enabled is true."}},
			{{"Filter.Sockets.ProviderComposedIdentifier", "Required when Enabled is true."}},
			{{"Filter.URLs.Parameters", "Required when `Enabled` is `true`."}},
		},
	}
	shapes, err := loadDeclarationShapes()
	if err != nil {
		t.Fatal(err)
	}
	for kind := range declarationConditions {
		if _, found := quotes[strings.TrimPrefix(kind, configurations)]; !found {
			t.Errorf("%s has rules without their sentences", kind)
		}
	}
	for kind, rules := range quotes {
		conditions := declarationConditions[configurations+kind]
		if len(rules) != len(conditions) {
			t.Errorf("%s has %d rules and %d sentences", kind, len(conditions), len(rules))
			continue
		}
		for position, sentences := range rules {
			condition := conditions[position]
			named := []string{}
			for _, key := range condition.keys {
				named = append(named, joinKeyPath(condition.parent, key))
			}
			for _, quoted := range sentences {
				covered := slices.ContainsFunc(named, func(path string) bool {
					return quoted.path == path || strings.HasPrefix(quoted.path, path+".") || strings.HasPrefix(path, quoted.path+".")
				})
				if !covered {
					t.Errorf("%s rule %d does not read %s", kind, position, quoted.path)
				}
				if !strings.Contains(shapes[configurations+kind].fields[quoted.path].Help, quoted.sentence) {
					t.Errorf("%s: the pinned text of %s does not say %q", kind, quoted.path, quoted.sentence)
				}
			}
		}
	}
}

// The catalogue marks each recursive value with the ancestor it repeats, so a
// form and a validator describe it at every depth.
func TestBuilderRecursiveFieldsAreMarked(t *testing.T) {
	index, err := loadBuilderIndex()
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, entry := range index.document.Types {
		for _, field := range entry.Fields {
			if field.RecursesTo != "" {
				got = append(got, entry.Schema+" "+field.Path+" > "+field.RecursesTo)
			}
		}
	}
	const bookmarks = "ManagedBookmarks.BookmarkGroup.Bookmarks.bookmarks-item"
	if want := "safari.bookmarks " + bookmarks + ".Folder.folder-item > " + bookmarks; !slices.Contains(got, want) {
		t.Fatalf("recursive fields = %s, want %s", strings.Join(got, "; "), want)
	}
	// A childless dictionary of a declaration would be unchecked: none may exist
	// unless it is recursive.
	shapes, err := loadDeclarationShapes()
	if err != nil {
		t.Fatal(err)
	}
	for kind, shape := range shapes {
		for path, field := range shape.fields {
			if (field.ValueType == "dictionary" || field.ValueType == "array") && len(shape.below(path)) == 0 {
				t.Errorf("%s %s has no described content", kind, path)
			}
		}
	}
}
