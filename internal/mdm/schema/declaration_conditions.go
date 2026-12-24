package schema

import (
	"slices"
	"strings"
)

// declarationCondition is one presence rule Apple states in a key's description
// rather than in machine-readable metadata. parent is the generated path of the
// dictionary the rule reads; keys lists every key it names there. refuses
// returns the key a refusal names, or "" when the rule holds. It runs after the
// dictionary's own keys passed their type checks.
type declarationCondition struct {
	parent  string
	keys    []string
	refuses func(values map[string]any, target Target) string
}

func isPresent(values map[string]any, key string) bool {
	_, present := values[key]
	return present
}

// isSpecified reports whether a string key holds more than blanks. It serves the
// rules Apple words by the value a key gives rather than by the key's presence.
func isSpecified(values map[string]any, key string) bool {
	text, _ := values[key].(string)
	return strings.TrimSpace(text) != ""
}

// requiredWhen: key must be present when the sibling holds one of the values.
func requiredWhen(parent, key, sibling string, when ...any) declarationCondition {
	return declarationCondition{parent: parent, keys: []string{key, sibling}, refuses: func(values map[string]any, _ Target) string {
		if value, present := values[sibling]; present && slices.Contains(when, value) && !isPresent(values, key) {
			return key
		}
		return ""
	}}
}

// requiredWith: key must be present when the sibling is.
func requiredWith(parent, key, sibling string) declarationCondition {
	return declarationCondition{parent: parent, keys: []string{key, sibling}, refuses: func(values map[string]any, _ Target) string {
		if isPresent(values, sibling) && !isPresent(values, key) {
			return key
		}
		return ""
	}}
}

// requiredWithValue: key must be present when the sibling string is not blank.
func requiredWithValue(parent, key, sibling string) declarationCondition {
	return declarationCondition{parent: parent, keys: []string{key, sibling}, refuses: func(values map[string]any, _ Target) string {
		if isSpecified(values, sibling) && !isPresent(values, key) {
			return key
		}
		return ""
	}}
}

// blankWhen: key must be absent or blank when the sibling holds the value.
func blankWhen(parent, key, sibling string, when any) declarationCondition {
	return declarationCondition{parent: parent, keys: []string{key, sibling}, refuses: func(values map[string]any, _ Target) string {
		if values[sibling] == when && isSpecified(values, key) {
			return key
		}
		return ""
	}}
}

// allowedWhen: key may be present only when the sibling holds one of the values.
func allowedWhen(parent, key, sibling string, when ...any) declarationCondition {
	return declarationCondition{parent: parent, keys: []string{key, sibling}, refuses: func(values map[string]any, _ Target) string {
		if value, present := values[sibling]; isPresent(values, key) && (!present || !slices.Contains(when, value)) {
			return key
		}
		return ""
	}}
}

// atLeastOne: one or more of the keys must be present.
func atLeastOne(parent string, keys ...string) declarationCondition {
	return declarationCondition{parent: parent, keys: keys, refuses: func(values map[string]any, _ Target) string {
		for _, key := range keys {
			if isPresent(values, key) {
				return ""
			}
		}
		return keys[0]
	}}
}

// exactlyOneSpecified: one key must be present and non-blank. Name the
// second supplied key (or a blank one) so the operator knows what to fix.
func exactlyOneSpecified(parent string, keys ...string) declarationCondition {
	return declarationCondition{parent: parent, keys: keys, refuses: func(values map[string]any, _ Target) string {
		found := false
		for _, key := range keys {
			if !isPresent(values, key) {
				continue
			}
			if found || !isSpecified(values, key) {
				return key
			}
			found = true
		}
		if !found {
			return keys[0]
		}
		return ""
	}}
}

// notBoth: the two keys exclude each other.
func notBoth(parent, left, right string) declarationCondition {
	return declarationCondition{parent: parent, keys: []string{left, right}, refuses: func(values map[string]any, _ Target) string {
		if isPresent(values, left) && isPresent(values, right) {
			return right
		}
		return ""
	}}
}

// requiredFor: key must be present for a target the rule selects.
func requiredFor(parent, key string, selects func(Target) bool) declarationCondition {
	return declarationCondition{parent: parent, keys: []string{key}, refuses: func(values map[string]any, target Target) string {
		if selects(target) && !isPresent(values, key) {
			return key
		}
		return ""
	}}
}

func userEnrolment(target Target) bool { return target.Enrollment == "user" }

func proxyPort(parent string) declarationCondition {
	return requiredWithValue(parent, "Port", "HostName")
}

// extendedAuth: Apple requires credentials when EAP is enabled and says they
// imply EAP-MSCHAPv2, but also describes EAP-TLS by the identity alone. Only EAP
// with neither is refused.
func extendedAuth(parent string) declarationCondition {
	const refused = "ExtendedAuth.CredentialsAssetReference"
	return declarationCondition{parent: parent, keys: []string{refused, "ExtendedAuth.Enabled", "IdentityAssetReference"}, refuses: func(values map[string]any, _ Target) string {
		extended, _ := values["ExtendedAuth"].(map[string]any)
		if extended["Enabled"] == true && !isPresent(extended, "CredentialsAssetReference") && !isSpecified(values, "IdentityAssetReference") {
			return refused
		}
		return ""
	}}
}

const (
	bookmarkItem   = "ManagedBookmarks.BookmarkGroup.Bookmarks.bookmarks-item"
	alwaysOnIKEv2  = "TunnelConfigurations.TunnelConfigurationElement.IKEV2"
	configurations = "com.apple.configuration."
)

// declarationConditions holds only rules Apple's pinned text states without
// qualification, for keys in one dictionary. Where the text allows two readings
// the payload is admitted. Tests prove that every key named here is in the
// pinned schema and tie each rule to its sentence. Advice ("only use this",
// "the system ignores") and rules that depend on another declaration or on
// delivered data are not listed.
var declarationConditions = map[string][]declarationCondition{
	configurations + "safari.bookmarks": {
		atLeastOne(bookmarkItem, "URL", "Folder"),
		notBoth(bookmarkItem, "URL", "Folder"),
	},
	configurations + "safari.settings": {
		requiredWhen("NewTabStartPage", "HomepageURL", "PageType", "Home"),
		requiredWhen("NewTabStartPage", "ExtensionIdentifier", "PageType", "Extension"),
	},
	configurations + "legacy": {atLeastOne("", "ProfileURL", "ProfileAssetReference")},
	// Apple's managed app guide says the configuration must contain exactly
	// one source key. ManifestURL support is still checked on the target.
	// https://developer.apple.com/documentation/devicemanagement/installing-managing-updating-and-removing-apps
	configurations + "app.managed": {exactlyOneSpecified("", "BundleID", "AppStoreID", "ManifestURL", "AppComposedIdentifier")},
	configurations + "account.mail": {
		requiredWhen("IncomingServer", "AuthenticationCredentialsAssetReference", "AuthenticationMethod", mailMethods...),
		blankWhen("IncomingServer", "AuthenticationCredentialsAssetReference", "AuthenticationMethod", "None"),
		requiredWhen("OutgoingServer", "AuthenticationCredentialsAssetReference", "AuthenticationMethod", mailMethods...),
		blankWhen("OutgoingServer", "AuthenticationCredentialsAssetReference", "AuthenticationMethod", "None"),
	},
	configurations + "account.exchange": {{parent: "", keys: []string{"HostName", "OAuth"}, refuses: func(values map[string]any, _ Target) string {
		oauth, _ := values["OAuth"].(map[string]any)
		if oauth["Enabled"] == true && isSpecified(oauth, "SignInURL") && !isPresent(values, "HostName") {
			return "HostName"
		}
		return ""
	}}},
	configurations + "audio-accessory.settings": {
		{parent: "TemporaryPairing", keys: []string{"Configuration", "Disabled"}, refuses: func(values map[string]any, _ Target) string {
			if values["Disabled"] != true && !isPresent(values, "Configuration") {
				return "Configuration"
			}
			return ""
		}},
		requiredWhen("TemporaryPairing.Configuration.UnpairingTime", "Hour", "Policy", "Hour"),
	},
	configurations + "content-cache.settings": {
		requiredWhen("", "ManagementStatusCertificateReference", "ManagementSecurityConfig", "signedByCACert", "specificServerCert"),
		{parent: "", keys: []string{"AllowPersonalCaching", "AllowSharedCaching"}, refuses: func(values map[string]any, _ Target) string {
			if values["AllowPersonalCaching"] == false && values["AllowSharedCaching"] == false {
				return "AllowSharedCaching"
			}
			return ""
		}},
	},
	configurations + "network.dns-settings": {
		requiredWhen("DNSSettings", "ServerURL", "DNSProtocol", "HTTPS"),
		allowedWhen("DNSSettings", "ServerName", "DNSProtocol", "TLS"),
	},
	configurations + "network.dns-proxy": {requiredFor("", "DNSProxyUUID", userEnrolment)},
	configurations + "network.relay": {
		requiredFor("", "RelayUUID", userEnrolment),
		atLeastOne("Relays.Relay", "HTTP2RelayURL", "HTTP3RelayURL"),
	},
	configurations + "network.vpn.always-on": {
		requiredWhen(alwaysOnIKEv2+".Authentication", "CredentialsAssetReference", "Method", "SharedSecret"),
		requiredWhen(alwaysOnIKEv2+".Authentication", "IdentityAssetReference", "Method", "Certificate"),
		extendedAuth(alwaysOnIKEv2 + ".Authentication"),
		requiredWith(alwaysOnIKEv2+".PostQuantumKeyExchange", "PPKIdentifier", "PPK"),
		requiredWith(alwaysOnIKEv2+".PostQuantumKeyExchange", "PPK", "PPKIdentifier"),
	},
	configurations + "network.vpn.ikev2": {
		requiredWhen("Authentication", "CredentialsAssetReference", "Method", "SharedSecret"),
		requiredWhen("Authentication", "IdentityAssetReference", "Method", "Certificate"),
		extendedAuth("Authentication"),
		requiredWith("PostQuantumKeyExchange", "PPKIdentifier", "PPK"),
		requiredWith("PostQuantumKeyExchange", "PPK", "PPKIdentifier"),
		proxyPort("Proxies.Protocol.HTTP"),
		proxyPort("Proxies.Protocol.HTTPS"),
	},
	configurations + "network.vpn.ipsec": {
		requiredWhen("Authentication.XAuth", "CredentialsAssetReference", "Enabled", true),
		proxyPort("Proxies.Protocol.HTTP"),
		proxyPort("Proxies.Protocol.HTTPS"),
	},
	configurations + "network.vpn.vpn-plugin": {
		requiredWhen("Authentication", "CredentialsAssetReference", "Method", "Password"),
		requiredWhen("Authentication", "IdentityAssetReference", "Method", "Certificate"),
		proxyPort("Proxies.Protocol.HTTP"),
		proxyPort("Proxies.Protocol.HTTPS"),
	},
	configurations + "softwareupdate.settings": {notBoth("Beta", "RequireProgram", "OfferPrograms")},
	configurations + "webcontent-filter.plugin": {
		requiredFor("", "ContentFilterUUID", func(target Target) bool {
			return userEnrolment(target) || (target.SupervisionKnown && !target.Supervised)
		}),
		requiredWhen("Filter.Packets", "ProviderComposedIdentifier", "Enabled", true),
		requiredWhen("Filter.Sockets", "ProviderComposedIdentifier", "Enabled", true),
		requiredWhen("Filter.URLs", "Parameters", "Enabled", true),
	},
}

// mailMethods is every account.mail authentication method except None.
var mailMethods = []any{"Password", "CRAMMD5", "NTLM", "HTTPMD5"}
