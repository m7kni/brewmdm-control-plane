package baseline

// currentRevision is the revision Current serves.
const currentRevision = "2026.10.2"

var revisionBuilders = map[string]func() Manifest{
	"2026.10.1": manifest202610r1,
	"2026.10.2": manifest202610r2,
}

const (
	pppcPayloadType = "com.apple.TCC.configuration-profile-policy"
	estateOwner     = "estate-owner"
)

func bindTo(path, placeholder string) KeyIntent {
	return KeyIntent{Path: path, Placeholder: placeholder}
}

// withContainingApp names the installed application whose presence (and,
// with team-identity, signing team) is the row's installed-app prerequisite.
// It is distinct from any extension or provider identifier the payload carries.
func withContainingApp(row Row) Row {
	row.Requires = append(row.Requires, "<containing-app-bundle-id>")
	return row
}

func literalInt(path string, value int64) KeyIntent { return KeyIntent{Path: path, Int: &value} }

// device builds a delivering device-channel, system-scope row.
func device(template Template, family string, payload, editor, osFloor, evidence string, keys []KeyIntent, prerequisites ...string) Row {
	return Row{
		Key: string(template) + "/" + family, Family: family, Template: template,
		Disposition: DispositionSupported, Route: RouteProfile, PayloadType: payload,
		Channel: "device", Scope: "system", Enrollment: "device", OSFloor: osFloor,
		Editor: editor, Evidence: evidence, Keys: keys, Prerequisites: prerequisites,
	}
}

func absent(template Template, family, reason, review string) Row {
	return Row{
		Key: string(template) + "/" + family, Family: family, Template: template,
		Disposition: DispositionScopedException, Route: RouteNone, Evidence: "exclusion-record",
		Exception: &Exception{Owner: estateOwner, Reason: reason, Cohort: template, Review: review, Desired: DesiredAbsent},
	}
}

func unsupported(template Template, family, missing, reason string) Row {
	return Row{
		Key: string(template) + "/" + family, Family: family, Template: template,
		Disposition: DispositionUnsupported, Route: RouteNone, Evidence: "not-effective",
		Unsupported: &Unsupported{Missing: missing, Reason: reason},
	}
}

func both(build func(Template) Row) []Row {
	return []Row{build(TemplateLaptop), build(TemplateServer)}
}

// manifest202610r1 is the first portable baseline. Every assessed macOS
// configuration family in the private inventory has exactly one row per
// assessed template. No row carries a tenant value: identities, addresses,
// credentials and estate-chosen settings are placeholders bound per tenant.
func manifest202610r1() Manifest {
	var rows []Row
	add := func(r ...Row) { rows = append(rows, r...) }

	// Privacy permissions: laptop and server grant sets are bound separately.
	add(both(func(t Template) Row {
		return device(t, "privacy-permissions", pppcPayloadType, "pppc", "11.0", "tcc-behaviour-exercise",
			[]KeyIntent{{Path: "Services", Typed: TypedPPPCGrants}}, PrereqCodeIdentity)
	})...)
	add(both(func(t Template) Row {
		return withContainingApp(device(t, "system-extensions", "com.apple.system-extension-policy", "system-extensions", "11.0", "system-extension-state",
			[]KeyIntent{bindTo("AllowedTeamIdentifiers", "<team-id>"), bindTo("AllowedSystemExtensions", "<extension-bundle-id>")},
			PrereqInstalledApp, PrereqTeamIdentity))
	})...)
	add(both(func(t Template) Row {
		return device(t, "background-items", "com.apple.servicemanagement", "background-tasks", "13.0", "background-item-state",
			[]KeyIntent{bindTo("Rules", "<team-id>")}, PrereqTeamIdentity)
	})...)
	// Notifications are user-facing; an unattended server reports pending, never applied.
	add(both(func(t Template) Row {
		return device(t, "notifications", "com.apple.notificationsettings", "notifications", "11.0", "notification-readback",
			[]KeyIntent{bindTo("NotificationSettings", "<bundle-id>")}, PrereqUserSession)
	})...)
	add(both(func(t Template) Row {
		return unsupported(t, "managed-preferences", "documented-preference-schema", "third-party-preference-domains-need-schema-and-app-identity")
	})...)
	add(both(func(t Template) Row {
		return unsupported(t, "custom-app-payloads", "documented-payload-schema", "third-party-payload-types-need-schema-and-app-identity")
	})...)

	// Lock and power: laptop keeps its approved controls; the server positively
	// specifies no automatic lock and no sleep instead of deleting laptop rows.
	add(device(TemplateLaptop, "screen-lock", "com.apple.screensaver", "builder:profile/com.apple.screensaver", "11.0", "idle-lock-observation",
		[]KeyIntent{bindTo("askForPassword", "<tenant-value>"), bindTo("askForPasswordDelay", "<tenant-value>"), bindTo("idleTime", "<tenant-value>")}))
	add(device(TemplateServer, "screen-lock", "com.apple.screensaver", "builder:profile/com.apple.screensaver", "11.0", "bounded-idle-observation",
		[]KeyIntent{literalInt("idleTime", 0)}))
	power := device(TemplateServer, "power", "com.apple.MCX", "builder:profile/com.apple.MCX(EnergySaver)", "11.0", "bounded-idle-observation",
		[]KeyIntent{
			literalInt("com.apple.EnergySaver.desktop.ACPower.System Sleep Timer", 0),
			literalInt("com.apple.EnergySaver.desktop.ACPower.Display Sleep Timer", 0),
			literalInt("com.apple.EnergySaver.desktop.ACPower.Disk Sleep Timer", 0),
		})
	power.SchemaSelector = "com.apple.MCX(EnergySaver)"
	add(power)

	timeServer := device(TemplateServer, "time-server", "com.apple.MCX", "builder:profile/com.apple.MCX(TimeServer)", "11.0", "time-source-readback",
		[]KeyIntent{bindTo("timeServer", "<server-address>")})
	timeServer.SchemaSelector = "com.apple.MCX(TimeServer)"
	add(timeServer)

	add(device(TemplateLaptop, "disk-encryption", "com.apple.MCX.FileVault2", "filevault", "11.0", "encryption-status",
		[]KeyIntent{bindTo("Enable", "<tenant-value>"), bindTo("Defer", "<tenant-value>"), bindTo("UseRecoveryKey", "<tenant-value>")}))
	add(absent(TemplateServer, "disk-encryption", "server-encryption-owner-decision", "owner-encryption-decision"))
	add(both(func(t Template) Row {
		return device(t, "firewall", "com.apple.security.firewall", "firewall", "11.0", "firewall-state",
			[]KeyIntent{bindTo("EnableFirewall", "<tenant-value>"), bindTo("EnableStealthMode", "<tenant-value>")})
	})...)
	add(both(func(t Template) Row {
		return device(t, "gatekeeper", "com.apple.systempolicy.control", "gatekeeper", "11.0", "assessment-state",
			[]KeyIntent{bindTo("EnableAssessment", "<tenant-value>"), bindTo("AllowIdentifiedDevelopers", "<tenant-value>")})
	})...)
	add(both(func(t Template) Row {
		sso := device(t, "platform-sso", "com.apple.extensiblesso", "extensible-sso", "13.0", "sso-registration-state",
			[]KeyIntent{bindTo("ExtensionIdentifier", "<extension-bundle-id>"), bindTo("TeamIdentifier", "<team-id>"), bindTo("URLs", "<server-address>")},
			PrereqInstalledApp, PrereqTeamIdentity, PrereqUserSession)
		sso.SchemaSelector = "com.apple.extensiblesso"
		return withContainingApp(sso)
	})...)
	add(both(func(t Template) Row {
		return device(t, "associated-domains", "com.apple.associated-domains", "builder:profile/com.apple.associated-domains", "11.0", "associated-domain-readback",
			[]KeyIntent{bindTo("Configuration", "<private-domain>")})
	})...)

	// Software update: the server keeps a reduced posture (no user-facing
	// reminder, longer delay); rollout enforcement is its own workload.
	updates := func(t Template) Row {
		return Row{
			Key: string(t) + "/software-update", Family: "software-update", Template: t,
			Disposition: DispositionSupported, Route: RouteDeclaration, PayloadType: "com.apple.configuration.softwareupdate.settings",
			Channel: "device", Scope: "system", Enrollment: "supervised", OSFloor: "15.0", Supervised: true,
			Editor: "builder:declaration/softwareupdate.settings", Evidence: "declaration-status",
			Keys: []KeyIntent{bindTo("Notifications", "<tenant-value>"), bindTo("Deferrals", "<tenant-value>")},
		}
	}
	add(updates(TemplateLaptop))
	serverUpdates := updates(TemplateServer)
	serverUpdates.Disposition = DispositionScopedException
	serverUpdates.Exception = &Exception{Owner: estateOwner, Reason: "server-thinned-update-posture", Cohort: TemplateServer, Review: "server-role-change", Desired: DesiredReduced}
	add(serverUpdates)
	add(both(func(t Template) Row {
		return unsupported(t, "os-update-enforcement", "baseline-route:update-enforcement", "owned-by-update-enforcement-workload")
	})...)

	add(both(func(t Template) Row {
		return device(t, "vpn", "com.apple.vpn.managed", "builder:profile/com.apple.vpn.managed", "11.0", "vpn-configuration-readback",
			[]KeyIntent{bindTo("VPNType", "<tenant-value>"), bindTo("VPN.RemoteAddress", "<server-address>")})
	})...)
	add(both(func(t Template) Row {
		return device(t, "wifi", "com.apple.wifi.managed", "builder:profile/com.apple.wifi.managed", "11.0", "wifi-configuration-readback",
			[]KeyIntent{bindTo("SSID_STR", "<tenant-value>"), bindTo("Password", "<credential-ref>")})
	})...)
	add(both(func(t Template) Row {
		return withContainingApp(device(t, "web-content-filter", "com.apple.webcontent-filter", "builder:profile/com.apple.webcontent-filter", "11.0", "filter-state",
			[]KeyIntent{bindTo("FilterDataProviderBundleIdentifier", "<extension-bundle-id>"), bindTo("FilterDataProviderDesignatedRequirement", "<code-requirement>")},
			PrereqInstalledApp))
	})...)
	add(both(func(t Template) Row {
		return device(t, "certificate-enrolment", "com.apple.security.scep", "builder:profile/com.apple.security.scep", "11.0", "identity-readback",
			[]KeyIntent{bindTo("PayloadContent.URL", "<server-address>"), bindTo("PayloadContent.Challenge", "<credential-ref>")})
	})...)
	add(both(func(t Template) Row {
		return device(t, "trusted-certificates", "com.apple.security.root", "builder:profile/com.apple.security.root", "11.0", "trust-readback",
			[]KeyIntent{bindTo("PayloadContent", "<certificate-ref>")})
	})...)
	add(both(func(t Template) Row {
		return device(t, "external-intelligence", "com.apple.applicationaccess", "builder:profile/com.apple.applicationaccess", "15.2", "restriction-readback",
			[]KeyIntent{bindTo("allowExternalIntelligenceIntegrations", "<tenant-value>"), bindTo("allowExternalIntelligenceIntegrationsSignIn", "<tenant-value>")})
	})...)
	add(both(func(t Template) Row {
		return unsupported(t, "google-account", "platform-payload:unavailable-on-macos", "google-account-payload-is-ios-only")
	})...)
	add(both(func(t Template) Row {
		return unsupported(t, "recovery-lock", "baseline-route:sealed-command", "secret-bearing-command-not-a-baseline-payload")
	})...)
	add(both(func(t Template) Row {
		return unsupported(t, "mdm-options", "baseline-route:activation-lock-policy", "owned-by-activation-lock-policy")
	})...)

	// Rows this revision leaves out: the endpoint-security agent on every
	// template, and content caching on servers. A withdrawn profile is never proof of uninstall or decryption.
	add(absent(TemplateLaptop, "endpoint-security-agent", "endpoint-security-owner-exception", "endpoint-security-exception-review"))
	add(absent(TemplateServer, "endpoint-security-agent", "server-endpoint-security-removed", "endpoint-security-exception-review"))
	add(absent(TemplateServer, "content-caching", "server-content-caching-removed", "server-role-change"))

	add(both(func(t Template) Row {
		return unsupported(t, "app-deployment", "baseline-route:app-install", "owned-by-app-install-workload")
	})...)
	add(both(func(t Template) Row {
		return unsupported(t, "shell-scripts", "baseline-route:containment-coordinator", "remote-execution-is-not-a-baseline-payload")
	})...)
	add(both(func(t Template) Row {
		return unsupported(t, "custom-attributes", "baseline-route:inventory", "script-collected-attributes-are-not-a-baseline-payload")
	})...)
	add(both(func(t Template) Row {
		return unsupported(t, "compliance-policy", "compliance-evaluation", "compliance-is-not-a-configuration-payload")
	})...)
	add(both(func(t Template) Row {
		return unsupported(t, "enrolment-setup", "baseline-route:ade-profile", "owned-by-ade-enrolment-profile")
	})...)

	return Manifest{Format: ManifestFormat, Revision: "2026.10.1", Rows: rows}
}
