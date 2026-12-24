package baseline

import "slices"

// customPreference builds a delivering device-channel row for a third-party
// payload with no generated type. The payload type is the <third-party-domain>
// placeholder and the whole dictionary is one bound JSON object, so neither the
// domain nor any key name of the vendor is committed.
func customPreference(template Template, family, evidence string) Row {
	return Row{
		Key: string(template) + "/" + family, Family: family, Template: template,
		Disposition: DispositionSupported, Route: RouteProfile, PayloadType: "<third-party-domain>",
		Channel: "device", Scope: "system", Enrollment: "device", OSFloor: "11.0",
		Editor: EditorCustomPreference, Evidence: evidence,
		Keys: []KeyIntent{bindTo(CustomPreferenceKey, "<tenant-value>")},
	}
}

// manifest202610r2 supersedes 2026.10.1 for the endpoint-security families.
// On the laptop template the agent's preferences and onboarding payload are
// authorable custom-preference rows. The server template leaves the agent out,
// with the same review trigger as the other server-role exclusions. Every other
// row is 2026.10.1's, unchanged.
func manifest202610r2() Manifest {
	previous := manifest202610r1()
	rows := slices.DeleteFunc(slices.Clone(previous.Rows), func(row Row) bool { return row.Family == "endpoint-security-agent" })
	rows = append(rows,
		customPreference(TemplateLaptop, "endpoint-security-preferences", "managed-preference-readback"),
		customPreference(TemplateLaptop, "endpoint-security-onboarding", "onboarding-state-readback"),
		absent(TemplateServer, "endpoint-security-preferences", "server-endpoint-security-removed", "server-role-change"),
		absent(TemplateServer, "endpoint-security-onboarding", "server-endpoint-security-removed", "server-role-change"),
	)
	return Manifest{Format: ManifestFormat, Revision: "2026.10.2", Rows: rows}
}
