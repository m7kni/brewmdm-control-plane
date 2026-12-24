package baseline

import (
	"io/fs"
	"os"
	"strings"
	"testing"
)

func TestCurrentRevisionMatchesItsRegisteredDigest(t *testing.T) {
	m := current(t)
	digest, err := m.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if pinned, _ := publishedDigest(m.Revision); digest != pinned {
		t.Fatalf("digest %s is not the registered digest", digest)
	}
	// Row order is not part of the content.
	reversed := m
	reversed.Rows = append([]Row(nil), m.Rows...)
	for i, j := 0, len(reversed.Rows)-1; i < j; i, j = i+1, j-1 {
		reversed.Rows[i], reversed.Rows[j] = reversed.Rows[j], reversed.Rows[i]
	}
	if again, _ := reversed.Digest(); again != digest {
		t.Fatal("digest depends on row order")
	}
}

func TestPublishedRevisionRefusesChangedContent(t *testing.T) {
	original := revisionBuilders[currentRevision]
	t.Cleanup(func() { revisionBuilders[currentRevision] = original })
	revisionBuilders[currentRevision] = func() Manifest {
		m := original()
		for i := range m.Rows {
			if m.Rows[i].Key == "server/screen-lock" {
				m.Rows[i].Keys = []KeyIntent{literalInt("idleTime", 600)}
			}
		}
		return m
	}
	if _, err := Current(); err == nil || !strings.Contains(err.Error(), "changed without a new revision") {
		t.Fatalf("Current() error = %v, want immutable-revision refusal", err)
	}
}

func TestManifestCarriesNoTenantValues(t *testing.T) {
	for _, path := range []string{"manifest_v1.go", "manifest_v2.go", "testdata/assessed_macos_families.v1.json"} {
		raw, err := fs.ReadFile(os.DirFS("."), path)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"http://", "https://", "/Users/", "identifier \"", "<plist", "PRIVATE KEY"} {
			if strings.Contains(string(raw), forbidden) {
				t.Errorf("%s contains %q", path, forbidden)
			}
		}
	}
	for _, row := range current(t).Rows {
		for _, key := range row.Keys {
			if key.Placeholder == "" && key.Typed == "" && key.Int == nil && key.Bool == nil {
				t.Errorf("%s key %s has no placeholder or literal", row.Key, key.Path)
			}
		}
	}
}

func TestManifestValidatorRefusesIllegalRows(t *testing.T) {
	base := func() Row {
		return device(TemplateLaptop, "firewall", "com.apple.security.firewall", "firewall", "11.0", "firewall-state",
			[]KeyIntent{bindTo("EnableFirewall", "<tenant-value>")})
	}
	cases := []struct {
		name   string
		mutate func(*Row)
		want   string
	}{
		{"user-channel-only payload laundered onto the device channel", func(r *Row) {
			r.PayloadType, r.Editor, r.Keys = "com.apple.screensaver.user", "builder:profile/com.apple.screensaver.user", []KeyIntent{bindTo("idleTime", "<tenant-value>")}
		}, "unavailable on the device channel"},
		{"device-channel-only payload on the user channel", func(r *Row) { r.Channel, r.Scope = "user", "user" }, "unavailable on the user channel"},
		{"unknown key path", func(r *Row) { r.Keys = []KeyIntent{bindTo("NotAFirewallKey", "<tenant-value>")} }, "unknown"},
		{"OS floor below the payload's introduction", func(r *Row) {
			r.PayloadType, r.Editor, r.Keys = "com.apple.applicationaccess", "builder:profile/com.apple.applicationaccess", []KeyIntent{bindTo("allowExternalIntelligenceIntegrations", "<tenant-value>")}
		}, "requires macOS 15.2"},
		{"raw-only editor cannot be supported", func(r *Row) { r.Editor = "raw-only" }, "generated editor or builder"},
		{"editor for another payload", func(r *Row) { r.Editor = "gatekeeper" }, "does not author"},
		{"unknown placeholder", func(r *Row) { r.Keys = []KeyIntent{bindTo("EnableFirewall", "<owner-secret>")} }, "unknown placeholder"},
		{"key with placeholder and literal", func(r *Row) {
			one := int64(1)
			r.Keys = []KeyIntent{{Path: "EnableFirewall", Placeholder: "<tenant-value>", Int: &one}}
		}, "exactly one placeholder or literal"},
		{"unsupported row that delivers", func(r *Row) {
			r.Disposition, r.Unsupported = DispositionUnsupported, &Unsupported{Missing: "x-capability", Reason: "x-reason"}
		}, "must never deliver"},
		{"exception without owner", func(r *Row) {
			r.Disposition, r.Route, r.PayloadType, r.Editor, r.Keys = DispositionScopedException, RouteNone, "", "", nil
			r.Exception = &Exception{Reason: "x-reason", Cohort: TemplateLaptop, Review: "x-review", Desired: DesiredAbsent}
		}, "owner, reason and review"},
		{"desired absence that emits a payload", func(r *Row) {
			r.Disposition = DispositionScopedException
			r.Exception = &Exception{Owner: estateOwner, Reason: "x-reason", Cohort: TemplateLaptop, Review: "x-review", Desired: DesiredAbsent}
		}, "desired absence must emit no payload"},
		{"exception for another cohort", func(r *Row) {
			r.Disposition = DispositionScopedException
			r.Exception = &Exception{Owner: estateOwner, Reason: "x-reason", Cohort: TemplateServer, Review: "x-review", Desired: DesiredReduced}
		}, "cohort must be the row template"},
		{"privacy row without code identity", func(r *Row) {
			r.Family, r.Key, r.PayloadType, r.Editor, r.Keys = "privacy-permissions", "laptop/privacy-permissions", pppcPayloadType, "pppc", []KeyIntent{bindTo("Services", "<code-requirement>")}
		}, "code-identity"},
		{"installed-app prerequisite without a containing-app binding", func(r *Row) { r.Prerequisites = []string{PrereqInstalledApp} }, "<containing-app-bundle-id>"},
		{"containing-app binding without the prerequisite", func(r *Row) { r.Requires = []string{"<containing-app-bundle-id>"} }, "<containing-app-bundle-id>"},
		{"privacy Services bound to a free-form placeholder", func(r *Row) {
			r.Family, r.Key, r.PayloadType, r.Editor, r.Prerequisites = "privacy-permissions", "laptop/privacy-permissions", pppcPayloadType, "pppc", []string{PrereqCodeIdentity}
			r.Keys = []KeyIntent{bindTo("Services", "<code-requirement>")}
		}, "typed PPPC grants"},
		{"typed key outside privacy Services", func(r *Row) { r.Keys = []KeyIntent{{Path: "EnableFirewall", Typed: TypedPPPCGrants}} }, "only the privacy Services grant set"},
		{"key not matching template and family", func(r *Row) { r.Key = "server/firewall" }, "<template>/<family>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row := base()
			if problems := ValidateManifest(Manifest{Format: ManifestFormat, Revision: "2026.10.9", Rows: []Row{row}}); len(problems) != 0 {
				t.Fatalf("base row invalid: %v", problems)
			}
			tc.mutate(&row)
			problems := ValidateManifest(Manifest{Format: ManifestFormat, Revision: "2026.10.9", Rows: []Row{row}})
			for _, problem := range problems {
				if strings.Contains(problem.Reason, tc.want) {
					return
				}
			}
			t.Fatalf("problems %v do not mention %q", problems, tc.want)
		})
	}
}

func TestServerPostureIsPositiveAndExclusionsExplicit(t *testing.T) {
	m := current(t)
	lock, _ := m.Row("server/screen-lock")
	power, _ := m.Row("server/power")
	if lock.Disposition != DispositionSupported || len(lock.Keys) != 1 || lock.Keys[0].Path != "idleTime" || lock.Keys[0].Int == nil || *lock.Keys[0].Int != 0 {
		t.Fatalf("server lock row does not positively disable automatic lock: %+v", lock)
	}
	sleepers := 0
	for _, key := range power.Keys {
		if strings.HasSuffix(key.Path, "Sleep Timer") && key.Int != nil && *key.Int == 0 {
			sleepers++
		}
	}
	if power.Disposition != DispositionSupported || sleepers != 3 {
		t.Fatalf("server power row does not positively disable system, display and disk sleep: %+v", power)
	}
	if laptopLock, _ := m.Row("laptop/screen-lock"); laptopLock.Disposition != DispositionSupported || len(laptopLock.Keys) != 3 {
		t.Fatalf("laptop lock controls not retained: %+v", laptopLock)
	}
	for key, reason := range map[string]string{
		"server/endpoint-security-preferences": "server-endpoint-security-removed",
		"server/endpoint-security-onboarding":  "server-endpoint-security-removed",
		"server/disk-encryption":               "server-encryption-owner-decision",
		"server/content-caching":               "server-content-caching-removed",
	} {
		row, ok := m.Row(key)
		if !ok || row.Disposition != DispositionScopedException || row.Exception.Reason != reason || row.Exception.Desired != DesiredAbsent || row.Delivers() {
			t.Errorf("%s is not an explicit owned exclusion: %+v", key, row)
		}
	}
	if updates, _ := m.Row("server/software-update"); updates.Exception == nil || updates.Exception.Desired != DesiredReduced || !updates.Delivers() {
		t.Errorf("server software update is not an explicit reduced exception: %+v", updates)
	}
}

func TestPublishedRevisionsLockIsAppendOnly(t *testing.T) {
	revisions, err := parsePublishedRevisions(publishedRevisionsLock)
	if err != nil || len(revisions) == 0 {
		t.Fatalf("lock = %v, %v", revisions, err)
	}
	if last := revisions[len(revisions)-1]; last.Revision != currentRevision {
		t.Fatalf("current revision %s is not the newest pinned revision %s", currentRevision, last.Revision)
	}
	for _, published := range revisions {
		if _, ok := revisionBuilders[published.Revision]; !ok {
			t.Errorf("pinned revision %s has no builder: a published revision is never removed", published.Revision)
		}
		if _, err := Published(published.Revision); err != nil {
			t.Errorf("Published(%s) = %v", published.Revision, err)
		}
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	for name, lock := range map[string]string{
		"duplicate":     "2026.10.1 " + digest + "\n2026.10.1 " + digest + "\n",
		"out of order":  "2026.11.1 " + digest + "\n2026.10.2 " + digest + "\n",
		"malformed":     "2026.10.1 md5:abc\n",
		"numeric order": "2026.10.10 " + digest + "\n2026.10.9 " + digest + "\n",
	} {
		if _, err := parsePublishedRevisions(lock); err == nil {
			t.Errorf("%s lock accepted", name)
		}
	}
}
