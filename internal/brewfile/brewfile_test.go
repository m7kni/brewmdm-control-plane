package brewfile

import (
	"errors"
	"reflect"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestParseRenderRoundTripsByteForByte(t *testing.T) {
	source := "# tools\n\nbrew \"zebra\"\n# retain order\ncask \"visual-studio-code\"\ntap \"example/tools\"\nbrew \"alpha\"\n"
	document, err := Parse(source)
	if err != nil {
		t.Fatal(err)
	}
	if document.Render() != source {
		t.Fatalf("Render() = %q", document.Render())
	}
	if len(document.Entries) != 4 || document.Entries[0].Value != "zebra" || document.Entries[3].Value != "alpha" {
		t.Fatalf("entries=%#v", document.Entries)
	}
}
func TestParseRejectsUnsupportedDirectiveWithReason(t *testing.T) {
	_, err := Parse("mas \"Store App\"\n")
	if !errors.Is(err, ErrUnsupportedDirective) || err.Error() != "line 1: brewfile directive is not supported: mas entries are not managed by BrewMDM" {
		t.Fatalf("error=%v", err)
	}
}
func TestCompileIntoAdditiveAndExplicitAuthoritative(t *testing.T) {
	document, _ := Parse("brew \"zebra\"\ncask \"visual-studio-code\"\n")
	terms, packages, taps := []string{}, []protocol.EffectivePolicyBundleV2PackageReference{}, []string{}
	current := protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{"homebrew/core/alpha"}, Prohibited: []string{}}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}, ForbiddenLicences: &terms, ForbiddenPackages: &packages, AllowedTaps: &taps}
	additive, err := document.CompileInto(current, false)
	if err != nil || len(additive.Formulae.Required) != 2 || additive.Formulae.Admission != protocol.EffectivePolicyAdmissionV2Open {
		t.Fatalf("additive=%#v err=%v", additive, err)
	}
	authoritative, err := document.CompileInto(current, true)
	if err != nil || authoritative.Formulae.Admission != protocol.EffectivePolicyAdmissionV2Allowlist || len(authoritative.Formulae.Allowed) != 2 {
		t.Fatalf("authoritative=%#v err=%v", authoritative, err)
	}
}

// Homebrew reads example/homebrew-tools as example/tools. Policy gets that name
// once; the Brewfile, and a Git-owned one, keeps the name it was written with.
func TestCompileIntoNamesPackagesAsHomebrewReportsThem(t *testing.T) {
	document, err := Parse("tap \"example/homebrew-tools\"\ntap \"example/tools\"\nbrew \"example/homebrew-tools/widget\"\nbrew \"example/tools/widget\"\ncask \"homebrew/homebrew-cask/firefox\"\n")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := document.CompileInto(emptyPayload(), true)
	if err != nil {
		t.Fatal(err)
	}
	formulae, casks, taps := []string{"example/tools/widget"}, []string{"homebrew/cask/firefox"}, []string{"example/tools"}
	if !reflect.DeepEqual(payload.Formulae.Required, formulae) || !reflect.DeepEqual(payload.Formulae.Allowed, formulae) ||
		!reflect.DeepEqual(payload.Casks.Required, casks) || !reflect.DeepEqual(*payload.AllowedTaps, taps) {
		t.Errorf("compiled policy = %+v with taps %v, want %v, %v and %v", payload, *payload.AllowedTaps, formulae, casks, taps)
	}
	for _, names := range [][2]Entry{
		{{Kind: KindTap, Value: "example/homebrew-tools"}, {Kind: KindTap, Value: "example/tools"}},
		{{Kind: KindBrew, Value: "example/homebrew-tools/widget"}, {Kind: KindBrew, Value: "example/tools/widget"}},
	} {
		if entryIdentity(names[0]) != entryIdentity(names[1]) {
			t.Errorf("%s and %s are tracked as two declarations", names[0].Value, names[1].Value)
		}
	}
	entries := []StructuredEntry{{Kind: KindBrew, Value: "example/homebrew-tools/widget"}}
	if kept, err := CanonicalizeStructured(entries, false); err != nil || !reflect.DeepEqual(kept.Entries, entries) {
		t.Errorf("structured entries = %v, %v, want them as written", kept.Entries, err)
	}
}

func TestParseReadsTheRemoteEachTapLineNames(t *testing.T) {
	source := "tap \"example/tools\", \"https://git.example/example/tools.git\"\n" +
		"tap 'example/extras', 'https://git.example/example/extras.git', trusted: true\n" +
		"tap \"example/bare\"\n" +
		"tap \"example/flagged\", trusted: true\n" +
		"tap \"example/unflagged\", trusted: false # reviewed\n" +
		"tap \"example/keyed\", remote: \"https://git.example/example/keyed.git\"\n" +
		"tap \"example/percent-q\", %q(https://git.example/example/tools.git)\n" +
		"tap \"example/percent\", %(https://git.example/example/tools.git)\n" +
		"tap \"example/environment\", ENV.fetch(:TAP_REMOTE)\n" +
		"tap \"example/late\", trusted: true, remote: %(https://git.example/example/tools.git)\n" +
		"tap \"example/computed\", trusted: MANAGED\n" +
		"brew \"example/tools/widget\"\n" +
		"cask \"example-app\"\n"
	document, err := Parse(source)
	if err != nil {
		t.Fatal(err)
	}
	type tapLine struct {
		name, remote string
		unread       bool
	}
	want := []tapLine{
		{name: "example/tools", remote: "https://git.example/example/tools.git"},
		{name: "example/extras", remote: "https://git.example/example/extras.git"},
		{name: "example/bare"},
		{name: "example/flagged"},
		{name: "example/unflagged"},
		// These may name another remote, so no other remote may stand in.
		{name: "example/keyed", unread: true},
		{name: "example/percent-q", unread: true},
		{name: "example/percent", unread: true},
		{name: "example/environment", unread: true},
		{name: "example/late", unread: true},
		{name: "example/computed", unread: true},
	}
	got := []tapLine{}
	for _, entry := range document.Entries {
		if entry.Kind == KindTap {
			got = append(got, tapLine{name: entry.Value, remote: entry.Remote, unread: entry.UnreadOptions})
		}
	}
	if !reflect.DeepEqual(got, want) || document.UnreadStatements {
		t.Fatalf("tap lines = %#v, unread statements %t, want %#v", got, document.UnreadStatements, want)
	}
}

func TestParseReportsWhatAnotherStatementOnTheLineMayHold(t *testing.T) {
	for line, unread := range map[string]bool{
		`tap "example/tools", trusted: true; tap "example/extras", "https://git.example/example/extras.git"`: true,
		`brew "wget", link: true; tap "example/tools", "https://git.example/example/tools.git"`:              true,
		`brew "wget", link: true and tap "example/tools"`:                                                    true,
		`tap "example/tools', trusted: true`:                                                                 true,
		`tap "example/tools", "https://git.example/example/tools.git', trusted: "true"`:                      true,
		`brew "wget", postinstall: "echo \"one; tap two\""`:                                                  false,
		`brew "example/tap/wget", args: ["with-tap"]`:                                                        false,
		`tap "example/tools", trusted: true # don't add; tap elsewhere`:                                      false,
	} {
		document, err := Parse(line + "\n")
		if err != nil || document.UnreadStatements != unread || len(document.Entries) != 1 {
			t.Errorf("Parse(%s) = %+v, %v, want unread statements %t", line, document, err, unread)
			continue
		}
		if entry := document.Entries[0]; entry.Kind == KindTap && entry.UnreadOptions != unread {
			t.Errorf("Parse(%s) entry = %+v, want unread %t", line, entry, unread)
		}
	}
}
