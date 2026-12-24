package benchmark

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/plist"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// publishedModerate is the reviewed identity of the shipped 800-53r5 moderate
// release. It was computed outside Go, from an independent projection of the
// pinned files. A published release never changes: a new review has a new
// identity.
const publishedModerate = "sha256:83e6fb71e3c6fa4347df0e91e26e4c8496528ab6504fd9b0b8e468fc9771dc63"

func publishedRelease(t *testing.T) Release {
	t.Helper()
	releases, refused := Published()
	if len(refused) != 0 || len(releases) != len(publishedNames) {
		t.Fatalf("Published = %d releases, refused %+v", len(releases), refused)
	}
	return releases[0]
}

// A release that no longer holds is refused on its own, with the one code that
// says why, and the others are still offered.
func TestADriftedReleaseIsRefusedWithItsCodeAlone(t *testing.T) {
	good := publishedNames[0]
	read := func(suffix string) []byte {
		t.Helper()
		raw, err := publishedFiles.ReadFile("published/" + good + suffix)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	replaced := func(raw []byte, old, replacement string) []byte {
		t.Helper()
		changed := bytes.Replace(raw, []byte(old), []byte(replacement), 1)
		if bytes.Equal(changed, raw) {
			t.Fatalf("the release does not hold %s", old)
		}
		return changed
	}
	candidate, review := read(".candidate.json"), read(".review.json")
	for name, test := range map[string]struct {
		candidate, review []byte
		code              string
	}{
		"Apple schema":   {candidate, replaced(review, schema.AppleDeviceManagementRevision, strings.Repeat("c", 40)), RefusedConsumerDrift},
		"posture policy": {candidate, replaced(review, "\"policyVersion\": 3", "\"policyVersion\": 2"), RefusedPostureBinding},
		"a rule's blob":  {replaced(candidate, "\"blob\": \"91f16624", "\"blob\": \"00000000"), review, RefusedRuleChanged},
		"the review":     {candidate, review[:len(review)/2], RefusedReviewInvalid},
		"a missing file": {candidate, nil, RefusedReleaseUnreadable},
	} {
		t.Run(name, func(t *testing.T) {
			files := fstest.MapFS{
				"published/" + good + ".candidate.json": {Data: candidate},
				"published/" + good + ".review.json":    {Data: review},
				"published/drifted.candidate.json":      {Data: test.candidate},
			}
			if test.review != nil {
				files["published/drifted.review.json"] = &fstest.MapFile{Data: test.review}
			}
			releases, refused := loadReleases(files, []string{"drifted", good})
			if len(refused) != 1 || refused[0] != (RefusedRelease{Name: "drifted", Code: test.code}) {
				t.Fatalf("refused = %+v, want %s", refused, test.code)
			}
			if len(releases) != 1 || releases[0].Revision.ID() != publishedModerate {
				t.Fatalf("the other release is not offered: %d", len(releases))
			}
		})
	}
}

func TestPublishedModerateReleaseIsTheReviewedRevision(t *testing.T) {
	release := publishedRelease(t)
	revision := release.Revision
	if revision.ID() != publishedModerate || release.Title != "SP 800-53 Rev. 5 Moderate for macOS 27" {
		t.Fatalf("release = %q %s", release.Title, revision.ID())
	}
	if revision.Scope() != (Scope{Kind: ScopeProfile, Name: "800-53r5_moderate_macos_27.0"}) || revision.Source() != PinnedSource || revision.Attribution() != Attribution {
		t.Fatalf("scope %+v, source %+v", revision.Scope(), revision.Source())
	}
	summary := summarise(release.Title, revision)
	if summary.Counts != (Counts{Enforceable: 1, CheckOnly: 1, Unsupported: 229}) {
		t.Fatalf("counts = %+v", summary.Counts)
	}
	mapped, missing := map[string]string{}, map[string]string{}
	for _, rule := range revision.Rules() {
		if rule.Disposition == Unsupported {
			if rule.Missing == nil || rule.Posture != nil || rule.Configuration != nil || rule.Reason != ReasonNoEquivalentEvidence {
				t.Fatalf("unsupported rule %s = %+v", rule.ID, rule)
			}
			missing[rule.ID] = *rule.Missing
			continue
		}
		mapped[rule.ID] = string(rule.Disposition) + " " + rule.Posture.RuleID + " " + rule.Posture.Fact
	}
	want := map[string]string{
		"system_settings_firewall_enable": "enforceable firewall firewall-enabled",
		"os_sip_enable":                   "check-only system-integrity-protection system-integrity-protection-enabled",
	}
	if len(mapped) != len(want) {
		t.Fatalf("mapped rules = %v", mapped)
	}
	for id, outcome := range want {
		if mapped[id] != outcome {
			t.Errorf("%s = %q, want %q", id, mapped[id], outcome)
		}
	}
	// Upstream requires that a user cannot turn FileVault off as well as that it
	// is on. Only the second is collected, so the rule has no check at all.
	if missing["system_settings_filevault_enforce"] != "filevault-disable-prevention" {
		t.Errorf("FileVault evidence = %q", missing["system_settings_filevault_enforce"])
	}
}

// The whole-profile scope is declared by the baseline's own name and no other,
// and membership stays exact: one rule fewer on either side refuses it all.
func TestPublishedProfileScopeIsTheWholeBaseline(t *testing.T) {
	rawCandidate, err := publishedFiles.ReadFile("published/" + publishedNames[0] + ".candidate.json")
	if err != nil {
		t.Fatal(err)
	}
	rawReview, err := publishedFiles.ReadFile("published/" + publishedNames[0] + ".review.json")
	if err != nil {
		t.Fatal(err)
	}
	load := func() (Candidate, Review) {
		candidate, err := DecodeCandidate(rawCandidate)
		if err != nil {
			t.Fatal(err)
		}
		_, review, err := decodeReview(rawReview)
		if err != nil {
			t.Fatal(err)
		}
		return candidate, review
	}
	for name, test := range map[string]struct {
		change func(*Candidate, *Review)
		code   string
	}{
		"another name":          {func(_ *Candidate, r *Review) { r.Scope.Name = "800-53r5_low_macos_27.0" }, RefusedScopeUnsupported},
		"declared a subset":     {func(_ *Candidate, r *Review) { r.Scope.Kind = ScopeSubset }, RefusedScopeUnsupported},
		"a rule not reviewed":   {func(_ *Candidate, r *Review) { r.Rules = r.Rules[1:] }, RefusedRuleUnowned},
		"a rule not in profile": {func(c *Candidate, _ *Review) { c.Baseline.Rules, c.Rules = c.Baseline.Rules[1:], c.Rules[1:] }, RefusedRuleMissing},
		"a changed rule file":   {func(c *Candidate, _ *Review) { c.Rules[7].Blob = strings.Repeat("0", 40) }, RefusedRuleChanged},
		"a changed reason":      {func(_ *Candidate, r *Review) { r.Rules[0].Missing = "another-reason" }, RefusedRevisionMismatch},
	} {
		candidate, review := load()
		test.change(&candidate, &review)
		if _, err := Import(candidate, review); refusalCode(t, err) != test.code {
			t.Errorf("%s: %v, want %s", name, err, test.code)
		}
	}
	for name, raw := range map[string][]byte{
		"an unknown field": bytes.Replace(rawReview, []byte(`"title":`), []byte(`"note": "x", "title":`), 1),
		"trailing bytes":   append(bytes.Clone(rawReview), '{'),
		"a duplicate key":  bytes.Replace(rawReview, []byte(`"title":`), []byte(`"title": "x", "title":`), 1),
	} {
		if _, _, err := decodeReview(raw); refusalCode(t, err) != RefusedReviewInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStoredReadsBackExactlyTheImportedBytes(t *testing.T) {
	revision := publishedRelease(t).Revision
	stored, err := Stored(revision.ID(), revision.Canonical())
	if err != nil || stored.ID() != revision.ID() || !bytes.Equal(stored.Canonical(), revision.Canonical()) || len(stored.Rules()) != len(revision.Rules()) {
		t.Fatalf("Stored = %v", err)
	}
	if _, err := Stored(revision.ID(), append(revision.Canonical(), ' ')); refusalCode(t, err) != RefusedRevisionMismatch {
		t.Fatalf("other bytes under the identity: %v", err)
	}
	rehashed := func(raw []byte) error {
		digest := sha256.Sum256(raw)
		_, err := Stored("sha256:"+hex.EncodeToString(digest[:]), raw)
		return err
	}
	for name, raw := range map[string][]byte{
		"not canonical":    append(revision.Canonical(), '\n'),
		"an unknown field": bytes.Replace(revision.Canonical(), []byte(`{"format"`), []byte(`{"extra":1,"format"`), 1),
		"another format":   bytes.Replace(revision.Canonical(), []byte(Format), []byte("brewmdm.other.v1"), 1),
	} {
		if err := rehashed(raw); refusalCode(t, err) != RefusedCandidateEncoding {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The rendered profile holds exactly the enforceable intents, is the same bytes
// each time, and is one the layer authoring validator takes.
func TestProfileRendersExactlyTheEnforceableIntents(t *testing.T) {
	release := publishedRelease(t)
	raw, err := release.Revision.Profile(release.Title)
	if err != nil {
		t.Fatal(err)
	}
	again, err := release.Revision.Profile(release.Title)
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatalf("rendering is not deterministic: %v", err)
	}
	var profile struct {
		PayloadIdentifier  string
		PayloadScope       string
		PayloadDescription string
		PayloadUUID        string
		PayloadContent     []map[string]any
	}
	if err := plist.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	if profile.PayloadIdentifier != "com.brewmdm.benchmark.800-53r5-moderate-macos-27-0" || profile.PayloadScope != "System" || len(profile.PayloadContent) != 1 {
		t.Fatalf("profile = %+v", profile)
	}
	if profile.PayloadDescription != "Reviewed for macOS 27." {
		t.Fatalf("description = %q", profile.PayloadDescription)
	}
	settings := map[string]any{}
	for key, value := range profile.PayloadContent[0] {
		if !strings.HasPrefix(key, "Payload") {
			settings[key] = value
		}
	}
	if profile.PayloadContent[0]["PayloadType"] != "com.apple.security.firewall" || len(settings) != 1 || settings["EnableFirewall"] != true {
		t.Fatalf("settings = %v", settings)
	}
	validator, err := profiles.NewValidator(validationProfileBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validator.ValidateForLayer(raw); err != nil {
		t.Fatalf("layer authoring refuses the profile: %v", err)
	}
	other := fixtureRevision(t)
	otherRaw, err := other.Profile(release.Title)
	if err != nil || bytes.Equal(raw, otherRaw) {
		t.Fatalf("another revision rendered the same profile UUIDs: %v", err)
	}
	elsewhere := release.Revision
	elsewhere.document.Baseline.Version = "28.0"
	if raw, err := elsewhere.Profile(release.Title); err == nil {
		t.Fatalf("an intent for another macOS version was rendered: %s", raw)
	}
	checks := release.Revision
	checks.rules = nil
	for _, rule := range release.Revision.Rules() {
		if rule.Configuration == nil {
			checks.rules = append(checks.rules, rule)
		}
	}
	if _, err := checks.Profile(release.Title); !errors.Is(err, ErrNoConfiguration) {
		t.Fatalf("a revision with no enforceable rule: %v", err)
	}
}

func TestNewServiceRefusesAnIncompleteCatalogue(t *testing.T) {
	limits, err := adminapi.BenchmarkSourceLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewService(nil, nil, nil, nil, limits, 1); err == nil {
		t.Fatal("a service with no dependencies was built")
	}
	if _, err := NewService(&pgxpool.Pool{}, unusedChecks{}, []Release{{Title: "Not imported"}}, nil, limits, 1); err == nil {
		t.Fatal("a release no import made was taken")
	}
}

type unusedChecks struct{ Checks }

// A server whose every release was refused still has the service: the imported
// revisions are read through it.
func TestNewServiceTakesNoReleaseAndNamesTheRefusedOnes(t *testing.T) {
	limits, err := adminapi.BenchmarkSourceLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	drifted := RefusedRelease{Name: publishedNames[0], Code: RefusedConsumerDrift}
	service, err := NewService(&pgxpool.Pool{}, unusedChecks{}, nil, []RefusedRelease{drifted}, limits, 1)
	if err != nil || !slices.Equal(service.Refused(), []RefusedRelease{drifted}) {
		t.Fatalf("NewService = %+v, %v", service, err)
	}
	limits.CanonicalBytes = 1
	service, err = NewService(&pgxpool.Pool{}, unusedChecks{}, []Release{publishedRelease(t)}, nil, limits, 1)
	if err != nil || len(service.releases) != 0 || !slices.Equal(service.Refused(), []RefusedRelease{{Name: "800-53r5_moderate_macos_27.0", Code: RefusedReleaseOversized}}) {
		t.Fatalf("an oversized release = %+v, %v", service, err)
	}
}
