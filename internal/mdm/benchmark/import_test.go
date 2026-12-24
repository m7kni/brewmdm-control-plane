package benchmark

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// The independently reviewed identities of the two fixture revisions: the
// SHA-256 of the hand-written goldens in testdata, computed outside Go.
const (
	reviewedRevision1 = "sha256:634d3dd2dc15819396bf918f22a295406675219c309acb8aac592a4e561cd1bb"
	reviewedRevision2 = "sha256:4af5d08319bdc67c4d17327e3559dc02397fc993e1a7e0db6f93e92852eee062"
)

const (
	firewallRule   = "system_settings_firewall_enable"
	sipRule        = "os_sip_enable"
	gatekeeperRule = "system_settings_gatekeeper_identified_developers_allowed"
)

func yes() *bool { value := true; return &value }

func firewallIntent() *Configuration {
	return &Configuration{
		Family: "profile", Schema: "com.apple.security.firewall", PayloadType: "com.apple.security.firewall",
		Keys:   []Setting{{Path: "EnableFirewall", Boolean: yes()}},
		Target: Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"},
	}
}

// reviewV1 is the BrewMDM review of the three anchors the design names. It
// is fixture data, not a shipped mapping.
func reviewV1() Review {
	return Review{
		Scope:         Scope{Kind: ScopeSubset, Name: "fixture-anchors"},
		AppleRevision: "4247d8083a5d86f9e10df303ba5f60d7e5f48f3c",
		Revision:      reviewedRevision1,
		Rules: []ReviewedRule{
			{
				ID: firewallRule, Path: "src/mscp/data/rules/system_settings/system_settings_firewall_enable.yaml",
				Blob: "91f166240f38239759f941c25871a38d97d42e0e", Check: true, Disposition: Enforceable,
				Configuration: firewallIntent(),
				Posture:       &PostureBinding{PolicyID: "macos", PolicyVersion: 3, RuleID: "firewall", Fact: "firewall-enabled"},
			},
			{
				ID: sipRule, Path: "src/mscp/data/rules/os/os_sip_enable.yaml",
				Blob: "a784b7403ef1b57c8e5020553a06025c5c900576", Check: true, Disposition: CheckOnly,
				Posture: &PostureBinding{PolicyID: "macos", PolicyVersion: 3, RuleID: "system-integrity-protection", Fact: "system-integrity-protection-enabled"},
			},
			{
				ID: gatekeeperRule, Path: "src/mscp/data/rules/system_settings/system_settings_gatekeeper_identified_developers_allowed.yaml",
				Blob: "964092044f3ca5d2c851d9052c60958cd7b79c76", Check: true, Disposition: Unsupported,
				Missing: "gatekeeper-allowed-app-source-tier",
			},
		},
	}
}

// reviewV2 is a separately reviewed next revision: it changes one reason.
func reviewV2() Review {
	review := reviewV1()
	review.Revision = reviewedRevision2
	review.Rules[2].Missing = "gatekeeper-allowed-app-source-tier-not-collected"
	return review
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := fs.ReadFile(os.DirFS("testdata"), name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fixtureCandidate(t *testing.T) Candidate {
	t.Helper()
	candidate, err := DecodeCandidate(readFixture(t, "anchors.candidate.json"))
	if err != nil {
		t.Fatalf("the fixture candidate is refused: %v", err)
	}
	return candidate
}

func fixtureRevision(t *testing.T) Revision {
	t.Helper()
	revision, err := Import(fixtureCandidate(t), reviewV1())
	if err != nil {
		t.Fatalf("Import = %v", err)
	}
	return revision
}

func refusalCode(t *testing.T, err error) string {
	t.Helper()
	var refusal *Refusal
	if !errors.Is(err, ErrRefused) || !errors.As(err, &refusal) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	return refusal.Code
}

// The pinned golden is the hand-written canonical projection; its SHA-256 is
// the reviewed identity. The same inputs twice, and the projected records in
// another order, give exactly those bytes.
func TestImportProjectsTheAnchorsToTheReviewedGolden(t *testing.T) {
	golden := readFixture(t, "anchors-1.golden.json")
	digest := sha256.Sum256(golden)
	if "sha256:"+hex.EncodeToString(digest[:]) != reviewedRevision1 {
		t.Fatal("the golden file no longer hashes to the reviewed identity")
	}
	first := fixtureRevision(t)
	if !bytes.Equal(first.Canonical(), golden) || first.ID() != reviewedRevision1 {
		t.Fatalf("canonical bytes or identity differ from the reviewed golden:\n%s\n%s", first.Canonical(), first.ID())
	}

	reordered := fixtureCandidate(t)
	reordered.Rules[0], reordered.Rules[2] = reordered.Rules[2], reordered.Rules[0]
	reordered.Baseline.Rules = []string{gatekeeperRule, firewallRule, sipRule}
	review := reviewV1()
	review.Rules[0], review.Rules[1] = review.Rules[1], review.Rules[0]
	again, err := Import(reordered, review)
	if err != nil || !bytes.Equal(again.Canonical(), golden) || again.ID() != first.ID() {
		t.Fatalf("reordered input changed the revision: %v", err)
	}

	byID := map[string]RevisionRule{}
	for _, rule := range first.Rules() {
		byID[rule.ID] = rule
	}
	firewall := byID[firewallRule]
	if firewall.Disposition != Enforceable || firewall.Reason != ReasonValidatedSettingAndEvidence || firewall.Configuration == nil || firewall.Posture == nil || firewall.Posture.RuleID != "firewall" {
		t.Fatalf("firewall = %+v, want an enforceable intent checked by macos/firewall", firewall)
	}
	sip := byID[sipRule]
	if sip.Disposition != CheckOnly || sip.Reason != ReasonNoSupportedSetting || sip.Configuration != nil || sip.Posture == nil || sip.Posture.RuleID != "system-integrity-protection" {
		t.Fatalf("sip = %+v, want check-only with no configuration", sip)
	}
	gatekeeper := byID[gatekeeperRule]
	if gatekeeper.Disposition != Unsupported || gatekeeper.Reason != ReasonNoEquivalentEvidence || gatekeeper.Configuration != nil || gatekeeper.Posture != nil || gatekeeper.Missing == nil || *gatekeeper.Missing != "gatekeeper-allowed-app-source-tier" {
		t.Fatalf("gatekeeper = %+v, want unsupported with neither output", gatekeeper)
	}
}

// Every drift refuses the whole candidate against the old pin, even when the
// rule IDs are unchanged.
func TestImportRefusesAnyDriftAgainstTheReviewedPin(t *testing.T) {
	cases := map[string]struct {
		candidate func(*Candidate)
		review    func(*Review)
		code      string
	}{
		"an allowed field changes":   {candidate: func(c *Candidate) { c.Baseline.Version = "27.1" }, code: RefusedRevisionMismatch},
		"a rule blob changes":        {candidate: func(c *Candidate) { c.Rules[1].Blob = strings.Repeat("0", 40) }, code: RefusedRuleChanged},
		"a mapping changes":          {review: func(r *Review) { r.Rules[2].Missing = "another-gap" }, code: RefusedRevisionMismatch},
		"a member is dropped":        {candidate: func(c *Candidate) { c.Baseline.Rules = c.Baseline.Rules[:2] }, code: RefusedMembershipMismatch},
		"a record is dropped":        {candidate: func(c *Candidate) { c.Rules = c.Rules[:2] }, code: RefusedRuleMissing},
		"an unowned member appears":  {candidate: func(c *Candidate) { c.Baseline.Rules = append(c.Baseline.Rules, "os_gatekeeper_enable") }, code: RefusedRuleUnowned},
		"an unowned record appears":  {candidate: func(c *Candidate) { c.Rules = append(c.Rules, CandidateRule{ID: "os_gatekeeper_enable"}) }, code: RefusedRuleUnowned},
		"a record is duplicated":     {candidate: func(c *Candidate) { c.Rules = append(c.Rules, c.Rules[0]) }, code: RefusedRuleDuplicate},
		"a member is duplicated":     {candidate: func(c *Candidate) { c.Baseline.Rules = append(c.Baseline.Rules, sipRule) }, code: RefusedRuleDuplicate},
		"a rule moves":               {candidate: func(c *Candidate) { c.Rules[1].Path = "src/mscp/data/rules/system_settings/os_sip_enable.yaml" }, code: RefusedRuleMoved},
		"a check locator appears":    {review: func(r *Review) { r.Rules[1].Check = false }, code: RefusedCheckMismatch},
		"a check locator vanishes":   {candidate: func(c *Candidate) { c.Rules[1].CheckID = nil }, code: RefusedCheckMismatch},
		"a check locator is renamed": {candidate: func(c *Candidate) { other := "os_sip_check"; c.Rules[1].CheckID = &other }, code: RefusedCheckMismatch},
		"another commit":             {candidate: func(c *Candidate) { c.Source.Commit = strings.Repeat("a", 40) }, code: RefusedSourceMismatch},
		"another baseline blob":      {candidate: func(c *Candidate) { c.Source.Baseline.Blob = strings.Repeat("b", 40) }, code: RefusedSourceMismatch},
		"another licence":            {candidate: func(c *Candidate) { c.Source.Licence.ID = "CC0-1.0" }, code: RefusedSourceMismatch},
		"another baseline file stem": {candidate: func(c *Candidate) { c.Baseline.ID = "800-53r5_high_macos_27.0" }, code: RefusedBaselineMismatch},
		"a full-profile scope":       {review: func(r *Review) { r.Scope.Kind = "profile" }, code: RefusedScopeUnsupported},
		"another Apple schema":       {review: func(r *Review) { r.AppleRevision = strings.Repeat("c", 40) }, code: RefusedConsumerDrift},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			candidate, review := fixtureCandidate(t), reviewV1()
			if tc.candidate != nil {
				tc.candidate(&candidate)
			}
			if tc.review != nil {
				tc.review(&review)
			}
			revision, err := Import(candidate, review)
			if code := refusalCode(t, err); code != tc.code {
				t.Fatalf("refusal = %s, want %s", code, tc.code)
			}
			if revision.ID() != "" || revision.Canonical() != nil || len(revision.Rules()) != 0 {
				t.Fatal("a refused import returned a partial revision")
			}
		})
	}
}

// A next revision reviewed separately has its own bytes and identity; the
// earlier golden is not changed and still imports to the old identity.
func TestImportGivesANextReviewedRevisionANewIdentity(t *testing.T) {
	golden1, golden2 := readFixture(t, "anchors-1.golden.json"), readFixture(t, "anchors-2.golden.json")
	next, err := Import(fixtureCandidate(t), reviewV2())
	if err != nil {
		t.Fatalf("Import v2 = %v", err)
	}
	if !bytes.Equal(next.Canonical(), golden2) || next.ID() != reviewedRevision2 || bytes.Equal(golden1, golden2) || next.ID() == reviewedRevision1 {
		t.Fatalf("next revision = %s, want the reviewed v2 golden", next.ID())
	}
	previous := fixtureRevision(t)
	if !bytes.Equal(previous.Canonical(), golden1) || previous.ID() != reviewedRevision1 {
		t.Fatal("the first revision changed")
	}
	borrowed := reviewV2()
	borrowed.Revision = reviewedRevision1
	if _, err := Import(fixtureCandidate(t), borrowed); refusalCode(t, err) != RefusedRevisionMismatch {
		t.Fatal("a changed reason borrowed the old identity")
	}
}

// A mapping that claims a setting or check that is invalid, drifted or
// incomplete refuses; it is never downgraded to a weaker disposition.
func TestImportRefusesInvalidMappingsInsteadOfDowngrading(t *testing.T) {
	no := func() *bool { value := false; return &value }
	cases := map[string]struct {
		review func(*Review)
		code   string
	}{
		"unknown key": {func(r *Review) { r.Rules[0].Configuration.Keys[0].Path = "EnableFirewallEverywhere" }, RefusedConfiguration},
		"non-boolean key": {func(r *Review) {
			r.Rules[0].Configuration.Keys = append(r.Rules[0].Configuration.Keys, Setting{Path: "Applications", Boolean: yes()})
		}, RefusedConfiguration},
		"untyped value": {func(r *Review) { r.Rules[0].Configuration.Keys[0].Boolean = nil }, RefusedConfiguration},
		"user channel target": {func(r *Review) {
			r.Rules[0].Configuration.Target.Channel, r.Rules[0].Configuration.Target.Scope = "user", "user"
		}, RefusedConfiguration},
		"User Enrollment":       {func(r *Review) { r.Rules[0].Configuration.Target.Enrollment = "user" }, RefusedConfiguration},
		"below the OS floor":    {func(r *Review) { r.Rules[0].Configuration.Target.OSVersion = "10.11" }, RefusedConfiguration},
		"another macOS version": {func(r *Review) { r.Rules[0].Configuration.Target.OSVersion = "26.0" }, RefusedConfiguration},
		"iOS target":            {func(r *Review) { r.Rules[0].Configuration.Target.OS = "iOS" }, RefusedConfiguration},
		"wrong selector":        {func(r *Review) { r.Rules[0].Configuration.Schema = "com.apple.MCX" }, RefusedConfiguration},
		"declaration family":    {func(r *Review) { r.Rules[0].Configuration.Family = "declaration" }, RefusedConfiguration},
		"duplicate key": {func(r *Review) {
			r.Rules[0].Configuration.Keys = append(r.Rules[0].Configuration.Keys, Setting{Path: "EnableFirewall", Boolean: yes()})
		}, RefusedConfiguration},
		"uncollected fact": {func(r *Review) {
			r.Rules[1].Posture = &PostureBinding{PolicyID: "macos", PolicyVersion: 3, RuleID: "gatekeeper-app-source", Fact: "gatekeeper-app-source-restricted"}
		}, RefusedPostureBinding},
		"old policy version": {func(r *Review) { r.Rules[1].Posture.PolicyVersion = 1 }, RefusedPostureBinding},
		"another fact":       {func(r *Review) { r.Rules[1].Posture.Fact = "filevault-enabled" }, RefusedPostureBinding},
		"unknown rule":       {func(r *Review) { r.Rules[1].Posture.RuleID = "sip" }, RefusedPostureBinding},
		"another platform": {func(r *Review) {
			r.Rules[1].Posture = &PostureBinding{PolicyID: "ios", PolicyVersion: 1, RuleID: "os-current", Fact: "os-current"}
		}, RefusedPostureBinding},
		"setting alone":        {func(r *Review) { r.Rules[0].Posture, r.Rules[0].Disposition = nil, Unsupported }, RefusedSettingOnly},
		"overclaimed":          {func(r *Review) { r.Rules[1].Disposition = Enforceable }, RefusedDisposition},
		"underclaimed":         {func(r *Review) { r.Rules[0].Disposition = CheckOnly }, RefusedDisposition},
		"unsupported, no gap":  {func(r *Review) { r.Rules[2].Missing = "" }, RefusedDisposition},
		"mapped, with a gap":   {func(r *Review) { r.Rules[1].Missing = "anything" }, RefusedDisposition},
		"duplicate review row": {func(r *Review) { r.Rules = append(r.Rules, r.Rules[2]) }, RefusedReviewInvalid},
		"contradictory values": {func(r *Review) {
			r.Rules[1].Configuration = firewallIntent()
			r.Rules[1].Configuration.Keys[0].Boolean = no()
			r.Rules[1].Disposition = Enforceable
		}, RefusedConfigConflict},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			review := reviewV1()
			tc.review(&review)
			_, err := Import(fixtureCandidate(t), review)
			if code := refusalCode(t, err); code != tc.code {
				t.Fatalf("refusal = %s, want %s", code, tc.code)
			}
		})
	}
}

// The firewall intent is the one the product validator accepts for its
// target, and the validator refuses the same payload under User Enrollment.
func TestFirewallIntentPassesTheProductValidator(t *testing.T) {
	target := schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system", Platform: "macos", ModelFamily: "Mac", SupervisionKnown: true}
	if err := validateRendered(firewallRule, "com.apple.security.firewall", map[string]any{"EnableFirewall": true}, target); err != nil {
		t.Fatalf("the product validator refused the rendered intent: %v", err)
	}
	user := target
	user.Enrollment = "user"
	if err := validateRendered(firewallRule, "com.apple.security.firewall", map[string]any{"EnableFirewall": true}, user); err == nil {
		t.Fatal("the product validator accepted the firewall payload under User Enrollment")
	}
}

// The projected-record boundary takes the closed field set only, and no
// refusal echoes candidate text.
func TestCandidateBoundaryRefusesOutsideTheClosedProjectionWithoutEchoingIt(t *testing.T) {
	const canary = "EXCLUDED-UPSTREAM-TEXT-CANARY-5c1e"
	raw := readFixture(t, "anchors.candidate.json")
	withField := func(mutate func(map[string]any)) []byte {
		var document map[string]any
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatal(err)
		}
		mutate(document)
		encoded, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	firstRule := func(document map[string]any) map[string]any {
		return document["rules"].([]any)[0].(map[string]any)
	}
	cases := map[string][]byte{
		"an unknown top-level field": withField(func(d map[string]any) { d[canary] = "x" }),
		"an excluded rule field":     withField(func(d map[string]any) { firstRule(d)["title"] = canary }),
		"an excluded check body":     withField(func(d map[string]any) { firstRule(d)["check"] = canary }),
		"a section label":            withField(func(d map[string]any) { d["baseline"].(map[string]any)["section"] = canary }),
		"trailing bytes":             append(bytes.Clone(raw), []byte("{\""+canary+"\":1}")...),
		// The valid value comes last, which is the one encoding/json keeps.
		"a duplicated key": bytes.Replace(raw, []byte("\"format\": \"brewmdm.macos-security-benchmark.source.v1\","),
			[]byte("\"format\": \""+canary+"\", \"format\": \"brewmdm.macos-security-benchmark.source.v1\","), 1),
		"a duplicated nested key": bytes.Replace(raw, []byte("\"blob\": \"a784b7403ef1b57c8e5020553a06025c5c900576\""),
			[]byte("\"blob\": \""+canary+"\", \"blob\": \"a784b7403ef1b57c8e5020553a06025c5c900576\""), 1),
		"invalid UTF-8":  append(bytes.Clone(raw[:len(raw)-2]), []byte("\xff}")...),
		"another format": withField(func(d map[string]any) { d["format"] = canary }),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(input, raw) {
				t.Fatal("the case did not change the fixture")
			}
			_, err := DecodeCandidate(input)
			refusalCode(t, err)
			if strings.Contains(describe(err), canary) {
				t.Fatalf("the refusal echoes candidate text: %v", err)
			}
		})
	}

	// Text smuggled into an allowed identifier field never reaches a refusal.
	smuggled := "os_" + strings.ToLower(strings.ReplaceAll(canary, "-", "_"))
	for name, mutate := range map[string]func(*Candidate){
		"rule id":        func(c *Candidate) { c.Rules[0].ID = canary },
		"valid rule id":  func(c *Candidate) { c.Rules[0].ID = smuggled },
		"member id":      func(c *Candidate) { c.Baseline.Rules[0] = canary },
		"unowned member": func(c *Candidate) { c.Baseline.Rules = append(c.Baseline.Rules, smuggled) },
		"version":        func(c *Candidate) { c.Baseline.Version = canary },
		"path":           func(c *Candidate) { c.Rules[0].Path = canary },
		"check locator":  func(c *Candidate) { locator := canary; c.Rules[0].CheckID = &locator },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := fixtureCandidate(t)
			mutate(&candidate)
			_, err := Import(candidate, reviewV1())
			refusalCode(t, err)
			if message := describe(err); strings.Contains(message, canary) || strings.Contains(message, smuggled) {
				t.Fatalf("the refusal echoes candidate text: %s", message)
			}
		})
	}
}

func describe(err error) string {
	var refusal *Refusal
	if errors.As(err, &refusal) {
		return refusal.Error() + "|" + refusal.Code + "|" + refusal.Rule
	}
	return err.Error()
}
