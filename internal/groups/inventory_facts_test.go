package groups

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func float(value float64) *float64 { return &value }
func boolean(value bool) *bool     { return &value }

func verdictOf(t *testing.T, rule Rule, facts CurrentFacts) Verdict {
	t.Helper()
	verdict, err := rule.Verdict(facts)
	if err != nil {
		t.Fatalf("verdict(%+v): %v", rule, err)
	}
	return verdict
}

func predicateRule(fact, op, value string, parameter ...string) Rule {
	predicate := Predicate{Fact: fact, Op: op, Value: value}
	if len(parameter) > 0 {
		predicate.Package = parameter[0]
	}
	return Rule{Predicate: &predicate}
}

// Every new fact must be decided by its reading, and an unknown reading must
// stay unknown under negation, so neither form can admit a device by accident.
func TestInventoryFactsMatchAndKeepUnknownUnknownUnderNegation(t *testing.T) {
	t.Parallel()
	known := CurrentFacts{
		Platform: "macos", DeviceName: "Studio-MacBook Pro", SerialNumber: "C02XYZ123", AgentPresent: boolean(true),
		StorageFreeGB: float(42.5), StorageCapacityGB: float(494.38), PostureVerdict: "non-compliant",
		PostureRules: map[string]string{"storage-encryption": "non-compliant", "firewall": "compliant"},
		CasksKnown:   true, Casks: map[string][]string{"firefox": {"133.0"}},
		Vulnerabilities: &VulnerabilityFacts{HighestSeverity: 3},
	}
	unknown := CurrentFacts{Platform: "macos", Casks: map[string][]string{}}
	for _, test := range []struct {
		name string
		rule Rule
		want Verdict
	}{
		{"name contains, case-insensitive", predicateRule("device_name", "contains", "macbook"), VerdictTrue},
		{"name starts with", predicateRule("device_name", "starts_with", "studio-"), VerdictTrue},
		{"name ends with", predicateRule("device_name", "ends_with", "air"), VerdictFalse},
		{"name not contains", predicateRule("device_name", "not_contains", "lab"), VerdictTrue},
		{"serial equals, case-insensitive", predicateRule("serial_number", "equals", "c02xyz123"), VerdictTrue},
		{"serial not equals", predicateRule("serial_number", "not_equals", "C02XYZ123"), VerdictFalse},
		{"agent present", predicateRule("agent_present", "equals", "true"), VerdictTrue},
		{"free storage below", predicateRule("storage_free_gb", "less_than", "50"), VerdictTrue},
		{"free storage at least", predicateRule("storage_free_gb", "greater_than_or_equal", "42.5"), VerdictTrue},
		{"capacity above", predicateRule("storage_capacity_gb", "greater_than", "500"), VerdictFalse},
		{"posture verdict", predicateRule("posture_verdict", "equals", "non-compliant"), VerdictTrue},
		{"posture rule failing", predicateRule("posture_rule", "equals", "non-compliant", "storage-encryption"), VerdictTrue},
		{"posture rule passing", predicateRule("posture_rule", "not_equals", "compliant", "firewall"), VerdictFalse},
		{"posture rule not in verdict", predicateRule("posture_rule", "equals", "compliant", "os-current"), VerdictUnknown},
		{"cask present", predicateRule("installed_cask", "present", "firefox"), VerdictTrue},
		{"cask absent", predicateRule("installed_cask", "absent", "slack"), VerdictTrue},
		{"cask version", predicateRule("installed_cask", "version_equals", "133.0", "firefox"), VerdictTrue},
		{"open high finding", predicateRule("open_vulnerability", "present", "high"), VerdictTrue},
		{"no critical finding", predicateRule("open_vulnerability", "absent", "critical"), VerdictTrue},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := verdictOf(t, test.rule, known); got != test.want {
				t.Fatalf("known verdict = %s, want %s", got, test.want)
			}
			if got := verdictOf(t, test.rule, unknown); got != VerdictUnknown {
				t.Fatalf("unknown reading verdict = %s, want unknown", got)
			}
			if got := verdictOf(t, Rule{Not: &test.rule}, unknown); got != VerdictUnknown {
				t.Fatalf("negated unknown reading verdict = %s, want unknown", got)
			}
		})
	}
}

// A wave matches by serial number. An unknown serial number is unknown, so
// "not equals" cannot take in a device nothing has identified.
func TestMigrationWaveMatchesBySerialNumber(t *testing.T) {
	t.Parallel()
	const wave, empty = "0b7c1e2a-3d4f-4a5b-8c6d-7e8f9a0b1c2d", "1c8d2f3b-4e50-4b6c-9d7e-8f9a0b1c2d3e"
	waves := map[string]map[string]bool{wave: {"C02XYZ123": true}, empty: {}}
	listed := CurrentFacts{Platform: "macos", SerialNumber: "c02xyz123", migrationWaves: waves}
	other := CurrentFacts{Platform: "macos", SerialNumber: "C02OTHER", migrationWaves: waves}
	unknown := CurrentFacts{Platform: "macos", migrationWaves: waves}
	linux := CurrentFacts{Platform: "linux", SerialNumber: "C02XYZ123", migrationWaves: waves}
	for _, test := range []struct {
		name  string
		rule  Rule
		facts CurrentFacts
		want  Verdict
	}{
		{"listed", predicateRule("migration_wave", "equals", wave), listed, VerdictTrue},
		{"listed, not equals", predicateRule("migration_wave", "not_equals", wave), listed, VerdictFalse},
		{"not listed", predicateRule("migration_wave", "equals", wave), other, VerdictFalse},
		{"not listed, not equals", predicateRule("migration_wave", "not_equals", wave), other, VerdictTrue},
		{"empty wave", predicateRule("migration_wave", "equals", empty), listed, VerdictFalse},
		{"unknown serial", predicateRule("migration_wave", "equals", wave), unknown, VerdictUnknown},
		{"unknown serial, not equals", predicateRule("migration_wave", "not_equals", wave), unknown, VerdictUnknown},
		{"linux", predicateRule("migration_wave", "equals", wave), linux, VerdictUnknown},
	} {
		if got := verdictOf(t, test.rule, test.facts); got != test.want {
			t.Errorf("%s = %s, want %s", test.name, got, test.want)
		}
	}
	negated := predicateRule("migration_wave", "equals", wave)
	if got := verdictOf(t, Rule{Not: &negated}, unknown); got != VerdictUnknown {
		t.Errorf("negated unknown serial = %s, want unknown", got)
	}
	if _, err := CanonicalizeRule(predicateRule("migration_wave", "equals", "pilot")); err == nil {
		t.Error("a wave name is not a wave reference")
	}
}

func TestOpenVulnerabilityAbsenceNeedsACompleteAssessment(t *testing.T) {
	t.Parallel()
	incomplete := CurrentFacts{Vulnerabilities: &VulnerabilityFacts{HighestSeverity: 1, Incomplete: true}}
	if got := verdictOf(t, predicateRule("open_vulnerability", "absent", "high"), incomplete); got != VerdictUnknown {
		t.Fatalf("absence over an incomplete assessment = %s, want unknown", got)
	}
	if got := verdictOf(t, predicateRule("open_vulnerability", "present", "low"), incomplete); got != VerdictTrue {
		t.Fatalf("a finding found despite an incomplete assessment = %s, want true", got)
	}
	none := CurrentFacts{Vulnerabilities: &VulnerabilityFacts{HighestSeverity: -1}}
	if got := verdictOf(t, predicateRule("open_vulnerability", "present", "any"), none); got != VerdictFalse {
		t.Fatalf("no findings = %s, want false", got)
	}
	unrated := CurrentFacts{Vulnerabilities: &VulnerabilityFacts{HighestSeverity: 0}}
	if verdictOf(t, predicateRule("open_vulnerability", "present", "any"), unrated) != VerdictTrue || verdictOf(t, predicateRule("open_vulnerability", "present", "low"), unrated) != VerdictFalse {
		t.Fatal("an unrated finding counts for any severity only")
	}
}

func TestMacOnlyInventoryFactsAreUnknownOnLinux(t *testing.T) {
	t.Parallel()
	linux := CurrentFacts{Platform: "linux", DeviceName: "build-01", SerialNumber: "X", StorageFreeGB: float(1), PostureVerdict: "compliant", PostureRules: map[string]string{"firewall": "compliant"}, CasksKnown: true, Casks: map[string][]string{}, AgentPresent: boolean(true)}
	for _, rule := range []Rule{
		predicateRule("serial_number", "equals", "X"), predicateRule("storage_free_gb", "less_than", "5"),
		predicateRule("posture_verdict", "equals", "compliant"), predicateRule("posture_rule", "equals", "compliant", "firewall"),
		predicateRule("installed_cask", "absent", "firefox"),
	} {
		if got := verdictOf(t, rule, linux); got != VerdictUnknown {
			t.Fatalf("%+v on Linux = %s, want unknown", *rule.Predicate, got)
		}
	}
	if verdictOf(t, predicateRule("device_name", "equals", "build-01"), linux) != VerdictTrue || verdictOf(t, predicateRule("agent_present", "equals", "true"), linux) != VerdictTrue {
		t.Fatal("device name and agent presence apply to Linux endpoints")
	}
}

const attributeID = "6d1f2b8e-4c3a-4d5e-9f60-7a8b9c0d1e2f"

func attributeFacts(readings map[string]CustomAttributeReading) CurrentFacts {
	return CurrentFacts{Platform: "macos", CustomAttributes: readings}
}

func reported(valueType, raw string) CustomAttributeReading {
	return CustomAttributeReading{State: "reported", ValueType: valueType, Value: json.RawMessage(raw)}
}

func TestCustomAttributeComparisonsAreTyped(t *testing.T) {
	t.Parallel()
	fact := CustomAttributeFactPrefix + attributeID
	for _, test := range []struct {
		name    string
		reading CustomAttributeReading
		rule    Rule
		want    Verdict
	}{
		{"string equals", reported("string", `"Engineering"`), predicateRule(fact, "equals", "engineering"), VerdictTrue},
		{"string contains", reported("string", `"Engineering"`), predicateRule(fact, "contains", "gine"), VerdictTrue},
		{"string not contains", reported("string", `"Engineering"`), predicateRule(fact, "not_contains", "sales"), VerdictTrue},
		{"string ordering is unsupported", reported("string", `"Engineering"`), predicateRule(fact, "less_than", "5"), VerdictUnknown},
		{"integer below", reported("integer", `7`), predicateRule(fact, "less_than", "10"), VerdictTrue},
		{"integer at least", reported("integer", `7`), predicateRule(fact, "greater_than_or_equal", "8"), VerdictFalse},
		{"integer equals", reported("integer", `7`), predicateRule(fact, "equals", "7"), VerdictTrue},
		{"integer against text is unknown", reported("integer", `7`), predicateRule(fact, "equals", "seven"), VerdictUnknown},
		{"integer contains is unsupported", reported("integer", `7`), predicateRule(fact, "contains", "7"), VerdictUnknown},
		{"boolean equals", reported("boolean", `true`), predicateRule(fact, "equals", "true"), VerdictTrue},
		{"boolean against false", reported("boolean", `true`), predicateRule(fact, "equals", "false"), VerdictFalse},
		{"date before", reported("date-time", `"2026-01-01T00:00:00Z"`), predicateRule(fact, "less_than", "2026-06-01T00:00:00Z"), VerdictTrue},
		{"date after", reported("date-time", `"2026-01-01T00:00:00Z"`), predicateRule(fact, "greater_than", "2026-06-01T00:00:00Z"), VerdictFalse},
		{"date against a number is unknown", reported("date-time", `"2026-01-01T00:00:00Z"`), predicateRule(fact, "less_than", "5"), VerdictUnknown},
		{"reported value is present", reported("string", `"x"`), predicateRule(fact, "present", ""), VerdictTrue},
		{"reported value is not absent", reported("string", `"x"`), predicateRule(fact, "absent", ""), VerdictFalse},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := verdictOf(t, test.rule, attributeFacts(map[string]CustomAttributeReading{attributeID: test.reading})); got != test.want {
				t.Fatalf("verdict = %s, want %s", got, test.want)
			}
		})
	}
}

// Missing, stale and unsupported readings stay apart: only a known absence
// matches absent, and no comparison or its negation matches any of them.
func TestCustomAttributeMissingStaleAndUnsupportedAreDistinguishable(t *testing.T) {
	t.Parallel()
	fact := CustomAttributeFactPrefix + attributeID
	equals := predicateRule(fact, "equals", "x")
	notEquals := predicateRule(fact, "not_equals", "x")
	present, absentRule := predicateRule(fact, "present", ""), predicateRule(fact, "absent", "")
	for _, test := range []struct {
		name                    string
		facts                   CurrentFacts
		wantPresent, wantAbsent Verdict
	}{
		{"absent after collection", attributeFacts(map[string]CustomAttributeReading{attributeID: {State: "absent"}}), VerdictFalse, VerdictTrue},
		{"stale or not yet collected", attributeFacts(map[string]CustomAttributeReading{attributeID: {State: "unknown"}}), VerdictUnknown, VerdictUnknown},
		{"definition not published", attributeFacts(map[string]CustomAttributeReading{}), VerdictUnknown, VerdictUnknown},
		{"no collection on the device", attributeFacts(nil), VerdictUnknown, VerdictUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := verdictOf(t, present, test.facts); got != test.wantPresent {
				t.Fatalf("present = %s, want %s", got, test.wantPresent)
			}
			if got := verdictOf(t, absentRule, test.facts); got != test.wantAbsent {
				t.Fatalf("absent = %s, want %s", got, test.wantAbsent)
			}
			for _, rule := range []Rule{equals, notEquals, {Not: &equals}} {
				if got := verdictOf(t, rule, test.facts); got != VerdictUnknown {
					t.Fatalf("%+v = %s, want unknown", rule, got)
				}
			}
		})
	}
}

// The stored rows become readings: the latest collection's value is
// reported; an older collection's value or a changed type is stale; a missing
// value is absent only when the device reported after the definition was
// published; a device that never reported has no collection at all.
func TestCustomAttributeReadingsFromStoredValues(t *testing.T) {
	t.Parallel()
	published := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	device, early, never := uuid.New(), uuid.New(), uuid.New()
	collected := published.Add(time.Hour)
	snapshot := customAttributeSnapshot{
		published: true,
		definitions: map[string]customAttributeDefinition{
			"department": {valueType: "string", publishedAt: published},
			"cycles":     {valueType: "integer", publishedAt: published},
			"warranty":   {valueType: "date-time", publishedAt: published},
			"retyped":    {valueType: "integer", publishedAt: published},
			"newer":      {valueType: "string", publishedAt: collected.Add(time.Hour)},
		},
		devices: map[uuid.UUID]*customAttributeDevice{
			device: {latestCollected: collected, latestAccepted: collected.Add(time.Minute), values: map[string]customAttributeValue{
				"department": {valueType: "string", value: json.RawMessage(`"Engineering"`), collectedAt: collected},
				"warranty":   {valueType: "date-time", value: json.RawMessage(`"2027-01-01T00:00:00Z"`), collectedAt: collected.Add(-time.Minute)},
				"retyped":    {valueType: "string", value: json.RawMessage(`"7"`), collectedAt: collected},
			}},
			early: {latestCollected: published.Add(-time.Hour), latestAccepted: published.Add(-time.Hour), values: map[string]customAttributeValue{}},
		},
	}
	readings := snapshot.readings(device, nil, nil)
	want := map[string]string{"department": "reported", "cycles": "absent", "warranty": "stale", "retyped": "stale", "newer": "unknown"}
	for id, state := range want {
		if readings[id].State != state {
			t.Fatalf("%s reading = %+v, want %s", id, readings[id], state)
		}
	}
	if snapshot.readings(early, nil, nil)["cycles"].State != "unknown" {
		t.Fatal("a device that last reported before publication cannot prove absence")
	}
	if snapshot.readings(never, nil, nil) != nil {
		t.Fatal("a device that never reported has no custom attribute collection")
	}
	fresh := func(at time.Time) bool { return at.After(collected.Add(time.Minute)) }
	if snapshot.readings(device, fresh, nil)["department"].State != "stale" || snapshot.readings(device, fresh, nil)["cycles"].State != "stale" {
		t.Fatal("a collection older than the freshness bound must be stale")
	}
	if reading := (customAttributeSnapshot{requested: []string{"withdrawn"}}).readings(device, nil, nil)["withdrawn"]; reading.State != "unsupported" {
		t.Fatalf("withdrawn definition = %+v, want unsupported", reading)
	}
	if (customAttributeSnapshot{}).readings(device, nil, nil) != nil {
		t.Fatal("without a published set nothing is collected")
	}
}

func TestInventoryPredicateValidation(t *testing.T) {
	t.Parallel()
	fact := CustomAttributeFactPrefix + attributeID
	for _, test := range []struct {
		predicate Predicate
		valid     bool
	}{
		{Predicate{Fact: "device_name", Op: "contains", Value: "mac"}, true},
		{Predicate{Fact: "device_name", Op: "less_than", Value: "mac"}, false},
		{Predicate{Fact: "storage_free_gb", Op: "less_than", Value: "12.5"}, true},
		{Predicate{Fact: "storage_free_gb", Op: "less_than", Value: "-1"}, false},
		{Predicate{Fact: "storage_free_gb", Op: "less_than", Value: "1e3"}, false},
		{Predicate{Fact: "agent_present", Op: "equals", Value: "yes"}, false},
		{Predicate{Fact: "posture_verdict", Op: "equals", Value: "passing"}, false},
		{Predicate{Fact: "posture_rule", Op: "equals", Value: "compliant"}, false},
		{Predicate{Fact: "posture_rule", Op: "equals", Value: "compliant", Package: "storage-encryption"}, true},
		{Predicate{Fact: "posture_rule", Op: "equals", Value: "compliant", Package: "Bad Rule"}, false},
		{Predicate{Fact: "installed_cask", Op: "present", Value: "firefox"}, true},
		{Predicate{Fact: "installed_cask", Op: "version_equals", Value: "1"}, false},
		{Predicate{Fact: "open_vulnerability", Op: "present", Value: "severe"}, false},
		{Predicate{Fact: "open_vulnerability", Op: "present", Value: "critical"}, true},
		{Predicate{Fact: fact, Op: "present", Value: ""}, true},
		{Predicate{Fact: fact, Op: "present", Value: "x"}, false},
		{Predicate{Fact: fact, Op: "equals", Value: ""}, false},
		{Predicate{Fact: fact, Op: "less_than", Value: "10"}, true},
		{Predicate{Fact: fact, Op: "less_than", Value: "2026-01-01T00:00:00Z"}, true},
		{Predicate{Fact: fact, Op: "less_than", Value: "soon"}, false},
		{Predicate{Fact: fact, Op: "starts_with", Value: "x"}, false},
		{Predicate{Fact: CustomAttributeFactPrefix + strings.ToUpper(attributeID), Op: "present", Value: ""}, false},
		{Predicate{Fact: fact, Op: "equals", Value: "x", Package: "p"}, false},
		{Predicate{Fact: "ring", Op: "equals", Value: ""}, false},
	} {
		_, err := CanonicalizeRule(Rule{Predicate: &test.predicate})
		if (err == nil) != test.valid {
			t.Fatalf("%+v valid = %v, want %v", test.predicate, err == nil, test.valid)
		}
	}
}

func TestPredicateOptionsLabelEveryFactAndSurfaceFileVaultAndEnrolmentType(t *testing.T) {
	t.Parallel()
	options := PredicateOptions()
	byFact := map[string]PredicateOption{}
	for _, option := range options {
		if option.Label == "" || option.Category == "" || option.ValueKind == "" || option.Choices == nil || option.ValuelessOperators == nil || option.Source == "" {
			t.Fatalf("option %q is missing editor metadata: %+v", option.Fact, option)
		}
		byFact[option.Fact] = option
	}
	fileVault := byFact["ddm.diskmanagement.filevault.enabled"]
	if fileVault.Label != "FileVault on" || fileVault.ValueKind != "boolean" || len(fileVault.Choices) != 2 {
		t.Fatalf("FileVault option = %+v", fileVault)
	}
	enrolment := byFact["ddm.mdm.enrollment-type"]
	labels := map[string]string{}
	for _, choice := range enrolment.Choices {
		labels[choice.Value] = choice.Label
	}
	if enrolment.ValueKind != "choice" || labels["supervised"] != "Supervised" || labels["user"] != "User enrolment" {
		t.Fatalf("enrolment type option = %+v", enrolment)
	}
	for _, fact := range []string{"device_name", "serial_number", "agent_present", "storage_free_gb", "storage_capacity_gb", "posture_verdict", "posture_rule", "installed_cask", "open_vulnerability"} {
		if _, ok := byFact[fact]; !ok {
			t.Fatalf("option %q missing", fact)
		}
	}
	if byFact["storage_free_gb"].Unit != "GB" {
		t.Fatalf("storage unit = %q, want GB", byFact["storage_free_gb"].Unit)
	}
	ruled := WithPostureRules(options, []PredicateChoice{{Value: "firewall", Label: "firewall"}})
	for _, option := range ruled {
		if option.Fact == "posture_rule" && (len(option.Parameter.Choices) != 1 || option.Parameter.Choices[0].Value != "firewall") {
			t.Fatalf("posture rule choices = %+v", option.Parameter)
		}
	}
	for _, option := range PredicateOptions() {
		if option.Fact == "posture_rule" && len(option.Parameter.Choices) != 0 {
			t.Fatal("WithPostureRules mutated the shared vocabulary")
		}
	}
}

func TestPreviewCountsSplitEveryVerdict(t *testing.T) {
	t.Parallel()
	var counts PreviewCounts
	first, second, third := uuid.MustParse("00000000-0000-4000-8000-000000000002"), uuid.MustParse("00000000-0000-4000-8000-000000000001"), uuid.New()
	ids := sortedMatches(map[uuid.UUID]Verdict{first: VerdictTrue, second: VerdictTrue, third: VerdictUnknown, uuid.New(): VerdictFalse}, &counts)
	if counts != (PreviewCounts{Matching: 2, NotMatching: 1, Unknown: 1}) || len(ids) != 2 || ids[0] != second.String() {
		t.Fatalf("counts=%+v ids=%v", counts, ids)
	}
}
