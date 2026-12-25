package groups

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/devicepurchase"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const (
	maximumRuleDepth = 8
	maximumRuleTerms = 32
)

// Rule is deliberately a closed vocabulary.  Exactly one of All, Any, Not,
// or Predicate must be supplied. The first increment supports only facts
// already held in bounded current-state projections.
type Rule struct {
	All       []Rule     `json:"all,omitempty"`
	Any       []Rule     `json:"any,omitempty"`
	Not       *Rule      `json:"not,omitempty"`
	Predicate *Predicate `json:"predicate,omitempty"`
}

type Predicate struct {
	Fact    string `json:"fact"`
	Op      string `json:"op"`
	Value   string `json:"value"`
	Package string `json:"package,omitempty"`
}

// PredicateOption describes one fact and the operators the dynamic-rule API
// accepts for it. The console reads this rather than maintaining a second
// vocabulary beside the server-side validation below, and builds its rule
// editor from the label, category, value kind and choices.
type PredicateOption struct {
	Fact      string   `json:"fact"`
	Operators []string `json:"operators"`
	// Label is the fact's plain name; Category groups facts in the editor.
	Label    string `json:"label"`
	Category string `json:"category"`
	// ValueKind says how a value is entered: text, choice, boolean, number,
	// version, seconds, package, group, identifier, date or decimal, or a
	// custom attribute's value type (string, integer, boolean or date-time). The age operators
	// of a status-report fact always take seconds.
	ValueKind string            `json:"valueKind"`
	Choices   []PredicateChoice `json:"choices"`
	// ValuelessOperators take an empty value.
	ValuelessOperators []string            `json:"valuelessOperators"`
	Parameter          *PredicateParameter `json:"parameter"`
	// Unit is the value's unit, empty when it has none. Source names where
	// the fact is read from.
	Unit   string `json:"unit"`
	Source string `json:"source"`
}

var (
	equalityOperators     = []string{"equals", "not_equals"}
	ageOperators          = []string{"greater_than_or_equal", "greater_than", "less_than_or_equal", "less_than"}
	textEqualityOperators = append(slices.Clone(equalityOperators), extendedTextOperators...)
)

var predicateOptions = []PredicateOption{
	{Fact: "platform", Operators: equalityOperators, Label: "Platform", Category: "Device", ValueKind: "choice", Choices: platformChoices, Source: "The agent endpoint or MDM device record."},
	{Fact: "ring", Operators: textEqualityOperators, Label: "Update ring", Category: "Management", ValueKind: "text", Source: "The endpoint's update ring."},
	{Fact: "liveness", Operators: equalityOperators, Label: "Check-in state", Category: "Management", ValueKind: "choice", Choices: []PredicateChoice{{Value: "current", Label: "Checking in"}, {Value: "stale", Label: "Not checking in"}, {Value: "never-seen", Label: "Never checked in"}}, Source: "The agent's last check-in against the liveness policy."},
	{Fact: "policy_revision", Operators: textEqualityOperators, Label: "Policy revision", Category: "Management", ValueKind: "text", Source: "The highest policy revision the endpoint applied."},
	{Fact: "policy_conformance", Operators: textEqualityOperators, Label: "Policy conformance", Category: "Compliance", ValueKind: "text", Source: "The endpoint's Homebrew compliance state."},
	{Fact: "custodian", Operators: textEqualityOperators, Label: "Custodian", Category: "Device", ValueKind: "text", Source: "The device's current custodian assignment."},
	{Fact: "asset_tag", Operators: textEqualityOperators, Label: "Asset tag", Category: "Device", ValueKind: "text", Source: "The device details an operator maintains."},
	{Fact: "department", Operators: textEqualityOperators, Label: "Department", Category: "Device", ValueKind: "text", Source: "The device details an operator maintains."},
	{Fact: "location", Operators: textEqualityOperators, Label: "Location", Category: "Device", ValueKind: "text", Source: "The device details an operator maintains."},
	{Fact: "notes", Operators: append([]string{"contains", "not_contains"}, extendedTextOperators...), Label: "Notes", Category: "Device", ValueKind: "text", Source: "The device details an operator maintains."},
	{Fact: "hardware_model", Operators: textEqualityOperators, Label: "Model identifier", Category: "Hardware", ValueKind: "text", Source: "Agent device facts or the MDM device record."},
	{Fact: "architecture", Operators: equalityOperators, Label: "Architecture", Category: "Hardware", ValueKind: "choice", Choices: []PredicateChoice{{Value: "arm64", Label: "Apple silicon (arm64)"}, {Value: "x86_64", Label: "Intel (x86_64)"}}, Source: "Agent device facts."},
	{Fact: "os_version", Operators: []string{"equals", "not_equals", "less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal"}, Label: "OS version", Category: "Device", ValueKind: "version", Source: "Agent device facts or an OS version observed in the current MDM enrolment."},
	{Fact: "last_seen_age", Operators: ageOperators, Label: "Time since last check-in", Category: "Management", ValueKind: "seconds", Unit: "seconds", Source: "The agent's last check-in or the MDM enrolment's last Authenticate or TokenUpdate."},
	{Fact: "enrolment_age", Operators: ageOperators, Label: "Time since enrolment", Category: "Management", ValueKind: "seconds", Unit: "seconds", Source: "The endpoint's enrolment time."},
	{Fact: "installed_package", Operators: []string{"present", "absent", "version_equals", "version_not_equals"}, Label: "Installed formula or cask", Category: "Software", ValueKind: "package", Parameter: &PredicateParameter{Label: "Package", Operators: []string{"version_equals", "version_not_equals"}, Choices: []PredicateChoice{}}, Source: "The agent's current Homebrew inventory."},
	{Fact: "external_group", Operators: []string{"present", "absent"}, Label: "Directory group", Category: "Management", ValueKind: "group", Source: "The connected directory's group membership."},
	{Fact: deviceGroupFact, Operators: []string{"present", "absent"}, Label: "Device group", Category: "Management", ValueKind: "group", Source: "The saved group's current published membership."},
	{Fact: directoryGroupFact, Operators: []string{"present", "absent"}, Label: "Assigned user's directory group", Category: "Directory", ValueKind: "choice", Source: "The latest accepted SCIM group push for the device's verified assigned user."},
	{Fact: directoryDepartmentFact, Operators: textOperators, Label: "Assigned user's directory department", Category: "Directory", ValueKind: "text", Source: "The latest accepted SCIM user push for the device's verified assigned user."},
	{Fact: directoryTitleFact, Operators: textOperators, Label: "Assigned user's directory title", Category: "Directory", ValueKind: "text", Source: "The latest accepted SCIM user push for the device's verified assigned user."},
}

// PredicateOptions returns the complete static dynamic-rule vocabulary
// accepted by validPredicate. Custom attribute facts are per published
// definition and come from Service.RuleOptions. The returned values are
// copies so route callers cannot mutate the server's validation vocabulary.
func PredicateOptions() []PredicateOption {
	options := make([]PredicateOption, 0, len(predicateOptions)+len(inventoryPredicateOptions)+len(mdmPredicateOptions)+len(purchasePredicateOptions))
	for _, list := range [][]PredicateOption{predicateOptions, inventoryPredicateOptions, mdmPredicateOptions, purchasePredicateOptions} {
		for _, option := range list {
			options = append(options, copyPredicateOption(option))
		}
	}
	for _, d := range statusfacts.Definitions() {
		operators := []string{"equals", "not_equals", "age_less_than", "age_greater_than_or_equal"}
		valueKind, choices := "text", []PredicateChoice{}
		switch {
		case statusfacts.IsList(d.Kind):
			operators = []string{"contains_identifier", "lacks_identifier", "age_less_than", "age_greater_than_or_equal"}
			valueKind = "identifier"
		case statusfacts.IsDictionary(d.Kind):
			operators = []string{"age_less_than", "age_greater_than_or_equal"}
			valueKind = "seconds"
		case d.Kind == "boolean":
			valueKind, choices = "boolean", booleanChoices
		case len(d.Enum) > 0:
			valueKind = "choice"
			for _, value := range d.Enum {
				choices = append(choices, PredicateChoice{Value: value, Label: statusChoiceLabel(d.Name, value)})
			}
		default:
			operators = append(operators, extendedTextOperators...)
		}
		label, category := statusFactLabel(d.Name)
		options = append(options, copyPredicateOption(PredicateOption{Fact: "ddm." + d.Name, Operators: operators, Label: label, Category: category, ValueKind: valueKind, Choices: choices, Source: "Declarative status report: " + d.Name + "."}))
	}
	return options
}

func copyPredicateOption(option PredicateOption) PredicateOption {
	copied := option
	copied.Operators = append([]string{}, option.Operators...)
	copied.Choices = append([]PredicateChoice{}, option.Choices...)
	copied.ValuelessOperators = append([]string{}, option.ValuelessOperators...)
	if option.Parameter != nil {
		parameter := *option.Parameter
		parameter.Operators = append([]string{}, option.Parameter.Operators...)
		parameter.Choices = append([]PredicateChoice{}, option.Parameter.Choices...)
		copied.Parameter = &parameter
	}
	return copied
}

// statusFactLabels give the facts admins target most a plain name; every
// other status item is labelled by its Apple name.
var statusFactLabels = map[string][2]string{
	"diskmanagement.filevault.enabled": {"FileVault on", "Security"},
	"mdm.enrollment-type":              {"Enrolment type (supervision)", "Management"},
	"mdm.is-awaiting-configuration":    {"Awaiting Setup Assistant configuration", "Management"},
	"mdm.is-shared-ipad":               {"Shared iPad", "Management"},
	"mdm.is-return-to-service":         {"Return to Service", "Management"},
	"security.lockdown-mode":           {"Lockdown Mode on", "Security"},
	"passcode.is-present":              {"Passcode set", "Security"},
	"passcode.is-compliant":            {"Passcode meets its requirements", "Security"},
	"device.power.battery-health":      {"Battery health", "Hardware"},
	"device.identifier.serial-number":  {"Serial number (status report)", "Status reports"},
	"device.model.family":              {"Model family (status report)", "Status reports"},
	"device.operating-system.version":  {"OS version (status report)", "Status reports"},
}

func statusFactLabel(name string) (string, string) {
	if label, ok := statusFactLabels[name]; ok {
		return label[0], label[1]
	}
	return "Status report: " + name, "Status reports"
}

var enrolmentTypeLabels = map[string]string{
	"supervised": "Supervised",
	"device":     "Device enrolment, not supervised",
	"user":       "User enrolment",
	"none":       "Not enrolled",
}

func statusChoiceLabel(name, value string) string {
	if name == "mdm.enrollment-type" {
		if label, ok := enrolmentTypeLabels[value]; ok {
			return label
		}
	}
	words := strings.ReplaceAll(value, "-", " ")
	if words == "" {
		return value
	}
	return strings.ToUpper(words[:1]) + words[1:]
}

type CurrentFacts struct {
	Platform, Ring, Liveness, PolicyRevision, PolicyConformance, Custodian string
	Details                                                                deviceDetails
	LastSeenAgeSeconds, EnrollmentAgeSeconds                               int64
	PackagesKnown                                                          bool
	Packages                                                               map[string][]string
	// Device facts come only from the observation selected by
	// device_fact_heads. An absent head, or an explicitly unavailable fact in
	// that observation, remains unknown rather than being inferred.
	DeviceFactsKnown                       bool
	OSVersion, HardwareModel, Architecture string
	ExternalGroupMembershipKnown           bool
	ExternalGroupIDs                       map[string]bool
	DDMFacts                               *statusfacts.DeviceFacts
	DDMEvaluatedAt                         time.Time
	// ddmValidated marks a document from a statusfacts reader, which returns
	// only valid ones. Validation costs far more than one predicate does.
	ddmValidated bool
	// AgentlessSubject distinguishes an MDM enrolment's check-in from an
	// endpoint heartbeat. A missing MDM timestamp must not become age zero.
	AgentlessSubject bool
	mdm              *mdmGroupFacts
	subjectID        uuid.UUID
	groupRosters     map[string]*groupRoster
	directory        *assignedDirectorySnapshot
	// migrationWaves holds the upper-case serial numbers of each wave the rule
	// names.
	migrationWaves map[string]map[string]bool
	// Inventory-wide facts (inventory_facts.go). An empty string or nil
	// value is unknown.
	DeviceName, SerialNumber                 string
	StorageFreeGB, StorageCapacityGB         *float64
	mdmInformationValues                     map[string]json.RawMessage
	mdmInformationStale                      map[string]bool
	storageFreeReason, storageCapacityReason unknownReason
	postureReason, vulnerabilityReason       unknownReason
	AgentPresent                             *bool
	PostureVerdict                           string
	PostureRules                             map[string]string
	CasksKnown                               bool
	Casks                                    map[string][]string
	Vulnerabilities                          *VulnerabilityFacts
	// CustomAttributes holds a reading per published definition, keyed by
	// definition ID; nil means the device has no custom attribute collection.
	CustomAttributes map[string]CustomAttributeReading
}

// Match validates and evaluates a bounded rule without consulting raw
// evidence. Unknown projected facts do not match a positive predicate.
func (rule Rule) Match(facts CurrentFacts) (bool, error) {
	canonical, err := CanonicalizeRule(rule)
	if err != nil {
		return false, err
	}
	return matchRule(canonical, facts) == matchTrue, nil
}

// CanonicalizeRule validates the complete input before deduplication and returns
// an independent canonical tree. It preserves literal equality and boolean shape.
func CanonicalizeRule(rule Rule) (Rule, error) {
	if err := validateRule(rule, 1, new(int)); err != nil {
		return Rule{}, err
	}
	return canonicalRule(rule), nil
}

func canonicalRule(rule Rule) Rule {
	if rule.Predicate != nil {
		predicate := *rule.Predicate
		switch {
		case predicate.Fact == "last_seen_age", predicate.Fact == "enrolment_age",
			strings.HasPrefix(predicate.Fact, "ddm.") && (predicate.Op == "age_less_than" || predicate.Op == "age_greater_than_or_equal"):
			value, _ := strconv.ParseUint(predicate.Value, 10, 63)
			predicate.Value = strconv.FormatUint(value, 10)
		case purchaseDetailKind(predicate.Fact) == "decimal":
			predicate.Value, _ = devicepurchase.CanonicalPrice(predicate.Value)
		case predicate.Fact == "os_version" && predicate.Op != "equals" && predicate.Op != "not_equals":
			parts := strings.Split(predicate.Value, ".")
			for i, part := range parts {
				value, _ := strconv.ParseUint(part, 10, 63)
				parts[i] = strconv.FormatUint(value, 10)
			}
			for len(parts) > 1 && parts[len(parts)-1] == "0" {
				parts = parts[:len(parts)-1]
			}
			predicate.Value = strings.Join(parts, ".")
		}
		return Rule{Predicate: &predicate}
	}
	if rule.Not != nil {
		child := canonicalRule(*rule.Not)
		return Rule{Not: &child}
	}
	children := rule.All
	if rule.Any != nil {
		children = rule.Any
	}
	type term struct {
		rule Rule
		key  string
	}
	terms := make([]term, 0, len(children))
	for _, child := range children {
		canonical := canonicalRule(child)
		var raw bytes.Buffer
		encoder := json.NewEncoder(&raw)
		encoder.SetEscapeHTML(false)
		// Rule contains only JSON-encodable structs and strings. The encoder's
		// final newline is common to all keys and does not affect ordering.
		_ = encoder.Encode(canonical)
		terms = append(terms, term{rule: canonical, key: unescapeJSONSeparators(raw.Bytes())})
	}
	sort.Slice(terms, func(i, j int) bool { return terms[i].key < terms[j].key })
	result := make([]Rule, 0, len(terms))
	for i, term := range terms {
		if i == 0 || term.key != terms[i-1].key {
			result = append(result, term.rule)
		}
	}
	if rule.Any != nil {
		return Rule{Any: result}
	}
	return Rule{All: result}
}

// encoding/json always escapes the JavaScript line and paragraph separators,
// even with HTML escaping disabled. Canonical JSON requires their UTF-8 bytes.
// Consume every escape as a pair so literal backslash-u text is never rewritten.
func unescapeJSONSeparators(raw []byte) string {
	var result strings.Builder
	for i := 0; i < len(raw); {
		if raw[i] != '\\' {
			result.WriteByte(raw[i])
			i++
			continue
		}
		if bytes.HasPrefix(raw[i:], []byte(`\u2028`)) {
			result.WriteRune('\u2028')
			i += 6
		} else if bytes.HasPrefix(raw[i:], []byte(`\u2029`)) {
			result.WriteRune('\u2029')
			i += 6
		} else {
			result.Write(raw[i : i+2])
			i += 2
		}
	}
	return result.String()
}

func validateRule(rule Rule, depth int, terms *int) error {
	if depth > maximumRuleDepth {
		return ErrInvalid
	}
	kinds := 0
	if rule.All != nil {
		kinds++
	}
	if rule.Any != nil {
		kinds++
	}
	if rule.Not != nil {
		kinds++
	}
	if rule.Predicate != nil {
		kinds++
	}
	if kinds != 1 {
		return ErrInvalid
	}
	if rule.Predicate != nil {
		*terms++
		if *terms > maximumRuleTerms {
			return ErrInvalid
		}
		if !validPredicate(*rule.Predicate) {
			return ErrInvalid
		}
		return nil
	}
	if rule.Not != nil {
		return validateRule(*rule.Not, depth+1, terms)
	}
	children := rule.All
	if rule.Any != nil {
		children = rule.Any
	}
	if len(children) == 0 {
		return ErrInvalid
	}
	for _, child := range children {
		if err := validateRule(child, depth+1, terms); err != nil {
			return err
		}
	}
	return nil
}

func validPredicate(predicate Predicate) bool {
	if strings.HasPrefix(predicate.Fact, CustomAttributeFactPrefix) {
		// Custom attribute facts are per published definition, so they are
		// not in the static vocabulary; their shape is checked here.
		return validCustomAttributePredicate(predicate)
	}
	if !predicateOperatorSupported(predicate.Fact, predicate.Op) {
		return false
	}
	if predicate.Value == "" || len(predicate.Value) > 256 || strings.ContainsRune(predicate.Value, '\x00') {
		return false
	}
	if !validExtendedTextValue(predicate) {
		return false
	}
	if valid, handled := validMDMPredicate(predicate); handled {
		return valid
	}
	if valid, handled := validInventoryPredicate(predicate); handled {
		return valid
	}
	if detailFact(predicate.Fact) {
		return validDetailPredicate(predicate)
	}
	if strings.HasPrefix(predicate.Fact, "ddm.") {
		d, known := statusfacts.DefinitionFor(strings.TrimPrefix(predicate.Fact, "ddm."))
		if !known || predicate.Package != "" {
			return false
		}
		if predicate.Op == "age_less_than" || predicate.Op == "age_greater_than_or_equal" {
			if strings.IndexFunc(predicate.Value, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
				return false
			}
			_, err := strconv.ParseUint(predicate.Value, 10, 63)
			return err == nil
		}
		if statusfacts.IsList(d.Kind) {
			return true
		}
		if d.Kind == "boolean" {
			return predicate.Value == "true" || predicate.Value == "false"
		}
		if len(d.Enum) > 0 {
			for _, v := range d.Enum {
				if v == predicate.Value {
					return true
				}
			}
			return false
		}
		return true
	}
	switch predicate.Fact {
	case "platform":
		return predicate.Package == "" && choiceAllowed(platformChoices, predicate.Value)
	case "ring", "liveness", "policy_revision", "policy_conformance", "custodian":
		return predicate.Package == ""
	case "hardware_model":
		return predicate.Package == "" && (slices.Contains(extendedTextOperators, predicate.Op) || len(predicate.Value) <= 64)
	case "architecture":
		return predicate.Package == "" && (predicate.Value == "arm64" || predicate.Value == "x86_64")
	case "os_version":
		if predicate.Package != "" || len(predicate.Value) > 64 {
			return false
		}
		if predicate.Op == "equals" || predicate.Op == "not_equals" {
			return true
		}
		return validNumericDottedVersion(predicate.Value)
	case "last_seen_age", "enrolment_age":
		if predicate.Package != "" {
			return false
		}
		_, err := strconv.ParseUint(predicate.Value, 10, 63)
		return err == nil
	case "installed_package":
		if predicate.Op == "present" || predicate.Op == "absent" {
			return predicate.Package == ""
		}
		return predicate.Package != "" && len(predicate.Package) <= 256 && !strings.ContainsRune(predicate.Package, '\x00')
	case directoryDepartmentFact, directoryTitleFact:
		return predicate.Package == ""
	case "external_group", deviceGroupFact, directoryGroupFact:
		return predicate.Package == "" && canonicalid.Valid(predicate.Value)
	default:
		return false
	}
}

// predicateOperators is the static vocabulary's facts and their operators,
// built once: rule validation runs for every term of every rule.
var predicateOperators = sync.OnceValue(func() map[string][]string {
	operators := map[string][]string{}
	for _, option := range PredicateOptions() {
		operators[option.Fact] = option.Operators
	}
	return operators
})

func predicateOperatorSupported(fact, operator string) bool {
	return slices.Contains(predicateOperators()[fact], operator)
}

type matchResult uint8

const (
	matchUnknown matchResult = iota
	matchFalse
	matchTrue
)

func matchRule(rule Rule, facts CurrentFacts) matchResult {
	if rule.Predicate != nil {
		return matchPredicate(*rule.Predicate, facts)
	}
	if rule.Not != nil {
		result := matchRule(*rule.Not, facts)
		if result == matchUnknown {
			return matchUnknown
		}
		if result == matchTrue {
			return matchFalse
		}
		return matchTrue
	}
	if rule.All != nil {
		unknown := false
		for _, child := range rule.All {
			result := matchRule(child, facts)
			if result == matchFalse {
				return matchFalse
			}
			unknown = unknown || result == matchUnknown
		}
		if unknown {
			return matchUnknown
		}
		return matchTrue
	}
	unknown := false
	for _, child := range rule.Any {
		result := matchRule(child, facts)
		if result == matchTrue {
			return matchTrue
		}
		unknown = unknown || result == matchUnknown
	}
	if unknown {
		return matchUnknown
	}
	return matchFalse
}

// unavailableOnLinux reports Apple inventory and status facts that have no
// source for a Linux endpoint.
func unavailableOnLinux(fact string) bool {
	switch fact {
	case "os_version", "hardware_model", "architecture", "serial_number", migrationWaveFact, "storage_free_gb", "storage_capacity_gb",
		"posture_verdict", "posture_rule", "installed_cask":
		return true
	}
	return strings.HasPrefix(fact, "ddm.")
}

func matchPredicate(predicate Predicate, facts CurrentFacts) matchResult {
	if unavailableOnLinux(predicate.Fact) && facts.Platform == "linux" {
		// A Linux endpoint has no MDM channel and the pinned device-facts
		// vocabulary is macOS-only, so these facts are not applicable to it. A
		// reading that is somehow present is ignored and the result stays
		// unknown, which a negation cannot turn into a pass.
		return matchUnknown
	}
	if strings.HasPrefix(predicate.Fact, "ddm.") {
		return matchDDMPredicate(predicate, facts)
	}
	if detailFact(predicate.Fact) {
		return matchDetailPredicate(predicate, facts.Details)
	}
	if result, handled := matchMDMPredicate(predicate, facts); handled {
		return result
	}
	if result, handled := matchInventoryPredicate(predicate, facts); handled {
		return result
	}
	if predicate.Fact == deviceGroupFact {
		return matchGroupReference(predicate, facts)
	}
	if directoryFact(predicate.Fact) {
		_, result := facts.directory.term(predicate, facts.subjectID, facts.AgentlessSubject)
		return result
	}
	if predicate.Fact == "external_group" {
		if !facts.ExternalGroupMembershipKnown {
			return matchUnknown
		}
		present := facts.ExternalGroupIDs[predicate.Value]
		if predicate.Op == "present" {
			if present {
				return matchTrue
			}
			return matchFalse
		}
		if present {
			return matchFalse
		}
		return matchTrue
	}
	if predicate.Fact == "installed_package" {
		return matchPackages(predicate, facts.PackagesKnown, facts.Packages)
	}
	value := ""
	switch predicate.Fact {
	case "platform":
		value = facts.Platform
	case "ring":
		value = facts.Ring
	case "liveness":
		value = facts.Liveness
	case "policy_revision":
		value = facts.PolicyRevision
	case "policy_conformance":
		value = facts.PolicyConformance
	case "custodian":
		value = facts.Custodian
	case "last_seen_age":
		if facts.AgentlessSubject && (facts.mdm == nil || facts.mdm.lastSeen.IsZero()) {
			return matchUnknown
		}
		value = strconv.FormatInt(facts.LastSeenAgeSeconds, 10)
	case "enrolment_age":
		if facts.AgentlessSubject {
			return matchUnknown
		}
		value = strconv.FormatInt(facts.EnrollmentAgeSeconds, 10)
	case "os_version":
		if !facts.DeviceFactsKnown {
			return matchUnknown
		}
		value = facts.OSVersion
	case "hardware_model":
		if !facts.DeviceFactsKnown {
			return matchUnknown
		}
		value = facts.HardwareModel
	case "architecture":
		if !facts.DeviceFactsKnown {
			return matchUnknown
		}
		value = facts.Architecture
	}
	if value == "" {
		return matchUnknown
	}
	if predicate.Op == "equals" {
		if value == predicate.Value {
			return matchTrue
		}
		return matchFalse
	}
	if predicate.Op == "not_equals" {
		if value != predicate.Value {
			return matchTrue
		}
		return matchFalse
	}
	if slices.Contains(extendedTextOperators, predicate.Op) {
		return matchExtendedText(value, predicate)
	}
	if predicate.Fact == "os_version" && !validNumericDottedVersion(value) {
		return matchUnknown
	}
	comparison := compareVersion(value, predicate.Value)
	switch predicate.Op {
	case "less_than":
		if comparison < 0 {
			return matchTrue
		}
	case "less_than_or_equal":
		if comparison <= 0 {
			return matchTrue
		}
	case "greater_than":
		if comparison > 0 {
			return matchTrue
		}
	case "greater_than_or_equal":
		if comparison >= 0 {
			return matchTrue
		}
	}
	return matchFalse
}

func compareVersion(left, right string) int {
	leftParts, rightParts := strings.Split(left, "."), strings.Split(right, ".")
	for index := 0; index < len(leftParts) || index < len(rightParts); index++ {
		var l, r int
		if index < len(leftParts) {
			l, _ = strconv.Atoi(leftParts[index])
		}
		if index < len(rightParts) {
			r, _ = strconv.Atoi(rightParts[index])
		}
		if l == r {
			continue
		}
		if l < r {
			return -1
		}
		return 1
	}
	return 0
}

// validNumericDottedVersion admits the numeric macOS version form used for
// ordered OS predicates. Exact equality retains the protocol value's literal
// semantics; ordering never quietly interprets a malformed component as zero.
func validNumericDottedVersion(value string) bool {
	parts := strings.Split(value, ".")
	for _, part := range parts {
		if part == "" {
			return false
		}
		if _, err := strconv.ParseUint(part, 10, 63); err != nil {
			return false
		}
	}
	return true
}

type SetRuleInput struct {
	UserID, SessionID, GroupID string
	Rule                       Rule
}
type EvaluateInput struct {
	UserID, SessionID, GroupID string
	TriggerKind                string
}

// PreviewInput evaluates a proposed definition against current projections
// without saving either a rule or a membership revision.
type PreviewInput struct {
	UserID, SessionID string
	Rule              Rule
}

type PreviewResult struct {
	EndpointIDs []string `json:"endpointIds"`
	// AgentlessEnrolmentIDs are selected MDM enrolments with no active agent
	// endpoint. They stay off the wire until the owner contract adds the key.
	AgentlessEnrolmentIDs []string `json:"-"`
	// Counts covers every subject the rule is evaluated over, agent endpoints
	// and agentless MDM enrolments alike.
	Counts PreviewCounts `json:"counts"`
	// UnknownReasons explains why unknown subjects could not be decided.
	UnknownReasons *PreviewUnknownReasons `json:"unknownReasons,omitempty"`
}

// PreviewCounts splits the evaluated subjects by verdict. Unknown is a
// subject whose facts could not decide the rule: it is never a member.
type PreviewCounts struct {
	Matching    int `json:"matching"`
	NotMatching int `json:"notMatching"`
	Unknown     int `json:"unknown"`
}

func (counts *PreviewCounts) add(verdict Verdict) {
	switch verdict {
	case VerdictTrue:
		counts.Matching++
	case VerdictFalse:
		counts.NotMatching++
	default:
		counts.Unknown++
	}
}

func sortedMatches(verdicts map[uuid.UUID]Verdict, counts *PreviewCounts) []string {
	ids := []string{}
	for id, verdict := range verdicts {
		counts.add(verdict)
		if verdict == VerdictTrue {
			ids = append(ids, id.String())
		}
	}
	sort.Strings(ids)
	return ids
}

type ScheduledEvaluation struct {
	GroupID  string   `json:"groupId"`
	Revision Revision `json:"revision"`
	Changed  bool     `json:"changed"`
}

// ReadRule is the inspect seam; rules are definitions, while membership stays
// exclusively in immutable revisions.
func (service *Service) ReadRule(ctx context.Context, userIDString, sessionIDString, groupIDString string) (Rule, error) {
	if !service.valid() || ctx == nil {
		return Rule{}, ErrInvalid
	}
	actor := auth.ReadActor(ctx, userIDString, sessionIDString)
	groupID, err := canonicalUUID(groupIDString)
	if err != nil {
		return Rule{}, ErrNotFound
	}
	var rule Rule
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireRead(ctx, tx, actor, now); err != nil {
			return err
		}
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT rule FROM device_group_rules WHERE group_id=$1`, groupID).Scan(&raw); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil || json.Unmarshal(raw, &rule) != nil {
			return ErrUnavailable
		}
		rule, err = CanonicalizeRule(rule)
		if err == nil && usesAssignedDirectory(rule) {
			err = requireRuleReads(ctx, tx, actor, now, rule)
		}
		return err
	})
	return rule, err
}

// SetRule changes only the future dynamic definition. Membership changes only
// through Evaluate, preserving revision provenance for all consumers.
func (service *Service) SetRule(ctx context.Context, input SetRuleInput) error {
	if !service.valid() || ctx == nil {
		return ErrInvalid
	}
	canonical, err := CanonicalizeRule(input.Rule)
	if err != nil {
		return err
	}
	userID, sessionID, err := mutationSession(ctx, input.UserID, input.SessionID)
	if err != nil {
		return ErrForbidden
	}
	groupID, err := canonicalUUID(input.GroupID)
	if err != nil {
		return ErrNotFound
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return ErrInvalid
	}
	refs := groupReferences(canonical)
	return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := lockGroupWriter(ctx, tx); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireMutation(ctx, tx, userID, sessionID, now, authz.DeviceGroupsManage); err != nil {
			return err
		}
		if err := requireGroupEdit(ctx, tx, groupID, userID); err != nil {
			return err
		}
		if err := requireCheckPolicyAuthority(ctx, tx, groupID, userID, sessionID); err != nil {
			return err
		}
		if err := requireRuleReads(ctx, tx, auth.ReadActor(ctx, input.UserID, input.SessionID), now, canonical); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_groups WHERE id=$1 FOR UPDATE)`, groupID).Scan(&exists); err != nil || !exists {
			if !exists {
				return ErrNotFound
			}
			return ErrUnavailable
		}
		if err := validateGroupReferences(ctx, tx, groupID, refs); err != nil {
			return err
		}
		if err := validateMigrationWaveReferences(ctx, tx, canonical); err != nil {
			return err
		}
		// Read the clock again: the lock above can wait behind another edit.
		editedAt, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		var stored []byte
		var replaced bool
		prior, err := secrettarget.ReadNameProtection(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		err = tx.QueryRow(ctx, `INSERT INTO device_group_rules (group_id,rule,created_by_user_id,created_at,updated_at) VALUES ($1,$2,$3,$4,$4)
			ON CONFLICT (group_id) DO UPDATE SET rule=EXCLUDED.rule,updated_at=greatest(EXCLUDED.updated_at,device_group_rules.created_at)
			WHERE device_group_rules.rule IS DISTINCT FROM EXCLUDED.rule RETURNING rule,updated_at,xmax<>0`, groupID, raw, userID, editedAt).Scan(&stored, &editedAt, &replaced)
		change := audit.DeviceGroupRuleSet
		if err == nil && replaced {
			change = audit.DeviceGroupRuleReplaced
			err = recordRuleEdit(ctx, tx, groupID, userID, stored, editedAt)
		}
		if err == nil {
			if err := prior.CloseNewlyProtectedRenames(ctx, tx, userID, editedAt); err != nil {
				return ErrUnavailable
			}
			err = appendRuleChange(ctx, tx, groupID, userID, change, stored, editedAt)
		}
		// The rule row names who first saved a rule. Saving the rule the group
		// already has returns no row: it edits nothing, names no editor and is
		// not audited.
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if len(refs) != 0 {
			if err := refuseRolloutUnderSecret(ctx, tx, groupID); err != nil {
				return err
			}
		}
		if err := auth.RecordAgentResource(ctx, tx, groupID.String()); err != nil {
			return ErrUnavailable
		}
		// Confirm again after the writes, which can wait, and before commit.
		return requireCheckPolicyAuthority(ctx, tx, groupID, userID, sessionID)
	})
}

func (service *Service) Evaluate(ctx context.Context, input EvaluateInput) (Revision, bool, error) {
	if !service.valid() || ctx == nil || input.TriggerKind != "on-demand" {
		return Revision{}, false, ErrInvalid
	}
	userID, sessionID, err := mutationSession(ctx, input.UserID, input.SessionID)
	if err != nil {
		return Revision{}, false, ErrForbidden
	}
	groupID, err := canonicalUUID(input.GroupID)
	if err != nil {
		return Revision{}, false, ErrNotFound
	}
	return service.evaluate(ctx, groupID, input.TriggerKind, &userID, &sessionID)
}

// recordRuleEdit appends who replaced a rule, with the digest an evaluation of
// the new rule records, in the transaction that stores it. The rule row keeps
// its first author, and a rule edit has no table of its own, so this is an
// on-demand row with no resulting revision: every evaluation records one.
func recordRuleEdit(ctx context.Context, tx pgx.Tx, groupID, editor uuid.UUID, stored []byte, at time.Time) error {
	digest := sha256.Sum256(stored)
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_rule_evaluations (id,group_id,rule_digest,trigger_kind,triggered_by_user_id,matched_count,evaluated_at) VALUES ($1,$2,$3,'on-demand',$4,0,$5)`, uuid.New(), groupID, digest[:], editor, at); err != nil {
		return ErrUnavailable
	}
	return nil
}

// appendRuleChange publishes and audits one rule edit in the transaction that stores it, with
// the digest an evaluation of the stored rule records. An agent's edit names its
// credential beside the issuing Owner.
func appendRuleChange(ctx context.Context, tx pgx.Tx, groupID, editor uuid.UUID, change string, stored []byte, at time.Time) error {
	if err := secrettarget.PublishAccessChange(ctx, tx); err != nil {
		return ErrUnavailable
	}
	fact := audit.DeviceGroupRule{Actor: editor, Group: groupID, Change: change, RuleDigest: sha256.Sum256(stored), At: at.UTC()}
	if actor, delegated := auth.AdmittedAgent(ctx); delegated {
		fact.AgentCredential = actor.AgentGrant.TokenID
	}
	entry, err := audit.NewDeviceGroupRule(fact)
	if err != nil {
		return ErrUnavailable
	}
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return ErrUnavailable
	}
	return nil
}

// ruleEditor returns who last changed the rule now stored: its recorded editor,
// or creator for a rule never replaced, or replaced before edits were recorded.
// Call it after locking the rule row, in a statement of its own, so it sees the
// edit that the lock waited for.
func ruleEditor(ctx context.Context, tx pgx.Tx, groupID, creator uuid.UUID, stored []byte, updatedAt time.Time) (uuid.UUID, error) {
	digest := sha256.Sum256(stored)
	var editor uuid.UUID
	err := tx.QueryRow(ctx, `SELECT triggered_by_user_id FROM device_group_rule_evaluations
		WHERE group_id=$1 AND rule_digest=$2 AND evaluated_at=$3 AND resulting_revision IS NULL AND triggered_by_user_id IS NOT NULL
		ORDER BY id LIMIT 1`, groupID, digest[:], updatedAt).Scan(&editor)
	if errors.Is(err, pgx.ErrNoRows) {
		return creator, nil
	}
	if err != nil {
		return uuid.Nil, ErrUnavailable
	}
	return editor, nil
}

// EvaluateScheduled evaluates every saved rule under the database's schedule
// audit actor (NULL). Callers provide the clock/cadence; this service preserves
// the same immutable membership-revision boundary as on-demand evaluation.
// After each evaluation it queues the app removals that group's proven exits
// allow. One group's failure is logged with its ID and the pass goes on, so it
// cannot hold back another group's membership. The results then hold the groups
// that evaluated, beside an error naming the rest. Cancellation ends the pass.
func (service *Service) EvaluateScheduled(ctx context.Context) ([]ScheduledEvaluation, error) {
	if !service.valid() || ctx == nil {
		return nil, ErrInvalid
	}
	groupIDs := []uuid.UUID{}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT group_id FROM device_group_rules ORDER BY group_id`)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var groupID uuid.UUID
			if err := rows.Scan(&groupID); err != nil {
				return ErrUnavailable
			}
			groupIDs = append(groupIDs, groupID)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	results := make([]ScheduledEvaluation, 0, len(groupIDs))
	var failures []error
	for _, groupID := range groupIDs {
		revision, changed, err := service.evaluate(ctx, groupID, "schedule", nil, nil)
		if err == nil {
			results = append(results, ScheduledEvaluation{GroupID: groupID.String(), Revision: revision, Changed: changed})
			err = service.queueScheduledExitRemovals(ctx, groupID)
		}
		if err == nil {
			continue
		}
		if ctx.Err() != nil {
			return nil, err
		}
		obs.Logger(ctx).WarnContext(ctx, "scheduled evaluation of a group failed", "group_id", groupID.String())
		failures = append(failures, fmt.Errorf("group %s: %w", groupID, err))
	}
	return results, errors.Join(failures...)
}

// queueScheduledExitRemovals acts on the exits the evaluation above published.
// It runs in its own transaction because the removal target locks come before
// the group writer lock, and only the finished evaluation says which devices
// to lock: taking them for every member each minute would stall their
// check-ins. Nothing here decides membership. The queueing preview reads the
// stored verdicts again under both locks, and delivery re-evaluates the rule.
func (service *Service) queueScheduledExitRemovals(ctx context.Context, groupID uuid.UUID) error {
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		scope, err := appsbooks.LockScheduledGroupExitTargets(ctx, tx, groupID)
		if err != nil || scope == nil {
			return err
		}
		if err := lockGroupWriter(ctx, tx); err != nil {
			return err
		}
		return appsbooks.QueueScheduledGroupExitRemovals(ctx, tx, scope, groupID)
	})
	// A target that changed while the locks were taken keeps its exit for
	// the next run.
	if err == nil || errors.Is(err, mdm.ErrTargetMutationSetChanged) || errors.Is(err, mdm.ErrEnrolmentRetired) {
		return nil
	}
	return ErrUnavailable
}

func (service *Service) Preview(ctx context.Context, input PreviewInput) (PreviewResult, error) {
	if !service.valid() || ctx == nil {
		return PreviewResult{}, ErrInvalid
	}
	canonical, err := CanonicalizeRule(input.Rule)
	if err != nil {
		return PreviewResult{}, err
	}
	actor := auth.ReadActor(ctx, input.UserID, input.SessionID)
	result := PreviewResult{EndpointIDs: []string{}, AgentlessEnrolmentIDs: []string{}}
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireRead(ctx, tx, actor, now); err != nil {
			return err
		}
		if err := requireRuleReads(ctx, tx, actor, now, canonical); err != nil {
			return err
		}
		reasons := &PreviewUnknownReasons{}
		endpoints, enrolments, err := service.previewVerdicts(ctx, tx, canonical, now, reasons)
		if err != nil {
			return err
		}
		result.EndpointIDs = sortedMatches(endpoints, &result.Counts)
		result.AgentlessEnrolmentIDs = sortedMatches(enrolments, &result.Counts)
		if result.Counts.Unknown > 0 {
			result.UnknownReasons = reasons
		}
		return nil
	})
	return result, err
}

// previewVerdicts evaluates a rule that need not be saved, once, for every agent
// endpoint and agentless enrolment. It writes nothing. The caller has checked
// that the actor may read the rule's facts.
func (service *Service) previewVerdicts(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time, reasons *PreviewUnknownReasons) (endpoints, enrolments map[uuid.UUID]Verdict, err error) {
	rosters, err := groupRosters(ctx, tx, rule)
	if err != nil {
		return nil, nil, err
	}
	directory, err := readAssignedDirectory(ctx, tx, directoryPredicates(rule), nil, nil)
	if err != nil {
		return nil, nil, err
	}
	opts := verdictReadOptions{unknownReasons: reasons, external: &externalGroupMatches{}, groupRosters: rosters, directory: directory}
	endpoints, complete, err := service.matchingEndpointVerdicts(ctx, tx, rule, now, opts)
	if err != nil {
		return nil, nil, err
	}
	if !complete {
		return nil, nil, ErrUnavailable
	}
	enrolments, complete, err = service.matchingAgentlessVerdicts(ctx, tx, rule, now, opts)
	if err != nil {
		return nil, nil, err
	}
	if !complete {
		return nil, nil, ErrUnavailable
	}
	return endpoints, enrolments, nil
}

func (service *Service) evaluate(ctx context.Context, groupID uuid.UUID, triggerKind string, triggeredByUserID, sessionID *uuid.UUID) (Revision, bool, error) {
	var result Revision
	var changed bool
	err := customattribute.DecideWithPublication(ctx, "dynamic-group", func(publication *customattribute.PublicationRead) error {
		var err error
		result, changed, err = service.evaluateOnce(ctx, groupID, triggerKind, triggeredByUserID, sessionID, publication)
		return err
	})
	if errors.Is(err, customattribute.ErrUnavailable) {
		return Revision{}, false, ErrUnavailable
	}
	return result, changed, err
}

func (service *Service) evaluateOnce(ctx context.Context, groupID uuid.UUID, triggerKind string, triggeredByUserID, sessionID *uuid.UUID, publication *customattribute.PublicationRead) (Revision, bool, error) {
	var result Revision
	var changed bool
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) (outcome error) {
		defer func() {
			if outcome == nil {
				outcome = publication.Confirm(ctx, tx)
			}
		}()
		var removalScope *mdm.TargetMutationScope
		if triggeredByUserID != nil {
			var err error
			removalScope, err = appsbooks.LockDynamicGroupExitTargets(ctx, tx, groupID)
			if err != nil {
				return ErrUnavailable
			}
		}
		if err := lockGroupWriter(ctx, tx); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if triggeredByUserID != nil {
			if sessionID == nil {
				return ErrForbidden
			}
			if err := requireMutation(ctx, tx, *triggeredByUserID, *sessionID, now, authz.DeviceGroupsManage); err != nil {
				return err
			}
			if err := requireGroupEdit(ctx, tx, groupID, *triggeredByUserID); err != nil {
				return err
			}
			if err := requireCheckPolicyAuthority(ctx, tx, groupID, *triggeredByUserID, *sessionID); err != nil {
				return err
			}
		}
		var current int64
		var name string
		var description *string
		var raw []byte
		var ruleCreator uuid.UUID
		var ruleUpdatedAt time.Time
		if err := tx.QueryRow(ctx, `SELECT group_row.current_revision,group_row.name,group_row.description,rule.rule,rule.created_by_user_id,rule.updated_at FROM device_groups AS group_row JOIN device_group_rules AS rule ON rule.group_id=group_row.id WHERE group_row.id=$1 FOR UPDATE`, groupID).Scan(&current, &name, &description, &raw, &ruleCreator, &ruleUpdatedAt); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil || current <= 0 || current == math.MaxInt64 {
			return ErrUnavailable
		}
		var rule Rule
		if json.Unmarshal(raw, &rule) != nil {
			return ErrUnavailable
		}
		rule, err = CanonicalizeRule(rule)
		if err != nil {
			return ErrUnavailable
		}
		if len(ruleInventoryNeeds(rule).customAttributes) != 0 {
			if err := publication.Observe(ctx, tx); err != nil {
				return ErrUnavailable
			}
		}
		// The schedule evaluates under no one's authority and answers no one.
		if triggeredByUserID != nil {
			session := ""
			if *sessionID != uuid.Nil {
				session = sessionID.String()
			}
			if err := requireRuleReads(ctx, tx, auth.ReadActor(ctx, triggeredByUserID.String(), session), now, rule); err != nil {
				return err
			}
		}
		// Device facts are read only through the current-head projection. Their
		// collected_at remains observation provenance; endpoint liveness is a
		// separate predicate and does not rewrite a fact's value.
		rosters, err := groupRosters(ctx, tx, rule)
		if err != nil {
			return err
		}
		directory, err := readAssignedDirectory(ctx, tx, directoryPredicates(rule), nil, nil)
		if err != nil {
			return err
		}
		opts := verdictReadOptions{groupRosters: rosters, directory: directory, external: &externalGroupMatches{}, serialGroup: groupID}
		ids, complete, err := service.matchingEndpointIDs(ctx, tx, rule, now, opts)
		if err != nil {
			return err
		}
		var verdicts map[uuid.UUID]Verdict
		opts.generations = make(map[uuid.UUID]uuid.UUID)
		if complete {
			verdicts, complete, err = service.matchingAgentlessVerdicts(ctx, tx, rule, now, opts)
			if err != nil {
				return err
			}
		}
		invalidate := func() error {
			if err := publishRemovalVerdicts(ctx, tx, groupID, current, rule, triggerKind, now, nil, opts); err != nil {
				return err
			}
			result, err = loadRevision(ctx, tx, groupID, current)
			return err
		}
		if !complete {
			return invalidate()
		}
		enrolments := matchingAgentlessIDs(verdicts)
		digest := membershipDigest(ids, enrolments...)
		eligible := !usesAssignedDirectory(rule) && eligibleGroupDependencies(rule, rosters)
		if !eligible {
			if err := requireEligibleGrantTargets(ctx, tx, groupID); err != nil {
				if triggerKind == "schedule" && errors.Is(err, ErrConflict) {
					return invalidate()
				}
				return err
			}
		}
		var existing []byte
		var wasEligible bool
		if err := tx.QueryRow(ctx, `SELECT membership_digest, protected_target_eligible FROM device_group_revisions WHERE group_id=$1 AND revision=$2`, groupID, current).Scan(&existing, &wasEligible); err != nil || len(existing) != sha256.Size {
			return ErrUnavailable
		}
		resulting := current
		if !bytes.Equal(existing, digest) || eligible != wasEligible {
			resulting = current + 1
			// Nobody triggers a scheduled evaluation, so its revision names the
			// person whose rule selected the members.
			revisionAuthor, err := ruleEditor(ctx, tx, groupID, ruleCreator, raw, ruleUpdatedAt)
			if err != nil {
				return err
			}
			if triggeredByUserID != nil {
				revisionAuthor = *triggeredByUserID
			}
			if err := insertRevision(ctx, tx, groupID, resulting, name, description, digest, ids, revisionAuthor, now, enrolments, eligible); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=$2,updated_at=$3 WHERE id=$1`, groupID, resulting, now); err != nil {
				return ErrUnavailable
			}
			changed = true
			// A person's evaluation that moves members is their change. The
			// schedule's names no person.
			if !bytes.Equal(existing, digest) {
				if triggeredByUserID != nil {
					err = appendGroupUpdated(ctx, tx, groupID, *triggeredByUserID, now, audit.DeviceGroupMembers)
				} else {
					err = appendGroupMembersScheduled(ctx, tx, groupID, now)
				}
				if err != nil {
					return err
				}
			}
		}
		if err := publishRemovalVerdicts(ctx, tx, groupID, resulting, rule, triggerKind, now, verdicts, opts); err != nil {
			return err
		}
		// A person's evaluation queues under that person's authority, here.
		// The schedule has no session: EvaluateScheduled queues its exits
		// afterwards, on the authority of each assignment's removal choice.
		if triggeredByUserID != nil {
			sid := ""
			if *sessionID != uuid.Nil {
				sid = sessionID.String()
			}
			actor := auth.ReadActor(ctx, triggeredByUserID.String(), sid)
			switch err := appsbooks.QueueDynamicGroupExitRemovals(ctx, tx, removalScope, actor, groupID); {
			case errors.Is(err, mdm.ErrTargetMutationSetChanged):
				return ErrConflict
			case errors.Is(err, auth.ErrSessionUnavailable), errors.Is(err, appsbooks.ErrAssignmentForbidden):
				return ErrForbidden
			case err != nil:
				return ErrUnavailable
			}
		}
		if changed || triggerKind == "on-demand" {
			ruleDigest := sha256.Sum256(raw)
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_rule_evaluations (id,group_id,rule_digest,trigger_kind,triggered_by_user_id,matched_count,resulting_revision,evaluated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, uuid.New(), groupID, ruleDigest[:], triggerKind, triggeredByUserID, len(ids)+len(enrolments), resulting, now); err != nil {
				return ErrUnavailable
			}
		}
		if triggeredByUserID != nil {
			if err := auth.RecordAgentResource(ctx, tx, groupID.String()); err != nil {
				return ErrUnavailable
			}
			// Confirm again after the evaluation's reads and writes, before commit.
			if err := requireCheckPolicyAuthority(ctx, tx, groupID, *triggeredByUserID, *sessionID); err != nil {
				return err
			}
		}
		result, err = loadRevision(ctx, tx, groupID, resulting)
		return err
	})
	if err != nil {
		return Revision{}, false, err
	}
	return result, changed, nil
}

func (service *Service) matchingEndpointIDs(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time, opts verdictReadOptions) ([]uuid.UUID, bool, error) {
	// The roster only needs true matches. For a single presence check,
	// neither a missing inventory nor an absent package can contribute one.
	// Keep previews and freshness checks on the full three-way evaluator.
	if p := rule.Predicate; p != nil && p.Fact == "installed_package" && p.Op == "present" && opts.maximumAge == 0 && opts.subjects == nil {
		rows, err := tx.Query(ctx, `SELECT DISTINCT package.device_id
			FROM device_homebrew_inventory_current_packages AS package
			JOIN managed_endpoints AS endpoint ON endpoint.id=package.device_id AND endpoint.status='active'
			JOIN device_homebrew_inventory_heads AS head ON head.device_id=package.device_id
			WHERE `+packageIdentitySQL+`=$1 AND EXISTS (SELECT 1 FROM `+packageInstalledVersionsSQL+` AS installed)
			ORDER BY package.device_id`, packageIdentity(*p))
		if err != nil {
			return nil, false, verdictReadFailure{cause: err}
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return nil, false, verdictReadFailure{cause: err}
		}
		return ids, true, nil
	}
	verdicts, ready, err := service.matchingEndpointVerdicts(ctx, tx, rule, now, opts)
	if err != nil || !ready {
		return nil, ready, err
	}
	ids := []uuid.UUID{}
	for id, verdict := range verdicts {
		if verdict == VerdictTrue {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	return ids, true, nil
}

// Preserve the ordinary public domain and opaque text while transaction owners
// can distinguish a failed read from an actual unavailable targeting verdict.
type verdictReadFailure struct{ cause error }

func (e verdictReadFailure) Error() string   { return ErrUnavailable.Error() }
func (e verdictReadFailure) Unwrap() []error { return []error{ErrUnavailable, e.cause} }

func (service *Service) matchingEndpointVerdicts(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time, options ...verdictReadOptions) (map[uuid.UUID]Verdict, bool, error) {
	return verdictsInStages(rule, options, func(rule Rule, opts verdictReadOptions) (map[uuid.UUID]Verdict, bool, error) {
		return service.readEndpointVerdicts(ctx, tx, rule, now, opts)
	})
}

// The endpoint records its platform at enrolment. A rule that only asks
// about platform can use the usual evaluator without fetching every device's
// inventory, policy and hardware observations.
func endpointPlatformVerdicts(ctx context.Context, tx pgx.Tx, rule Rule, opts verdictReadOptions) (map[uuid.UUID]Verdict, bool, error) {
	rows, err := tx.Query(ctx, `SELECT id, platform FROM managed_endpoints
		WHERE status='active' AND ($1::uuid[] IS NULL OR id=ANY($1::uuid[]))`, opts.subjects)
	if err != nil {
		return nil, false, verdictReadFailure{cause: err}
	}
	defer rows.Close()
	ids := map[uuid.UUID]Verdict{}
	for rows.Next() {
		var id uuid.UUID
		var platform string
		if err := rows.Scan(&id, &platform); err != nil {
			return nil, false, verdictReadFailure{cause: err}
		}
		ids[id] = opts.verdict(rule, CurrentFacts{Platform: platform})
	}
	if err := rows.Err(); err != nil {
		return nil, false, verdictReadFailure{cause: err}
	}
	return ids, true, nil
}

func (service *Service) readEndpointVerdicts(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time, opts verdictReadOptions) (map[uuid.UUID]Verdict, bool, error) {
	if opts.ordinaryInputsUnavailable(rule) {
		return nil, false, nil
	}
	// Keep deadline-sensitive reads on the path that records fact expiry.
	if opts.validUntil == nil && opts.maximumAge == 0 && !ruleUsesFact(rule, func(p Predicate) bool { return p.Fact != "platform" }) {
		return endpointPlatformVerdicts(ctx, tx, rule, opts)
	}
	var deadlines []*time.Time
	if opts.validUntil != nil {
		deadlines = append(deadlines, opts.validUntil)
	}
	externalGroupsRequired := ruleUsesExternalGroup(rule)
	// A rule without typed predicates cannot change verdict when typed facts expire.
	readsTypedFacts := ruleUsesTypedFacts(rule)
	var externalGroups map[uuid.UUID]externalMembership
	if externalGroupsRequired {
		externalSnapshot, err := externalGroupSnapshot(ctx, tx, now, deadlines...)
		if err != nil {
			return nil, false, err
		}
		if externalSnapshot == nil {
			return nil, false, nil
		}
		matches, err := readExternalGroups(ctx, tx, *externalSnapshot, opts, now)
		if err != nil {
			return nil, false, err
		}
		externalGroups = matches.endpoints
	}
	var ddmFacts map[uuid.UUID]statusfacts.EnrolmentFacts
	if readsTypedFacts {
		endpointRows, err := tx.Query(ctx, `SELECT id FROM managed_endpoints WHERE status='active' AND ($1::uuid[] IS NULL OR id=ANY($1::uuid[])) ORDER BY id`, opts.subjects)
		if err != nil {
			return nil, false, verdictReadFailure{cause: err}
		}
		endpointIDs := []uuid.UUID{}
		for endpointRows.Next() {
			var id uuid.UUID
			if err := endpointRows.Scan(&id); err != nil {
				endpointRows.Close()
				return nil, false, verdictReadFailure{cause: err}
			}
			endpointIDs = append(endpointIDs, id)
		}
		err = endpointRows.Err()
		endpointRows.Close()
		if err != nil {
			return nil, false, verdictReadFailure{cause: err}
		}
		ddmFacts, err = statusfacts.ReadCorrelatedMany(ctx, tx, endpointIDs)
		if err != nil {
			return nil, false, verdictReadFailure{cause: err}
		}
	}
	needs := ruleInventoryNeeds(rule)
	var err error
	var casks map[uuid.UUID]map[string][]string
	var vulnerabilities map[uuid.UUID]vulnerabilityReading
	var posture map[uuid.UUID]postureReading
	var attributes customAttributeSnapshot
	var mdmInformation map[uuid.UUID]map[string]informationReading
	var limits adminapi.PostureLimits
	if needs.extraMDMInformation {
		if mdmInformation, err = readMDMInformationPredicates(ctx, tx, opts.subjects, true); err != nil {
			return nil, false, err
		}
	}
	if needs.vulnerabilities || needs.posture {
		if limits, err = postureLimits(); err != nil {
			return nil, false, ErrUnavailable
		}
	}
	if len(needs.casks) > 0 {
		if casks, err = readEndpointCasks(ctx, tx, needs.casks, opts.subjects); err != nil {
			return nil, false, err
		}
	}
	if needs.vulnerabilities {
		if vulnerabilities, err = readEndpointVulnerabilities(ctx, tx, opts.subjects); err != nil {
			return nil, false, err
		}
	}
	if needs.posture {
		if posture, err = readEndpointPosture(ctx, tx, opts.subjects); err != nil {
			return nil, false, err
		}
	}
	if len(needs.customAttributes) > 0 {
		if attributes, err = readCustomAttributes(ctx, tx, needs.customAttributes, "endpoint"); err != nil {
			return nil, false, err
		}
	}
	details, err := readDeviceDetails(ctx, tx, rule)
	if err != nil {
		return nil, false, err
	}
	migrationWaves, err := readMigrationWaves(ctx, tx, rule)
	if err != nil {
		return nil, false, err
	}
	// Only serial predicates need the fleet-wide uniqueness check. Apply
	// subject filters afterwards so a single-device preview sees duplicates.
	args := []any{now, needs.packages, opts.subjects}
	var serialJoin string
	serialColumn := "NULL::text,false"
	if ruleUsesSerial(rule) {
		serialColumn = "identity.serial,coalesce(identity.agent_only,false)"
		serialJoin = uniqueEndpointSerialJoin
		args = append(args, opts.serialGroup)
	}
	rows, err := tx.Query(ctx, `SELECT endpoint.id,COALESCE(endpoint.platform,''),COALESCE(endpoint.update_ring,''),
			CASE WHEN endpoint.first_authoritative_activity_at IS NULL THEN 'never-seen' WHEN endpoint.last_seen_at < $1::timestamptz - liveness_policy.stale_after THEN 'stale' ELSE 'current' END,
			endpoint.last_seen_at,endpoint.created_at,endpoint.last_seen_at+liveness_policy.stale_after,
			COALESCE((SELECT assignment.label FROM device_custodian_assignments AS assignment WHERE assignment.device_id=endpoint.id AND assignment.effective_until IS NULL), '')
			, COALESCE(policy_head.highest_effective_revision::text, ''), COALESCE(compliance.status, ''),
			EXISTS(SELECT 1 FROM device_homebrew_inventory_heads AS inventory_head WHERE inventory_head.device_id=endpoint.id),
			CASE WHEN cardinality($2::text[])>0 THEN COALESCE((SELECT jsonb_object_agg(projected.identity, projected.versions)
			          FROM (
			              SELECT `+packageIdentitySQL+` AS identity, jsonb_agg(installed.version ORDER BY installed.version) AS versions
			              FROM device_homebrew_inventory_current_packages AS package
			              CROSS JOIN LATERAL `+packageInstalledVersionsSQL+` AS installed
			              WHERE package.device_id=endpoint.id AND `+packageIdentitySQL+`=ANY($2::text[])
			              GROUP BY 1
			          ) AS projected), '{}'::jsonb) ELSE '{}'::jsonb END,
			device_fact_head.observation_id IS NOT NULL,
			COALESCE(device_fact_observation.facts #>> '{operatingSystem,version}', ''),
			COALESCE(device_fact_observation.facts #>> '{hardware,modelIdentifier}', ''),
			COALESCE(device_fact_observation.facts #>> '{hardware,architecture}', ''),
			device_fact_observation.collected_at,(SELECT collected_at FROM device_homebrew_inventory_heads WHERE device_id=endpoint.id),
			endpoint.name,`+serialColumn+`,
			device_fact_observation.facts #>> '{hardware,storageFreeBytes}',device_fact_observation.facts #>> '{hardware,storageCapacityBytes}'
			FROM managed_endpoints AS endpoint `+serialJoin+`
			CROSS JOIN endpoint_liveness_runtime_policy AS liveness_policy
			LEFT JOIN policy_device_heads AS policy_head ON policy_head.device_id=endpoint.id
			LEFT JOIN device_homebrew_compliance_state AS compliance ON compliance.device_id=endpoint.id
			LEFT JOIN device_fact_heads AS device_fact_head ON device_fact_head.device_id=endpoint.id
			LEFT JOIN device_fact_observations AS device_fact_observation ON device_fact_observation.id=device_fact_head.observation_id
			WHERE endpoint.status='active' AND ($3::uuid[] IS NULL OR endpoint.id=ANY($3::uuid[])) ORDER BY endpoint.id`, args...)
	if err != nil {
		return nil, false, verdictReadFailure{cause: err}
	}
	defer rows.Close()
	ids := map[uuid.UUID]Verdict{}
	for rows.Next() {
		var id uuid.UUID
		var platform, ring, liveness, custodian, policyRevision, policyConformance string
		var lastSeen, enrolledAt, livenessBoundary time.Time
		var deviceCollected, inventoryCollected *time.Time
		var packagesKnown, deviceFactsKnown, reportedSerial bool
		var packagesJSON []byte
		var osVersion, hardwareModel, architecture, name string
		var serialNumber, storageFree, storageCapacity *string
		if err := rows.Scan(&id, &platform, &ring, &liveness, &lastSeen, &enrolledAt, &livenessBoundary, &custodian, &policyRevision, &policyConformance, &packagesKnown, &packagesJSON, &deviceFactsKnown, &osVersion, &hardwareModel, &architecture, &deviceCollected, &inventoryCollected, &name, &serialNumber, &reportedSerial, &storageFree, &storageCapacity); err != nil {
			return nil, false, verdictReadFailure{cause: err}
		}
		facts := CurrentFacts{Platform: platform, Ring: ring, Liveness: liveness, Custodian: custodian, PolicyRevision: policyRevision, PolicyConformance: policyConformance, LastSeenAgeSeconds: int64(now.Sub(lastSeen).Seconds()), EnrollmentAgeSeconds: int64(now.Sub(enrolledAt).Seconds()), PackagesKnown: packagesKnown, Packages: map[string][]string{}, DeviceFactsKnown: deviceFactsKnown, OSVersion: osVersion, HardwareModel: hardwareModel, Architecture: architecture, ExternalGroupIDs: map[string]bool{}}
		facts.Details = details[id]
		facts.DDMEvaluatedAt = now
		facts.subjectID, facts.groupRosters, facts.directory = id, opts.groupRosters, opts.directory
		facts.migrationWaves = migrationWaves
		if selected, ok := ddmFacts[id]; ok {
			document := selected.DeviceFacts
			facts.DDMFacts, facts.ddmValidated = &document, true
		}
		if json.Unmarshal(packagesJSON, &facts.Packages) != nil {
			return nil, false, ErrUnavailable
		}
		if membership, known := externalGroups[id]; known {
			facts.ExternalGroupMembershipKnown = true
			if opts.validUntil != nil {
				earlierBoundary(opts.validUntil, membership.validUntil, now)
			}
			for _, groupID := range membership.ids {
				facts.ExternalGroupIDs[groupID] = true
			}
		}
		if opts.maximumAge > 0 {
			usable := func(at *time.Time) bool { return at != nil && !at.After(now) && now.Sub(*at) <= opts.maximumAge }
			if !usable(deviceCollected) {
				facts.DeviceFactsKnown = false
			}
			if !usable(inventoryCollected) {
				facts.PackagesKnown = false
			}
			restrictDDMToAge(&facts, usable)
			if opts.validUntil != nil {
				for _, at := range []*time.Time{deviceCollected, inventoryCollected} {
					if at != nil {
						earlierBoundary(opts.validUntil, *at, now)
						earlierBoundary(opts.validUntil, at.Add(opts.maximumAge), now)
					}
				}
				ddmAgeBoundaries(facts, opts, now)
			}
		}
		present := true
		facts.DeviceName, facts.AgentPresent = name, &present
		// Only a serial from the agent depends on the freshness of its report.
		if serialNumber != nil && (!reportedSerial || facts.DeviceFactsKnown) {
			facts.SerialNumber = *serialNumber
		}
		if needs.storage {
			facts.StorageFreeGB, facts.storageFreeReason = opts.storageReading(gigabytesFromBytes(storageFree), deviceCollected, now)
			facts.StorageCapacityGB, facts.storageCapacityReason = opts.storageReading(gigabytesFromBytes(storageCapacity), deviceCollected, now)
		}
		facts.CasksKnown, facts.Casks = facts.PackagesKnown, casks[id]
		if reading, ok := vulnerabilities[id]; ok && facts.PackagesKnown {
			if opts.current(reading.completedAt, now, limits.CatalogueMaxAge) {
				facts.Vulnerabilities = &reading.facts
			} else {
				facts.vulnerabilityReason = reasonStale
			}
		}
		facts.loadPosture(posture, id, opts, now, limits.FactMaxAge)
		facts.loadMDMInformation(mdmInformation[id], opts, now)
		if len(needs.customAttributes) > 0 {
			var usable func(time.Time) bool
			var boundary func(time.Time)
			if opts.maximumAge > 0 {
				usable = func(at time.Time) bool { return !at.After(now) && now.Sub(at) <= opts.maximumAge }
				if opts.validUntil != nil {
					boundary = func(at time.Time) { earlierBoundary(opts.validUntil, at.Add(opts.maximumAge), now) }
				}
			}
			facts.CustomAttributes = attributes.readings(id, usable, boundary)
		}
		if opts.validUntil != nil {
			ruleValidityBoundary(rule, facts, lastSeen, enrolledAt, livenessBoundary, now, opts.validUntil)
		}
		ids[id] = opts.verdict(rule, facts)
	}
	if err := rows.Err(); err != nil {
		return nil, false, verdictReadFailure{cause: err}
	}
	return ids, true, nil
}

func matchDDMPredicate(predicate Predicate, facts CurrentFacts) matchResult {
	if facts.DDMFacts == nil || !facts.ddmValidated && statusfacts.Validate(*facts.DDMFacts) != nil {
		return matchUnknown
	}
	for _, item := range facts.DDMFacts.Items {
		if "ddm."+item.StatusItem != predicate.Fact {
			continue
		}
		if item.State == "unreported" || item.State == "invalid" || item.ObservedAt == nil {
			return matchUnknown
		}
		matched := false
		if predicate.Op == "age_less_than" || predicate.Op == "age_greater_than_or_equal" {
			if facts.DDMEvaluatedAt.IsZero() || facts.DDMEvaluatedAt.Before(*item.ObservedAt) {
				return matchUnknown
			}
			seconds, err := strconv.ParseInt(predicate.Value, 10, 64)
			if err != nil {
				return matchUnknown
			}
			age := int64(facts.DDMEvaluatedAt.Sub(*item.ObservedAt) / time.Second)
			matched = age < seconds
			if predicate.Op == "age_greater_than_or_equal" {
				matched = !matched
			}
		} else if statusfacts.IsList(item.Kind) {
			var elements []struct {
				Identifier string `json:"identifier"`
			}
			if json.Unmarshal(item.Value, &elements) != nil {
				return matchUnknown
			}
			for _, element := range elements {
				if element.Identifier == predicate.Value {
					matched = true
				}
			}
			if predicate.Op == "contains_identifier" && !matched && item.State != "reported" {
				// Negating an unproven presence must not manufacture absence.
				return matchUnknown
			}
			if predicate.Op == "lacks_identifier" {
				if item.State != "reported" {
					return matchUnknown
				}
				matched = !matched
			}
		} else {
			var value string
			if item.Kind == "boolean" {
				var v bool
				if json.Unmarshal(item.Value, &v) != nil {
					return matchUnknown
				}
				value = strconv.FormatBool(v)
			} else if json.Unmarshal(item.Value, &value) != nil {
				return matchUnknown
			}
			if slices.Contains(extendedTextOperators, predicate.Op) {
				if value == "" {
					return matchUnknown
				}
				return matchExtendedText(value, predicate)
			}
			matched = value == predicate.Value
			if predicate.Op == "not_equals" {
				matched = !matched
			}
		}
		if matched {
			return matchTrue
		}
		return matchFalse
	}
	return matchUnknown
}

func ruleUsesExternalGroup(rule Rule) bool {
	return ruleUsesFact(rule, func(predicate Predicate) bool { return predicate.Fact == "external_group" })
}

// Predicates returns the conditions in a rule, including those under negation.
func (rule Rule) Predicates() []Predicate {
	var conditions []Predicate
	ruleUsesFact(rule, func(p Predicate) bool {
		conditions = append(conditions, p)
		return false
	})
	return conditions
}

// FactDeviceReported reports whether a rule fact is populated from a device or
// agent report rather than server, directory or operator-maintained records.
// Unknown facts fail safe as device-reported so administrators are warned
// whenever a device report can influence access group membership.
func FactDeviceReported(fact string, adminCustomAttributes map[string]bool) bool {
	if id, ok := customAttributeDefinitionID(fact); ok {
		return !adminCustomAttributes[id]
	}
	switch fact {
	case "platform", "ring", "liveness", "last_seen_age", "enrolment_age",
		"custodian", "asset_tag", "department", "location", "notes",
		tagsFact, "operator.purchase_date", "operator.supplier", "operator.order_number",
		"operator.warranty_end", "operator.lease_end", "operator.price",
		"external_group", deviceGroupFact,
		directoryGroupFact, directoryDepartmentFact, directoryTitleFact,
		"enrolment_type", "ade_enrolled", "agent_present":
		return false
	default:
		return true
	}
}

// RuleUsesDeviceReportedFacts reports whether any predicate in rule (including
// alternative branches and negations) reads a device-reported fact.
func RuleUsesDeviceReportedFacts(rule Rule, adminCustomAttributes map[string]bool) bool {
	return ruleUsesFact(rule, func(p Predicate) bool {
		return FactDeviceReported(p.Fact, adminCustomAttributes)
	})
}

// GroupUsesDeviceReportedFactsTx reports whether groupID or any group its rule
// transitively references depends on device-reported facts.
func GroupUsesDeviceReportedFactsTx(ctx context.Context, tx pgx.Tx, groupID uuid.UUID) (bool, error) {
	items := []Group{{ID: groupID.String()}}
	if err := attachDeviceReportedMembership(ctx, tx, items); err != nil {
		return false, err
	}
	return items[0].DeviceReportedMembership, nil
}

func attachDeviceReportedMembership(ctx context.Context, tx pgx.Tx, items []Group) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(items))
	byID := make(map[string]int, len(items))
	for i, item := range items {
		id, err := canonicalUUID(item.ID)
		if err != nil {
			return ErrUnavailable
		}
		ids[i] = id
		byID[item.ID] = i
	}
	adminAttrs := map[string]bool{}
	var adminIDs []string
	if err := tx.QueryRow(ctx, `SELECT admin_definition_ids::text[] FROM custom_attribute_definition_sets ORDER BY revision DESC LIMIT 1`).Scan(&adminIDs); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ErrUnavailable
	}
	for _, id := range adminIDs {
		adminAttrs[id] = true
	}
	rows, err := tx.Query(ctx, `WITH RECURSIVE edges AS (`+secrettarget.GroupReferenceEdgesSQL+`),
		reachable(root_id, source_id) AS (
			SELECT g.id::text, g.id::text FROM unnest($1::uuid[]) AS g(id)
			UNION
			SELECT r.root_id, e.source_id FROM reachable r JOIN edges e ON e.dependent_id = r.source_id
		)
		SELECT DISTINCT r.root_id, fact.value #>> '{}'
		FROM reachable r
		JOIN device_group_rules rule ON rule.group_id::text = r.source_id
		CROSS JOIN LATERAL jsonb_path_query(rule.rule, '$.**.predicate.fact') AS fact(value)`, ids)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var rootID, fact string
		if err := rows.Scan(&rootID, &fact); err != nil {
			return ErrUnavailable
		}
		if idx, ok := byID[rootID]; ok && FactDeviceReported(fact, adminAttrs) {
			items[idx].DeviceReportedMembership = true
		}
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// ruleUsesFact reports whether any predicate in the rule tree satisfies match.
func ruleUsesFact(rule Rule, match func(Predicate) bool) bool {
	if rule.Predicate != nil {
		return match(*rule.Predicate)
	}
	if rule.Not != nil {
		return ruleUsesFact(*rule.Not, match)
	}
	for _, child := range rule.All {
		if ruleUsesFact(child, match) {
			return true
		}
	}
	for _, child := range rule.Any {
		if ruleUsesFact(child, match) {
			return true
		}
	}
	return false
}

// A rule that depends on external groups is held when its one configured
// provider has no current snapshot. This keeps the prior group revision
// authoritative during provider outage or staleness instead of inferring an
// absent membership fact.
// Resolve the one usable snapshot inside the rule's transaction. Its pointer,
// receipt and connection are all cohort sources; the membership read needs
// only the resulting immutable snapshot ID, never Settings credentials.
func externalGroupSnapshot(ctx context.Context, tx pgx.Tx, now time.Time, validUntil ...*time.Time) (*uuid.UUID, error) {
	var snapshotID *uuid.UUID
	var deadline *time.Time
	var configurations int
	err := tx.QueryRow(ctx, `SELECT snapshot.id, snapshot.retrieved_at + interval '72 hours', count(*) OVER ()
FROM external_device_metadata_provider_configurations AS configuration
LEFT JOIN LATERAL (
    SELECT run.id, run.outcome, run.snapshot_id
    FROM external_device_metadata_sync_runs AS run
    WHERE run.provider_configuration_id=configuration.id
      AND (run.connection_id = configuration.connection_id OR (run.connection_id IS NULL AND configuration.connection_id IS NULL))
    ORDER BY run.finished_at DESC, run.id DESC
    LIMIT 1
) AS latest ON true
LEFT JOIN external_device_metadata_snapshots AS snapshot
  ON snapshot.id = configuration.current_snapshot_id AND snapshot.provider_configuration_id = configuration.id
 AND snapshot.sync_run_id = latest.id AND snapshot.id = latest.snapshot_id AND latest.outcome = 'succeeded'
 AND snapshot.retrieved_at >= $1::timestamptz - interval '72 hours'
WHERE configuration.enabled LIMIT 1`, now).Scan(&snapshotID, &deadline, &configurations)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	if configurations != 1 {
		return nil, nil
	}
	if deadline != nil && len(validUntil) > 0 {
		earlierBoundary(validUntil[0], *deadline, now)
	}
	return snapshotID, nil
}
