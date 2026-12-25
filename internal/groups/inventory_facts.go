package groups

// Inventory-wide rule facts (#1570): device name, serial number and migration
// wave, storage, agent presence, posture verdict and per-rule result, installed casks, open
// vulnerabilities and custom attribute values. Each fact is read from the
// stored observation the device record shows for it. A reading that is
// missing, stale, ambiguous or not supported for the subject is unknown, so
// neither a positive predicate nor its negation can match it by accident.
//
// A new fact also needs its read authority (factReadCapabilities) and, for any
// table it is read from, a cohort source (internal/mdm/cohort). Each is checked
// for the whole vocabulary by a test.

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// migrationWaveFact is true for a subject whose serial_number fact is in the
// wave's device list (#4377). Its value is the wave ID.
const migrationWaveFact = "migration_wave"

// CustomAttributeFactPrefix names a custom attribute fact; the rest of the
// fact is the attribute's definition ID.
const CustomAttributeFactPrefix = secrettarget.CustomAttributeFactPrefix

// gigabyte is Apple's base-10 storage unit: DeviceInformation reports
// DeviceCapacity and AvailableDeviceCapacity in GB on iOS and macOS 12 or
// later, and the agent's byte counts are converted to the same unit.
const gigabyte = 1e9

// PredicateChoice is one value a fact or its parameter accepts, with its
// plain label.
type PredicateChoice struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// PredicateParameter describes the predicate's package field when a fact
// needs a second operand: a package for a version comparison, or the posture
// rule whose result is compared.
type PredicateParameter struct {
	Label string `json:"label"`
	// Operators lists the operators that carry the parameter.
	Operators []string `json:"operators"`
	// Choices is empty when the parameter is free text.
	Choices []PredicateChoice `json:"choices"`
}

var (
	textOperators     = append([]string{"equals", "not_equals", "contains", "not_contains", "starts_with", "ends_with"}, extendedTextOperators...)
	numericOperators  = []string{"less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal"}
	booleanChoices    = []PredicateChoice{{Value: "true", Label: "Yes"}, {Value: "false", Label: "No"}}
	postureVerdicts   = []PredicateChoice{{Value: "compliant", Label: "Compliant"}, {Value: "non-compliant", Label: "Non-compliant"}, {Value: "stale", Label: "Stale"}, {Value: "unknown", Label: "Unknown"}}
	postureRuleStates = append(append([]PredicateChoice{}, postureVerdicts...),
		PredicateChoice{Value: "excepted", Label: "Excepted"}, PredicateChoice{Value: "not-applicable", Label: "Not applicable"},
		PredicateChoice{Value: "switched-off", Label: "Switched off"}, PredicateChoice{Value: "evaluation-error", Label: "Not evaluated"})
	vulnerabilitySeverities = []PredicateChoice{{Value: "any", Label: "Any severity"}, {Value: "low", Label: "Low or higher"}, {Value: "medium", Label: "Medium or higher"}, {Value: "high", Label: "High or higher"}, {Value: "critical", Label: "Critical"}}
	postureRuleIDPattern    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	gigabytesPattern        = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})(\.[0-9]{1,3})?$`)
	integerPattern          = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,15})$`)
)

// inventoryPredicateOptions is the inventory-wide vocabulary. Custom
// attribute facts are added per published definition by RuleOptions.
var inventoryPredicateOptions = informationOptions([]PredicateOption{
	{Fact: "device_name", Operators: textOperators, Label: "Device name", Category: "Device", ValueKind: "text", Source: "Agent: the endpoint's name. MDM-only device: DeviceInformation DeviceName."},
	{Fact: "serial_number", Operators: textOperators, Label: "Serial number", Category: "Device", ValueKind: "text", Source: "MDM enrolment, or a unique agent report if no enrolment has that serial."},
	{Fact: migrationWaveFact, Operators: []string{"equals", "not_equals"}, Label: "Migration wave", Category: "Device", ValueKind: "choice", Choices: []PredicateChoice{}, Source: "The device's serial number, as the Serial number fact reads it, against the wave's device list. A closed wave keeps matching."},
	{Fact: "agent_present", Operators: []string{"equals"}, Label: "BrewMDM agent installed", Category: "Management", ValueKind: "boolean", Choices: booleanChoices, Source: "An active agent endpoint stands for the device. Unknown for a Mac that is not correlated with one."},
	{Fact: "storage_free_gb", Operators: numericOperators, Label: "Available storage", Category: "Hardware", ValueKind: "number", Unit: "GB", Source: "Agent: device facts (bytes, shown in base-10 GB). MDM-only device: DeviceInformation AvailableDeviceCapacity (GB)."},
	{Fact: "storage_capacity_gb", Operators: numericOperators, Label: "Total storage", Category: "Hardware", ValueKind: "number", Unit: "GB", Source: "Agent: device facts (bytes, shown in base-10 GB). MDM-only device: DeviceInformation DeviceCapacity (GB)."},
	{Fact: "posture_verdict", Operators: []string{"equals", "not_equals"}, Label: "Posture verdict", Category: "Compliance", ValueKind: "choice", Choices: postureVerdicts, Source: "The posture sweep's recorded verdict, while the sweep keeps it current."},
	{Fact: "posture_rule", Operators: []string{"equals", "not_equals"}, Label: "Posture rule result", Category: "Compliance", ValueKind: "choice", Choices: postureRuleStates, Parameter: &PredicateParameter{Label: "Posture rule", Operators: []string{"equals", "not_equals"}, Choices: []PredicateChoice{}}, Source: "The posture sweep's recorded result for each rule, while the sweep keeps it current."},
	{Fact: "installed_cask", Operators: []string{"present", "absent", "version_equals", "version_not_equals"}, Label: "Installed cask", Category: "Software", ValueKind: "package", Parameter: &PredicateParameter{Label: "Cask", Operators: []string{"version_equals", "version_not_equals"}, Choices: []PredicateChoice{}}, Source: "The agent's current Homebrew inventory."},
	{Fact: "open_vulnerability", Operators: []string{"present", "absent"}, Label: "Open vulnerability", Category: "Software", ValueKind: "choice", Choices: vulnerabilitySeverities, Source: "The latest advisory refresh of the current Homebrew inventory. Absence needs a current refresh that assessed every installed package."},
})

// severityRankSQL ranks a finding's severity as text from either provider:
// 0 unrated to 4 critical.
const severityRankSQL = `CASE upper(btrim(finding.severity)) WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'MODERATE' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END`

func severityThreshold(value string) (int, bool) {
	switch value {
	case "any":
		return 0, true
	case "low":
		return 1, true
	case "medium":
		return 2, true
	case "high":
		return 3, true
	case "critical":
		return 4, true
	default:
		return 0, false
	}
}

func choiceAllowed(choices []PredicateChoice, value string) bool {
	for _, choice := range choices {
		if choice.Value == value {
			return true
		}
	}
	return false
}

// VulnerabilityFacts summarises the open findings of a device's current
// Homebrew inventory in the latest advisory refresh.
type VulnerabilityFacts struct {
	// HighestSeverity is the highest severity rank among open findings
	// (0 unrated to 4 critical), or -1 when there are none.
	HighestSeverity int
	// Incomplete means part of the inventory was not assessed (no advisory
	// mapping, no version, provider unavailable or assessment disabled), so no
	// finding cannot prove absence.
	Incomplete bool
}

// CustomAttributeReading is one device's reading of one published custom
// attribute definition. State is reported, absent (the device's collection
// ran after the definition was published and returned no value) or unknown
// (for example null or not yet collected), stale, or unsupported.
type CustomAttributeReading struct {
	State     string
	ValueType string
	Value     json.RawMessage
}

func validInventoryPredicate(predicate Predicate) (valid, handled bool) {
	if strings.HasPrefix(predicate.Fact, CustomAttributeFactPrefix) {
		return validCustomAttributePredicate(predicate), true
	}
	if _, kind := informationPredicate(predicate.Fact); kind != "" {
		return validInformationPredicate(predicate, kind), true
	}
	switch predicate.Fact {
	case "device_name", "serial_number":
		return predicate.Package == "", true
	case migrationWaveFact:
		return predicate.Package == "" && canonicalid.Valid(predicate.Value), true
	case "agent_present":
		return predicate.Package == "" && (predicate.Value == "true" || predicate.Value == "false"), true
	case "storage_free_gb", "storage_capacity_gb":
		return predicate.Package == "" && gigabytesPattern.MatchString(predicate.Value), true
	case "posture_verdict":
		return predicate.Package == "" && choiceAllowed(postureVerdicts, predicate.Value), true
	case "posture_rule":
		return postureRuleIDPattern.MatchString(predicate.Package) && choiceAllowed(postureRuleStates, predicate.Value), true
	case "installed_cask":
		if predicate.Op == "present" || predicate.Op == "absent" {
			return predicate.Package == "", true
		}
		return predicate.Package != "" && len(predicate.Package) <= 256 && !strings.ContainsRune(predicate.Package, '\x00'), true
	case "open_vulnerability":
		_, ok := severityThreshold(predicate.Value)
		return predicate.Package == "" && ok, true
	}
	return false, false
}

func customAttributeDefinitionID(fact string) (string, bool) {
	id := strings.TrimPrefix(fact, CustomAttributeFactPrefix)
	return id, canonicalid.Valid(id)
}

// validCustomAttributePredicate checks the predicate's shape. Whether the
// operator suits the definition's value type is decided when the rule is
// evaluated, against the definitions published then: an unsuitable pair is
// unknown, never a match.
func validCustomAttributePredicate(predicate Predicate) bool {
	if _, ok := customAttributeDefinitionID(predicate.Fact); !ok || predicate.Package != "" {
		return false
	}
	if predicate.Op == "present" || predicate.Op == "absent" {
		return predicate.Value == ""
	}
	if predicate.Value == "" || len(predicate.Value) > 256 || strings.ContainsRune(predicate.Value, '\x00') {
		return false
	}
	switch predicate.Op {
	case "equals", "not_equals", "contains", "not_contains":
		return true
	case "one_of", "matches":
		return validExtendedTextValue(predicate)
	case "less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal":
		if integerPattern.MatchString(predicate.Value) {
			return true
		}
		_, err := time.Parse(time.RFC3339, predicate.Value)
		return err == nil
	}
	return false
}

func customAttributeOperators(valueType string) []string {
	switch valueType {
	case "string":
		return append([]string{"equals", "not_equals", "contains", "not_contains", "present", "absent"}, extendedTextOperators...)
	case "integer":
		return []string{"equals", "not_equals", "less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal", "present", "absent"}
	case "boolean":
		return []string{"equals", "present", "absent"}
	case "date-time":
		return []string{"less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal", "present", "absent"}
	}
	return nil
}

func customAttributeOption(definition protocol.CustomAttributeDefinitionV1) PredicateOption {
	option := PredicateOption{Fact: CustomAttributeFactPrefix + definition.DefinitionID, Operators: customAttributeOperators(definition.ValueType), Label: definition.Name, Category: "Custom attributes", ValueKind: definition.ValueType, Choices: []PredicateChoice{}, ValuelessOperators: []string{"present", "absent"}, Source: "The value the agent last reported for this custom attribute."}
	if definition.ValueType == "boolean" {
		option.Choices = booleanChoices
	}
	return option
}

// matchInventoryPredicate evaluates the inventory-wide facts; handled is
// false for every other fact.
func matchInventoryPredicate(predicate Predicate, facts CurrentFacts) (matchResult, bool) {
	if strings.HasPrefix(predicate.Fact, CustomAttributeFactPrefix) {
		return matchCustomAttribute(predicate, facts), true
	}
	if key, kind := informationPredicate(predicate.Fact); kind != "" {
		return matchInformationPredicate(facts.mdmInformationValues[key], predicate, kind), true
	}
	switch predicate.Fact {
	case "device_name":
		return matchText(facts.DeviceName, predicate), true
	case "serial_number":
		return matchText(facts.SerialNumber, predicate), true
	case migrationWaveFact:
		return matchMigrationWave(predicate, facts), true
	case "agent_present":
		if facts.AgentPresent == nil {
			return matchUnknown, true
		}
		return matchBool(strconv.FormatBool(*facts.AgentPresent) == predicate.Value), true
	case "storage_free_gb":
		return matchNumber(facts.StorageFreeGB, predicate), true
	case "storage_capacity_gb":
		return matchNumber(facts.StorageCapacityGB, predicate), true
	case "posture_verdict":
		if !choiceAllowed(postureVerdicts, facts.PostureVerdict) {
			return matchUnknown, true // an evaluation error is no verdict
		}
		return matchState(facts.PostureVerdict, predicate), true
	case "posture_rule":
		if facts.PostureRules == nil {
			return matchUnknown, true
		}
		return matchState(facts.PostureRules[predicate.Package], predicate), true
	case "installed_cask":
		return matchPackages(predicate, facts.CasksKnown, facts.Casks), true
	case "open_vulnerability":
		return matchVulnerability(predicate, facts.Vulnerabilities), true
	}
	return matchUnknown, false
}

// matchMigrationWave tests the serial number against the wave's list, which
// holds upper-case serial numbers. An unknown serial number is unknown, so
// "not equals" cannot take in a device nothing has identified.
func matchMigrationWave(predicate Predicate, facts CurrentFacts) matchResult {
	serials, read := facts.migrationWaves[predicate.Value]
	if facts.SerialNumber == "" || !read {
		return matchUnknown
	}
	return matchState(strconv.FormatBool(serials[strings.ToUpper(facts.SerialNumber)]), Predicate{Op: predicate.Op, Value: "true"})
}

// readMigrationWaves reads the device list of each wave the rule names, open or
// closed.
func readMigrationWaves(ctx context.Context, tx pgx.Tx, rule Rule) (map[string]map[string]bool, error) {
	ids := migrationWaveReferences(rule)
	if len(ids) == 0 {
		return nil, nil
	}
	waves := make(map[string]map[string]bool, len(ids))
	requested := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		parsed, err := canonicalid.Read(id)
		if err != nil {
			return nil, ErrInvalid
		}
		waves[id] = map[string]bool{}
		requested = append(requested, parsed)
	}
	rows, err := tx.Query(ctx, `SELECT wave_id::text,serial_number FROM mdm_migration_wave_devices WHERE wave_id=ANY($1::uuid[])`, requested)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	var wave, serial string
	if _, err := pgx.ForEachRow(rows, []any{&wave, &serial}, func() error {
		waves[wave][serial] = true
		return nil
	}); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	return waves, nil
}

func matchBool(value bool) matchResult {
	if value {
		return matchTrue
	}
	return matchFalse
}

func matchState(state string, predicate Predicate) matchResult {
	if state == "" {
		return matchUnknown
	}
	if predicate.Op == "not_equals" {
		return matchBool(state != predicate.Value)
	}
	return matchBool(state == predicate.Value)
}

// matchText compares case-insensitively, as device names and serial numbers
// are typed by people. An unreported value is unknown.
func matchText(value string, predicate Predicate) matchResult {
	if value == "" {
		return matchUnknown
	}
	left, right := strings.ToLower(value), strings.ToLower(predicate.Value)
	switch predicate.Op {
	case "equals":
		return matchBool(left == right)
	case "not_equals":
		return matchBool(left != right)
	case "contains":
		return matchBool(strings.Contains(left, right))
	case "not_contains":
		return matchBool(!strings.Contains(left, right))
	case "starts_with":
		return matchBool(strings.HasPrefix(left, right))
	case "ends_with":
		return matchBool(strings.HasSuffix(left, right))
	default:
		return matchExtendedText(value, predicate)
	}
}

func matchNumber(value *float64, predicate Predicate) matchResult {
	if value == nil || math.IsNaN(*value) || math.IsInf(*value, 0) {
		return matchUnknown
	}
	limit, err := strconv.ParseFloat(predicate.Value, 64)
	if err != nil {
		return matchUnknown
	}
	return compareOrdered(compareFloat(*value, limit), predicate.Op)
}

func compareFloat(left, right float64) int {
	switch {
	case left < right:
		return -1
	case left > right:
		return 1
	default:
		return 0
	}
}

func compareOrdered(comparison int, operator string) matchResult {
	switch operator {
	case "equals":
		return matchBool(comparison == 0)
	case "not_equals":
		return matchBool(comparison != 0)
	case "less_than":
		return matchBool(comparison < 0)
	case "less_than_or_equal":
		return matchBool(comparison <= 0)
	case "greater_than":
		return matchBool(comparison > 0)
	case "greater_than_or_equal":
		return matchBool(comparison >= 0)
	}
	return matchUnknown
}

// matchPackages is the installed-package semantics, shared by formulae and
// casks: presence, absence and installed version, unknown without inventory.
// An installation whose version was not reported has the version "" here: it
// is present, and its version is unknown.
func matchPackages(predicate Predicate, known bool, packages map[string][]string) matchResult {
	if !known {
		return matchUnknown
	}
	versions, present := packages[packageIdentity(predicate)]
	switch predicate.Op {
	case "present":
		return matchBool(present)
	case "absent":
		return matchBool(!present)
	case "version_equals":
		switch {
		case slices.Contains(versions, predicate.Value):
			return matchTrue
		case slices.Contains(versions, ""):
			return matchUnknown
		}
		return matchFalse
	case "version_not_equals":
		switch {
		case !present || slices.Contains(versions, predicate.Value):
			return matchFalse
		case slices.Contains(versions, ""):
			return matchUnknown
		}
		return matchTrue
	}
	return matchFalse
}

func packageIdentity(predicate Predicate) string {
	if predicate.Package != "" {
		return predicate.Package
	}
	return predicate.Value
}

func matchVulnerability(predicate Predicate, facts *VulnerabilityFacts) matchResult {
	threshold, ok := severityThreshold(predicate.Value)
	if facts == nil || !ok {
		return matchUnknown
	}
	found := facts.HighestSeverity >= threshold
	if !found && facts.Incomplete {
		// Part of the inventory was not assessed: no finding proves nothing.
		return matchUnknown
	}
	if predicate.Op == "absent" {
		return matchBool(!found)
	}
	return matchBool(found)
}

func matchCustomAttribute(predicate Predicate, facts CurrentFacts) matchResult {
	id, ok := customAttributeDefinitionID(predicate.Fact)
	if !ok || facts.CustomAttributes == nil {
		return matchUnknown
	}
	reading, published := facts.CustomAttributes[id]
	if !published {
		// The definition is not in the published set: unsupported.
		return matchUnknown
	}
	switch reading.State {
	case "absent":
		switch predicate.Op {
		case "present":
			return matchFalse
		case "absent":
			return matchTrue
		}
		// A comparison with no value is unknown, so a negated comparison
		// cannot turn a missing value into membership.
		return matchUnknown
	case "reported":
	default:
		return matchUnknown
	}
	switch predicate.Op {
	case "present":
		return matchTrue
	case "absent":
		return matchFalse
	}
	switch reading.ValueType {
	case "string":
		var value string
		if json.Unmarshal(reading.Value, &value) != nil || value == "" {
			return matchUnknown
		}
		if slices.Contains(customAttributeOperators("string"), predicate.Op) {
			return matchText(value, predicate)
		}
	case "integer":
		var number json.Number
		decoder := json.NewDecoder(strings.NewReader(string(reading.Value)))
		decoder.UseNumber()
		if decoder.Decode(&number) != nil {
			return matchUnknown
		}
		value, err := strconv.ParseInt(number.String(), 10, 64)
		limit, limitErr := strconv.ParseInt(predicate.Value, 10, 64)
		if err != nil || limitErr != nil {
			return matchUnknown
		}
		comparison := 0
		if value < limit {
			comparison = -1
		} else if value > limit {
			comparison = 1
		}
		return compareOrdered(comparison, predicate.Op)
	case "boolean":
		var value bool
		if json.Unmarshal(reading.Value, &value) != nil || (predicate.Value != "true" && predicate.Value != "false") {
			return matchUnknown
		}
		if predicate.Op == "equals" {
			return matchBool(strconv.FormatBool(value) == predicate.Value)
		}
	case "date-time":
		var raw string
		if json.Unmarshal(reading.Value, &raw) != nil {
			return matchUnknown
		}
		value, err := time.Parse(time.RFC3339, raw)
		limit, limitErr := time.Parse(time.RFC3339, predicate.Value)
		if err != nil || limitErr != nil || predicate.Op == "equals" || predicate.Op == "not_equals" {
			return matchUnknown
		}
		return compareOrdered(value.Compare(limit), predicate.Op)
	}
	// The operator does not suit the definition's value type.
	return matchUnknown
}

// WithPostureRules returns options whose posture rule parameter offers the
// given rules. groups cannot import the posture package (posture reads group
// membership), so the caller supplies the posture vocabulary.
func WithPostureRules(options []PredicateOption, rules []PredicateChoice) []PredicateOption {
	result := make([]PredicateOption, 0, len(options))
	for _, option := range options {
		copied := copyPredicateOption(option)
		if copied.Fact == "posture_rule" && copied.Parameter != nil {
			copied.Parameter.Choices = append([]PredicateChoice{}, rules...)
		}
		result = append(result, copied)
	}
	return result
}

// factReadCapabilities names the capability that reads each fact of the static
// vocabulary outside a rule. Every ddm.* fact is read with the device record.
var factReadCapabilities = map[string]authz.Capability{
	"platform": authz.FleetRead, "liveness": authz.FleetRead, "policy_revision": authz.FleetRead, "policy_conformance": authz.FleetRead,
	"hardware_model": authz.FleetRead, "architecture": authz.FleetRead, "os_version": authz.FleetRead, "last_seen_age": authz.FleetRead,
	"enrolment_age": authz.FleetRead, "installed_package": authz.FleetRead,
	"supervised": authz.FleetRead, "enrolment_type": authz.FleetRead, "ade_enrolled": authz.FleetRead,
	"filevault_on": authz.FleetRead, "installed_app": authz.FleetRead,
	"device_name": authz.FleetRead, "serial_number": authz.FleetRead, migrationWaveFact: authz.FleetRead, "agent_present": authz.FleetRead, "storage_free_gb": authz.FleetRead,
	"storage_capacity_gb": authz.FleetRead, "posture_verdict": authz.FleetRead, "posture_rule": authz.FleetRead, "installed_cask": authz.FleetRead,
	// Directory group membership is served with the external device metadata.
	"external_group":        authz.FleetMetadataRead,
	directoryGroupFact:      authz.FleetMetadataRead,
	directoryDepartmentFact: authz.FleetMetadataRead,
	directoryTitleFact:      authz.FleetMetadataRead,
	deviceGroupFact:         authz.DeviceGroupsRead,
	"custodian":             authz.FleetMetadataRead,
	"asset_tag":             authz.FleetMetadataRead,
	"department":            authz.FleetMetadataRead,
	"location":              authz.FleetMetadataRead,
	"notes":                 authz.FleetMetadataRead,
	"ring":                  authz.FleetRingRead,
	"open_vulnerability":    authz.VulnerabilitiesRead,
}

// factReadCapability is the capability that reads a fact outside a rule. A
// fact without one is not readable through a rule either.
func factReadCapability(fact string) (authz.Capability, bool) {
	switch {
	case strings.HasPrefix(fact, CustomAttributeFactPrefix):
		return authz.CustomAttributesRead, true
	case strings.HasPrefix(fact, "ddm."):
		return authz.FleetRead, true
	case purchaseDetailKind(fact) != "", fact == tagsFact:
		return authz.FleetMetadataRead, true
	}
	if _, kind := informationPredicate(fact); kind != "" {
		return authz.FleetRead, true
	}
	capability, ok := factReadCapabilities[fact]
	return capability, ok
}

// ruleReader resolves what the actor may read, in the caller's snapshot.
func ruleReader(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time) (func(fact string) bool, error) {
	userID, err := canonicalid.Read(actor.UserID)
	if err != nil {
		return nil, ErrForbidden
	}
	var principal auth.Principal
	if actor.AgentGrant != nil {
		// A grant carries one operation; its issuer's current capabilities bound
		// what that operation may disclose.
		if err = auth.RequireAgentGrant(ctx, tx, actor, actor.AgentGrant.Capability, false); err == nil {
			principal, err = auth.ResolveActiveUserPrincipal(ctx, tx, userID, auth.LockNone)
		}
	} else {
		sessionID, parseErr := canonicalid.Read(actor.ID)
		if parseErr != nil || actor.Scope != authz.GeneralSession {
			return nil, ErrForbidden
		}
		principal, err = auth.ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, auth.LockNone)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return nil, ErrForbidden
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	return func(fact string) bool {
		capability, ok := factReadCapability(fact)
		return ok && principal.HasCompleteCapability(capability)
	}, nil
}

// requireRuleReads refuses a rule that asks about a fact the actor may not
// read: a rule answers for every device, so its members, or the counts of a
// preview, disclose the fact.
func requireRuleReads(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time, rule Rule) error {
	readable, err := ruleReader(ctx, tx, actor, now)
	if err != nil {
		return err
	}
	if ruleUsesFact(rule, func(predicate Predicate) bool { return !readable(predicate.Fact) }) {
		return ErrForbidden
	}
	return nil
}

// RuleOptions is the rule editor's vocabulary for the actor: the static facts
// with the given posture rules, and one fact per custom attribute definition in
// the published set, without the facts the actor may not read.
func (service *Service) RuleOptions(ctx context.Context, userIDString, sessionIDString string, postureRules []PredicateChoice) ([]PredicateOption, error) {
	if !service.valid() || ctx == nil {
		return nil, ErrInvalid
	}
	actor := auth.ReadActor(ctx, userIDString, sessionIDString)
	options := []PredicateOption{}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireRead(ctx, tx, actor, now); err != nil {
			return err
		}
		readable, err := ruleReader(ctx, tx, actor, now)
		if err != nil {
			return err
		}
		for _, option := range WithPostureRules(PredicateOptions(), postureRules) {
			if !readable(option.Fact) {
				continue
			}
			if option.Fact == directoryGroupFact {
				option.Choices, err = directoryGroupChoices(ctx, tx)
				if err != nil {
					return err
				}
			}
			if option.Fact == migrationWaveFact {
				option.Choices, err = migrationWaveChoices(ctx, tx)
				if err != nil {
					return err
				}
			}
			options = append(options, option)
		}
		if !readable(CustomAttributeFactPrefix) {
			return nil
		}
		var raw []byte
		var adminIDs []string
		err = tx.QueryRow(ctx, `SELECT canonical_document,admin_definition_ids::text[] FROM custom_attribute_definition_sets ORDER BY revision DESC LIMIT 1`).Scan(&raw, &adminIDs)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return ErrUnavailable
		}
		set, err := protocol.DecodeCustomAttributeDefinitionsV1(raw)
		if err != nil {
			return ErrUnavailable
		}
		for _, definition := range set.Definitions {
			option := customAttributeOption(definition)
			if slices.Contains(adminIDs, definition.DefinitionID) {
				option.Source = "The value an admin set for this device."
			}
			options = append(options, option)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return options, nil
}

// inventoryNeeds names the extra reads a rule's predicates require.
type inventoryNeeds struct {
	vulnerabilities, posture, mdmInformation, agentPresence, storage bool
	extraMDMInformation                                              bool
	// packages and casks hold the identities the rule names.
	packages, casks []string
	// customAttributes holds the definition IDs the rule reads.
	customAttributes []string
}

func ruleInventoryNeeds(rule Rule) inventoryNeeds {
	needs := inventoryNeeds{packages: []string{}}
	ruleUsesFact(rule, func(p Predicate) bool {
		switch p.Fact {
		case "installed_package":
			needs.packages = append(needs.packages, packageIdentity(p))
		case "installed_cask":
			needs.casks = append(needs.casks, packageIdentity(p))
		case "open_vulnerability":
			needs.vulnerabilities = true
		case "posture_verdict", "posture_rule":
			needs.posture = true
		case "agent_present":
			needs.agentPresence = true
		case "device_name", "serial_number", migrationWaveFact:
			needs.mdmInformation = true
		case "storage_free_gb", "storage_capacity_gb":
			needs.mdmInformation, needs.storage = true, true
		default:
			if _, kind := informationPredicate(p.Fact); kind != "" {
				needs.extraMDMInformation = true
			}
			if strings.HasPrefix(p.Fact, CustomAttributeFactPrefix) {
				if id, ok := customAttributeDefinitionID(p.Fact); ok && !slices.Contains(needs.customAttributes, id) {
					needs.customAttributes = append(needs.customAttributes, id)
				}
			}
		}
		return false // visit every predicate
	})
	return needs
}

// postureLimits bounds the age of the server's own readings. A posture verdict
// is renewed by every sweep, so one older than the age at which the sweep calls
// its evidence stale is stale itself. A vulnerability refresh proves something
// for the catalogue age, as it does to the posture rule that reads it.
var postureLimits = sync.OnceValues(adminapi.PostureLimitsV1)

func gigabytesFromBytes(raw *string) *float64 {
	if raw == nil {
		return nil
	}
	bytes, err := strconv.ParseUint(*raw, 10, 64)
	if err != nil {
		return nil
	}
	value := float64(bytes) / gigabyte
	return &value
}

// A package's identity is its token, after its tap when it has one, so one
// identity can name both a formula and a cask. A formula carries its installed
// versions; a cask carries one, which is "" when it was not reported. The shapes
// are those inventory.normalizedPackages stores.
const (
	packageIdentitySQL          = `CASE WHEN package.tap_key='' THEN package.token ELSE package.tap_key || '/' || package.token END`
	packageInstalledVersionsSQL = `(SELECT COALESCE(package.facts->>'installedVersion','') AS version WHERE package.kind='cask'
		UNION ALL
		SELECT item.value->>'version' FROM jsonb_array_elements(CASE WHEN jsonb_typeof(package.facts->'installed')='array' THEN package.facts->'installed' ELSE '[]'::jsonb END) AS item(value)
		WHERE package.kind='formula' AND item.value->>'version'<>'')`
)

// readEndpointCasks returns which of the named casks each active endpoint has
// in its current Homebrew inventory, keyed like installed_package identities.
func readEndpointCasks(ctx context.Context, tx pgx.Tx, identities []string, subjects []uuid.UUID) (map[uuid.UUID]map[string][]string, error) {
	rows, err := tx.Query(ctx, `SELECT package.device_id,`+packageIdentitySQL+`,installed.version
		FROM device_homebrew_inventory_current_packages AS package
		JOIN managed_endpoints AS endpoint ON endpoint.id=package.device_id AND endpoint.status='active'
		CROSS JOIN LATERAL `+packageInstalledVersionsSQL+` AS installed
		WHERE package.kind='cask' AND `+packageIdentitySQL+`=ANY($1::text[]) AND ($2::uuid[] IS NULL OR package.device_id=ANY($2::uuid[]))`, identities, subjects)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	defer rows.Close()
	result := map[uuid.UUID]map[string][]string{}
	for rows.Next() {
		var id uuid.UUID
		var identity, version string
		if err := rows.Scan(&id, &identity, &version); err != nil {
			return nil, verdictReadFailure{cause: err}
		}
		if result[id] == nil {
			result[id] = map[string][]string{}
		}
		result[id][identity] = append(result[id][identity], version)
	}
	if err := rows.Err(); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	return result, nil
}

type vulnerabilityReading struct {
	facts       VulnerabilityFacts
	completedAt time.Time
}

// readEndpointVulnerabilities summarises the latest advisory refresh's
// findings for each endpoint's current inventory observation. An endpoint the
// refresh did not assess at its current observation is absent: unknown. Only a
// package the refresh looked up, with or without findings, is assessed.
func readEndpointVulnerabilities(ctx context.Context, tx pgx.Tx, subjects []uuid.UUID) (map[uuid.UUID]vulnerabilityReading, error) {
	rows, err := tx.Query(ctx, `WITH latest AS (SELECT id,completed_at FROM advisory_refreshes ORDER BY completed_at DESC,id DESC LIMIT 1)
		SELECT head.device_id,latest.completed_at,
			bool_or(assessment.assessment_state NOT IN ('zero-findings','findings'))
			OR EXISTS (SELECT 1 FROM device_homebrew_inventory_current_packages AS package
				WHERE package.device_id=head.device_id
				AND NOT EXISTS (SELECT 1 FROM advisory_package_assessments AS assessed
					WHERE assessed.refresh_id=latest.id AND assessed.device_id=head.device_id AND assessed.observation_id=head.observation_id
					AND assessed.kind=package.kind AND assessed.tap_key=package.tap_key AND assessed.token=package.token)),
			COALESCE(max(CASE WHEN finding.advisory_id IS NOT NULL THEN `+severityRankSQL+` END), -1)
		FROM latest
		JOIN advisory_package_assessments AS assessment ON assessment.refresh_id=latest.id
		JOIN device_homebrew_inventory_heads AS head ON head.device_id=assessment.device_id AND head.observation_id=assessment.observation_id
		LEFT JOIN advisory_findings AS finding ON finding.refresh_id=assessment.refresh_id AND finding.device_id=assessment.device_id
			AND finding.observation_id=assessment.observation_id AND finding.kind=assessment.kind AND finding.tap_key=assessment.tap_key
			AND finding.token=assessment.token AND finding.installed_version=assessment.installed_version
		WHERE $1::uuid[] IS NULL OR head.device_id=ANY($1::uuid[])
		GROUP BY head.device_id,head.observation_id,latest.id,latest.completed_at`, subjects)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	defer rows.Close()
	result := map[uuid.UUID]vulnerabilityReading{}
	for rows.Next() {
		var id uuid.UUID
		var reading vulnerabilityReading
		if err := rows.Scan(&id, &reading.completedAt, &reading.facts.Incomplete, &reading.facts.HighestSeverity); err != nil {
			return nil, verdictReadFailure{cause: err}
		}
		result[id] = reading
	}
	if err := rows.Err(); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	return result, nil
}

type postureReading struct {
	verdict     string
	rules       map[string]string
	evaluatedAt time.Time
}

func (facts *CurrentFacts) loadPosture(readings map[uuid.UUID]postureReading, id uuid.UUID, opts verdictReadOptions, now time.Time, limit time.Duration) {
	if reading, ok := readings[id]; ok {
		if opts.current(reading.evaluatedAt, now, limit) {
			facts.PostureVerdict, facts.PostureRules = reading.verdict, reading.rules
		} else {
			facts.postureReason = reasonStale
		}
	}
}

// postureReadingSQL reads the posture sweep's recorded verdict and rule
// results for enabled device-channel enrolments. evaluated_at is NULL for a
// verdict no sweep has renewed, or that was evaluated for an earlier
// authentication generation of the channel: neither is a reading.
const postureReadingSQL = `SELECT %s,verdict.state,CASE WHEN device.authentication_generation=verdict.authentication_generation THEN verdict.evaluated_at END,
		COALESCE((SELECT jsonb_object_agg(result.rule_id,result.state) FROM posture_rule_result_states AS result WHERE result.enrolment_id=verdict.enrolment_id), '{}'::jsonb)
	FROM posture_verdict_states AS verdict
	JOIN mdm_enrolments AS enrolment ON enrolment.id=verdict.enrolment_id AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL
	JOIN mdm_devices AS device ON device.device_channel_id=enrolment.device_channel_id`

// readEndpointPosture maps each active endpoint to the posture of the MDM
// enrolment it is linked to by a verified correlation. An endpoint correlated
// with more than one enrolment is ambiguous and left out: unknown.
func readEndpointPosture(ctx context.Context, tx pgx.Tx, subjects []uuid.UUID) (map[uuid.UUID]postureReading, error) {
	rows, err := tx.Query(ctx, strings.Replace(postureReadingSQL, "%s", "correlation.agent_device_id", 1)+`
	JOIN mdm_agent_device_correlations AS correlation ON correlation.device_channel_id=enrolment.device_channel_id AND correlation.status='verified'
	JOIN managed_endpoints AS endpoint ON endpoint.id=correlation.agent_device_id AND endpoint.status='active'
	WHERE $1::uuid[] IS NULL OR endpoint.id=ANY($1::uuid[])`, subjects)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	return scanPosture(rows)
}

func readEnrolmentPosture(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID) (map[uuid.UUID]postureReading, error) {
	rows, err := tx.Query(ctx, strings.Replace(postureReadingSQL, "%s", "verdict.enrolment_id", 1)+` WHERE verdict.enrolment_id=ANY($1::uuid[])`, enrolments)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	return scanPosture(rows)
}

func scanPosture(rows pgx.Rows) (map[uuid.UUID]postureReading, error) {
	defer rows.Close()
	result := map[uuid.UUID]postureReading{}
	seen, ambiguous := map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	for rows.Next() {
		var id uuid.UUID
		var reading postureReading
		var evaluatedAt *time.Time
		var rulesJSON []byte
		if err := rows.Scan(&id, &reading.verdict, &evaluatedAt, &rulesJSON); err != nil {
			return nil, verdictReadFailure{cause: err}
		}
		if json.Unmarshal(rulesJSON, &reading.rules) != nil {
			return nil, ErrUnavailable
		}
		ambiguous[id] = seen[id]
		seen[id] = true
		if evaluatedAt != nil {
			reading.evaluatedAt = *evaluatedAt
			result[id] = reading
		}
	}
	if err := rows.Err(); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	for id, more := range ambiguous {
		if more {
			delete(result, id)
		}
	}
	return result, nil
}

// customAttributeSnapshot is the rule's definitions in the published set and
// every endpoint's stored values of them, read once per evaluation.
type customAttributeSnapshot struct {
	published bool
	requested []string
	// definitions maps each published definition ID the rule reads to its value
	// type and the time it was first published in an unbroken run of sets.
	definitions map[string]customAttributeDefinition
	devices     map[uuid.UUID]*customAttributeDevice
	adminValues map[uuid.UUID]map[string]customAttributeValue
}

type customAttributeDefinition struct {
	valueType      string
	publishedAt    time.Time
	adminSet       bool
	scriptRevision int64
	ordinaryFrom   time.Time
}

// future marks a collection dated after the server accepted it: the device's
// clock was wrong, so the reading proves nothing about now.
type customAttributeDevice struct {
	latestCollected, latestAccepted time.Time
	future                          bool
	values                          map[string]customAttributeValue
}

type customAttributeValue struct {
	valueType   string
	value       json.RawMessage
	collectedAt time.Time
	future      bool
	// scripted marks a value a definition's script computed on the device. It
	// stands on its own run, not on the device's agent report, and stale marks
	// a failed latest run or a script that has changed since.
	scripted, stale bool
	scriptRevision  int64
}

func readCustomAttributes(ctx context.Context, tx pgx.Tx, ids []string, subjectKind string) (customAttributeSnapshot, error) {
	snapshot := customAttributeSnapshot{requested: ids, definitions: map[string]customAttributeDefinition{}, devices: map[uuid.UUID]*customAttributeDevice{}}
	rows, err := tx.Query(ctx, `SELECT canonical_document,created_at,admin_definition_ids::text[] FROM custom_attribute_definition_sets ORDER BY revision DESC`)
	if err != nil {
		return snapshot, verdictReadFailure{cause: err}
	}
	// Walk back from the current set: a definition's publication time is the
	// oldest set in the unbroken run that still carries its type and source.
	open := map[string]bool{}
	first := true
	for rows.Next() {
		var raw []byte
		var createdAt time.Time
		var admins []string
		if err := rows.Scan(&raw, &createdAt, &admins); err != nil {
			rows.Close()
			return snapshot, verdictReadFailure{cause: err}
		}
		set, err := protocol.DecodeCustomAttributeDefinitionsV1(raw)
		if err != nil {
			rows.Close()
			return snapshot, ErrUnavailable
		}
		types := make(map[string]string, len(set.Definitions))
		for _, definition := range set.Definitions {
			types[definition.DefinitionID] = definition.ValueType
		}
		if first {
			first, snapshot.published = false, true
			for _, id := range ids {
				if valueType, ok := types[id]; ok {
					snapshot.definitions[id] = customAttributeDefinition{valueType: valueType, publishedAt: createdAt, adminSet: slices.Contains(admins, id)}
					open[id] = true
				}
			}
			if len(open) == 0 {
				break
			}
			continue
		}
		for id := range open {
			if definition := snapshot.definitions[id]; types[id] != definition.valueType || slices.Contains(admins, id) != definition.adminSet {
				delete(open, id)
				continue
			}
			definition := snapshot.definitions[id]
			definition.publishedAt = createdAt
			snapshot.definitions[id] = definition
		}
		if len(open) == 0 {
			break
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return snapshot, verdictReadFailure{cause: err}
	}
	var adminIDs []string
	for id, definition := range snapshot.definitions {
		if definition.adminSet {
			adminIDs = append(adminIDs, id)
		}
	}
	if len(adminIDs) != 0 {
		snapshot.adminValues, err = readAdminAttributeValues(ctx, tx, adminIDs, subjectKind)
		if err != nil {
			return snapshot, verdictReadFailure{cause: err}
		}
	}
	if subjectKind == "enrolment" || len(snapshot.definitions) == len(adminIDs) {
		return snapshot, nil
	}
	// Script ownership is not in the agent definition document. An ordinary
	// report, including one omitting the attribute, cannot prove a script ran.
	scripts, err := tx.Query(ctx, `SELECT DISTINCT ON (definition_id) definition_id::text, revision, body IS NOT NULL, created_at
		FROM custom_attribute_scripts WHERE definition_id=ANY($1::text[]::uuid[]) ORDER BY definition_id,revision DESC`, ids)
	if err != nil {
		return snapshot, verdictReadFailure{cause: err}
	}
	for scripts.Next() {
		var id string
		var revision int64
		var active bool
		var changed time.Time
		if err := scripts.Scan(&id, &revision, &active, &changed); err != nil {
			scripts.Close()
			return snapshot, verdictReadFailure{cause: err}
		}
		if definition, ok := snapshot.definitions[id]; ok {
			if active {
				definition.scriptRevision = revision
			} else {
				// Retirement is recorded to the second. A fractional report in
				// that second proves neither a new value nor an omission.
				definition.ordinaryFrom = changed.Truncate(time.Second).Add(time.Second)
			}
			snapshot.definitions[id] = definition
		}
	}
	scripts.Close()
	if err := scripts.Err(); err != nil {
		return snapshot, verdictReadFailure{cause: err}
	}
	reports, err := tx.Query(ctx, `SELECT report.device_id,report.collected_at,report.accepted_at,report.collected_at>report.accepted_at
		FROM custom_attribute_reports AS report JOIN managed_endpoints AS endpoint ON endpoint.id=report.device_id AND endpoint.status='active'`)
	if err != nil {
		return snapshot, verdictReadFailure{cause: err}
	}
	for reports.Next() {
		var id uuid.UUID
		device := &customAttributeDevice{values: map[string]customAttributeValue{}}
		if err := reports.Scan(&id, &device.latestCollected, &device.latestAccepted, &device.future); err != nil {
			reports.Close()
			return snapshot, verdictReadFailure{cause: err}
		}
		snapshot.devices[id] = device
	}
	reports.Close()
	if err := reports.Err(); err != nil {
		return snapshot, verdictReadFailure{cause: err}
	}
	values, err := tx.Query(ctx, `SELECT value.device_id,value.definition_id,value.value_type,value.value,value.collected_at,value.collected_at>value.accepted_at,value.source='script',value.stale,COALESCE(value.script_revision,0)
		FROM custom_attribute_values AS value JOIN managed_endpoints AS endpoint ON endpoint.id=value.device_id AND endpoint.status='active'
		WHERE value.definition_id=ANY($1::uuid[])`, ids)
	if err != nil {
		return snapshot, verdictReadFailure{cause: err}
	}
	defer values.Close()
	for values.Next() {
		var id uuid.UUID
		var definitionID, valueType string
		var raw json.RawMessage
		var collectedAt time.Time
		var future, scripted, stale bool
		var revision int64
		if err := values.Scan(&id, &definitionID, &valueType, &raw, &collectedAt, &future, &scripted, &stale, &revision); err != nil {
			return snapshot, verdictReadFailure{cause: err}
		}
		device := snapshot.devices[id]
		if device == nil && scripted {
			// A script's run is its own proof of collection; the device may
			// never have sent an agent report.
			device = &customAttributeDevice{values: map[string]customAttributeValue{}}
			snapshot.devices[id] = device
		}
		if device == nil {
			continue // No recorded report: collection is not proved, so unknown.
		}
		device.values[definitionID] = customAttributeValue{valueType: valueType, value: raw, collectedAt: collectedAt, future: future, scripted: scripted, stale: stale, scriptRevision: revision}
	}
	if err := values.Err(); err != nil {
		return snapshot, verdictReadFailure{cause: err}
	}
	return snapshot, nil
}

func readAdminAttributeValues(ctx context.Context, tx pgx.Tx, ids []string, subjectKind string) (map[uuid.UUID]map[string]customAttributeValue, error) {
	rows, err := tx.Query(ctx, `SELECT subject_id,definition_id,value_type,value FROM custom_attribute_admin_values
		WHERE subject_kind=$1 AND definition_id=ANY($2::uuid[])`, subjectKind, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	values := map[uuid.UUID]map[string]customAttributeValue{}
	for rows.Next() {
		var subject uuid.UUID
		var id string
		var value customAttributeValue
		if err := rows.Scan(&subject, &id, &value.valueType, &value.value); err != nil {
			return nil, err
		}
		if values[subject] == nil {
			values[subject] = map[string]customAttributeValue{}
		}
		values[subject][id] = value
	}
	return values, rows.Err()
}

// readings returns both authored facts and agent observations. An authored
// value lasts until changed or cleared, independent of collection. An agent
// value from an earlier collection than the device's latest is
// stale; a value whose type no longer matches the definition is stale; a
// missing value is absent only when the device collected after the definition
// was published. A collection dated in the future proves nothing. usable, when
// set, also requires a fresh collection.
func (snapshot customAttributeSnapshot) readings(id uuid.UUID, usable func(time.Time) bool, boundary func(time.Time)) map[string]CustomAttributeReading {
	device := snapshot.devices[id]
	readings := make(map[string]CustomAttributeReading, len(snapshot.requested))
	for _, id := range snapshot.requested {
		if _, supported := snapshot.definitions[id]; !supported {
			readings[id] = CustomAttributeReading{State: "unsupported"}
		}
	}
	for definitionID, definition := range snapshot.definitions {
		if definition.adminSet {
			value, stored := snapshot.adminValues[id][definitionID]
			switch {
			case !stored:
				readings[definitionID] = CustomAttributeReading{State: "absent"}
			case value.valueType != definition.valueType:
				readings[definitionID] = CustomAttributeReading{State: "stale"}
			default:
				readings[definitionID] = CustomAttributeReading{State: "reported", ValueType: value.valueType, Value: value.value}
			}
			continue
		}
		if !snapshot.published || device == nil {
			continue
		}
		value, stored := device.values[definitionID]
		switch {
		case value.scripted != (definition.scriptRevision != 0) || value.scriptRevision != definition.scriptRevision:
			readings[definitionID] = CustomAttributeReading{State: "unknown"}
		case stored && value.scripted:
			// A script's value is judged on its own run: the device's agent
			// report neither ages it nor proves it.
			switch {
			case value.future:
				readings[definitionID] = CustomAttributeReading{State: "unknown"}
			case value.stale || value.valueType != definition.valueType || value.collectedAt.Before(definition.publishedAt):
				readings[definitionID] = CustomAttributeReading{State: "stale"}
			case usable != nil && !usable(value.collectedAt):
				readings[definitionID] = CustomAttributeReading{State: "stale"}
			case len(value.value) == 0 || string(value.value) == "null":
				readings[definitionID] = CustomAttributeReading{State: "unknown"}
			default:
				readings[definitionID] = CustomAttributeReading{State: "reported", ValueType: value.valueType, Value: value.value}
				if boundary != nil {
					boundary(value.collectedAt)
				}
			}
		case device.future || value.future:
			readings[definitionID] = CustomAttributeReading{State: "unknown"}
		case !stored:
			switch {
			case device.latestCollected.Before(definition.ordinaryFrom) || !device.latestCollected.After(definition.publishedAt) || !device.latestAccepted.After(definition.publishedAt):
				readings[definitionID] = CustomAttributeReading{State: "unknown"}
			case usable != nil && !usable(device.latestCollected):
				readings[definitionID] = CustomAttributeReading{State: "stale"}
			default:
				readings[definitionID] = CustomAttributeReading{State: "absent"}
			}
			if boundary != nil {
				boundary(device.latestCollected)
			}
		case value.valueType != definition.valueType || value.collectedAt.Before(device.latestCollected) || value.collectedAt.Before(definition.publishedAt) || value.collectedAt.Before(definition.ordinaryFrom):
			readings[definitionID] = CustomAttributeReading{State: "stale"}
		case usable != nil && !usable(value.collectedAt):
			readings[definitionID] = CustomAttributeReading{State: "stale"}
		case len(value.value) == 0 || string(value.value) == "null":
			// The device named the attribute and gave no value, as an agent that
			// collects nothing does for every attribute. That proves neither a
			// value nor its absence, and null decodes as a Go zero value (false).
			readings[definitionID] = CustomAttributeReading{State: "unknown"}
		default:
			readings[definitionID] = CustomAttributeReading{State: "reported", ValueType: value.valueType, Value: value.value}
			if boundary != nil {
				boundary(value.collectedAt)
			}
		}
	}
	if len(readings) == 0 {
		return nil
	}
	return readings
}

// Agentless MDM device information is read only from a command still owned by
// the enrolment and acknowledged on its current queue, exactly as the device
// record reads it (deviceread.readEnrolmentInventory).
type mdmInformation struct {
	serial              string
	storageSupported    bool
	storageSupportKnown bool
	name                string
	nameAt              time.Time
	free, capacity      *float64
	freeAt, capacityAt  time.Time
}

func readAgentlessInformation(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID, observations, resolveSerial bool) (map[uuid.UUID]*mdmInformation, error) {
	result := make(map[uuid.UUID]*mdmInformation, len(enrolments))
	serial, join := "device.serial_number", ""
	if resolveSerial {
		// An agent still reporting its bound serial counts once during an OS update.
		join = ` LEFT JOIN (` + boundSerialReports + `) bound ON bound.device_channel_id=device.device_channel_id AND bound.serial=upper(btrim(device.serial_number))`
		serial = "CASE WHEN bound.endpoint_id IS NULL THEN device.serial_number END"
	}
	rows, err := tx.Query(ctx, `SELECT enrolment.id,COALESCE(`+serial+`,''),COALESCE(device.platform,''),COALESCE(device.os_version,'') FROM mdm_enrolments AS enrolment JOIN mdm_devices AS device ON device.device_channel_id=enrolment.device_channel_id`+join+` WHERE enrolment.id=ANY($1::uuid[])`, enrolments)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	for rows.Next() {
		var id uuid.UUID
		information := &mdmInformation{}
		var platform, version string
		if err := rows.Scan(&id, &information.serial, &platform, &version); err != nil {
			rows.Close()
			return nil, verdictReadFailure{cause: err}
		}
		information.storageSupported, information.storageSupportKnown = mdminventory.StorageGigabytesSupported(platform, version)
		result[id] = information
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	if !observations {
		return result, nil
	}
	facts, err := tx.Query(ctx, agentlessInformationSQL, []string{mdminventory.DeviceNamePath, mdminventory.DeviceCapacityPath, mdminventory.AvailableCapacityPath}, enrolments)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	defer facts.Close()
	for facts.Next() {
		var id uuid.UUID
		var path string
		var raw json.RawMessage
		var observedAt time.Time
		if err := facts.Scan(&id, &path, &raw, &observedAt); err != nil {
			return nil, verdictReadFailure{cause: err}
		}
		information := result[id]
		if information == nil {
			continue
		}
		switch path {
		case mdminventory.DeviceNamePath:
			var name string
			if json.Unmarshal(raw, &name) == nil {
				information.name, information.nameAt = name, observedAt
			}
		case mdminventory.DeviceCapacityPath, mdminventory.AvailableCapacityPath:
			value := mdminventory.DecodeStorageGigabytes(raw)
			if value == nil {
				continue
			}
			if path == mdminventory.DeviceCapacityPath {
				information.capacity, information.capacityAt = value, observedAt
			} else {
				information.free, information.freeAt = value, observedAt
			}
		}
	}
	if err := facts.Err(); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	return result, nil
}
