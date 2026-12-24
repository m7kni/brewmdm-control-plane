package groups

import (
	"context"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

var platformChoices = []PredicateChoice{
	{Value: "macos", Label: "macOS"}, {Value: "linux", Label: "Linux"},
	{Value: "ios", Label: "iOS"}, {Value: "ipados", Label: "iPadOS"},
}

var mdmEnrolmentChoices = []PredicateChoice{
	{Value: "device", Label: "Device enrolment"}, {Value: "user-enrollment-device", Label: "User enrolment (personally owned)"},
}

var mdmPredicateOptions = []PredicateOption{
	{Fact: "supervised", Operators: equalityOperators, Label: "Supervised", Category: "Management", ValueKind: "boolean", Choices: booleanChoices, Source: "Supervision reported by the MDM device. Unknown if not reported."},
	{Fact: "enrolment_type", Operators: equalityOperators, Label: "Enrolment type", Category: "Management", ValueKind: "choice", Choices: mdmEnrolmentChoices, Source: "The active MDM device enrolment."},
	{Fact: "ade_enrolled", Operators: equalityOperators, Label: "Enrolled through Automated Device Enrolment", Category: "Management", ValueKind: "boolean", Choices: booleanChoices, Source: "The active MDM enrolment's Automated Device Enrolment record."},
	{Fact: "filevault_on", Operators: equalityOperators, Label: "FileVault on (inventory)", Category: "Security", ValueKind: "boolean", Choices: booleanChoices, Source: "The Mac's acknowledged SecurityInfo reply. No recovery key is read."},
	{Fact: "installed_app", Operators: []string{"present", "absent"}, Label: "Installed app (bundle identifier)", Category: "Software", ValueKind: "identifier", Source: "Acknowledged MDM application inventory. Absence requires a complete list, which is not available for Macs or personally owned devices."},
}

func validMDMPredicate(p Predicate) (valid, handled bool) {
	switch p.Fact {
	case "supervised", "ade_enrolled", "filevault_on":
		return p.Package == "" && choiceAllowed(booleanChoices, p.Value), true
	case "enrolment_type":
		return p.Package == "" && choiceAllowed(mdmEnrolmentChoices, p.Value), true
	case "installed_app":
		return p.Package == "" && !strings.ContainsAny(p.Value, " \t\r\n"), true
	}
	return false, false
}

var extendedTextOperators = []string{"one_of", "matches"}

// One value per line keeps the commas in model identifiers literal. Matches
// uses Go's non-backtracking RE2 syntax and the existing predicate byte bound.
func validExtendedTextValue(p Predicate) bool {
	switch p.Op {
	case "one_of":
		for _, value := range strings.Split(p.Value, "\n") {
			if strings.TrimSpace(value) == "" {
				return false
			}
		}
	case "matches":
		_, err := regexp.Compile(p.Value)
		return err == nil
	}
	return true
}

func matchExtendedText(value string, p Predicate) matchResult {
	switch p.Op {
	case "one_of":
		for _, choice := range textMatcherFor(p).choices {
			if strings.EqualFold(value, choice) {
				return matchTrue
			}
		}
		return matchFalse
	case "matches":
		if pattern := textMatcherFor(p).pattern; pattern != nil {
			return matchBool(pattern.MatchString(value))
		}
	}
	return matchUnknown
}

// textMatcher is the part of an extended text predicate that does not depend
// on the subject. It is read-only once stored.
type textMatcher struct {
	choices []string
	pattern *regexp.Regexp // nil when the pattern does not compile
}

// A fleet evaluation asks for the same few predicates once per subject, so they
// are prepared once and kept. The bound stops previews of changing values from
// growing the table; a dropped entry is only prepared again.
const maximumTextMatchers = 256

var textMatchers = struct {
	sync.RWMutex
	entries map[[2]string]textMatcher
}{entries: map[[2]string]textMatcher{}}

func textMatcherFor(p Predicate) textMatcher {
	key := [2]string{p.Op, p.Value}
	textMatchers.RLock()
	matcher, found := textMatchers.entries[key]
	textMatchers.RUnlock()
	if found {
		return matcher
	}
	switch p.Op {
	case "one_of":
		for _, choice := range strings.Split(p.Value, "\n") {
			matcher.choices = append(matcher.choices, strings.TrimSpace(choice))
		}
	case "matches":
		matcher.pattern, _ = regexp.Compile(p.Value)
	}
	textMatchers.Lock()
	defer textMatchers.Unlock()
	if len(textMatchers.entries) >= maximumTextMatchers {
		clear(textMatchers.entries)
	}
	textMatchers.entries[key] = matcher
	return matcher
}

const fileVaultEnabledPath = "SecurityInfo/SecurityInfo/FDE_Enabled"

type mdmGroupFacts struct {
	platform, version, model, enrolmentType string
	lastSeen, validUntil                    time.Time
	supervised, ade, fileVault              *bool
	installedApps                           map[string]bool
	appsComplete                            bool
}

func matchMDMPredicate(p Predicate, facts CurrentFacts) (matchResult, bool) {
	mdm := facts.mdm
	if mdm == nil {
		_, handled := validMDMPredicate(p)
		return matchUnknown, handled
	}
	switch p.Fact {
	case "supervised":
		return matchObservedBool(mdm.supervised, p), true
	case "enrolment_type":
		return matchState(mdm.enrolmentType, p), true
	case "ade_enrolled":
		return matchObservedBool(mdm.ade, p), true
	case "filevault_on":
		return matchObservedBool(mdm.fileVault, p), true
	case "installed_app":
		installed, observed := mdm.installedApps[p.Value]
		if !installed && (observed || !mdm.appsComplete) {
			return matchUnknown, true // still installing, or only a partial view
		}
		return matchBool(installed == (p.Op == "present")), true
	}
	return matchUnknown, false
}

func matchObservedBool(value *bool, p Predicate) matchResult {
	if value == nil {
		return matchUnknown
	}
	return matchState(strconv.FormatBool(*value), p)
}

func readMDMGroupFacts(ctx context.Context, tx pgx.Tx, rule Rule, ids []uuid.UUID, opts verdictReadOptions, now time.Time) (map[uuid.UUID]*mdmGroupFacts, error) {
	if len(ids) == 0 || !ruleUsesFact(rule, func(p Predicate) bool {
		switch p.Fact {
		case "platform", "os_version", "hardware_model", "last_seen_age", "supervised", "enrolment_type", "ade_enrolled", "filevault_on", "installed_app":
			return true
		}
		return false
	}) {
		return nil, nil
	}
	// The serving database is instance-scoped. UUIDs come from the eligible
	// device-channel enrolments in this snapshot, never from a rule or directory.
	// As in validationtarget, a cached OS version needs a same-value witness
	// in the current authentication generation, in the same read.
	rows, err := tx.Query(ctx, `SELECT e.id,
 CASE WHEN d.platform='ios' AND d.model_family='iPad' THEN 'ipados' ELSE d.platform END,
 COALESCE(o.os_version,''),o.observed_at,COALESCE(d.model_identifier,''),e.enrolment_type,e.last_seen_at,e.supervised,e.ade
 FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id)
 LEFT JOIN mdm_device_os_observations o ON o.device_channel_id=d.device_channel_id
 AND o.os_version=d.os_version AND o.authentication_generation=d.authentication_generation
 WHERE e.id=ANY($1::uuid[]) AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out AND d.platform IN ('macos','ios')`, ids)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	result := make(map[uuid.UUID]*mdmGroupFacts, len(ids))
	for rows.Next() {
		var id uuid.UUID
		var version string
		var observed *time.Time
		facts := &mdmGroupFacts{}
		if err := rows.Scan(&id, &facts.platform, &version, &observed, &facts.model, &facts.enrolmentType, &facts.lastSeen, &facts.supervised, &facts.ade); err != nil {
			rows.Close()
			return nil, verdictReadFailure{cause: err}
		}
		if observed != nil && !observed.After(now) && validNumericDottedVersion(version) &&
			(opts.maximumAge <= 0 || opts.current(*observed, now, opts.maximumAge)) {
			facts.version = version
			if opts.maximumAge > 0 {
				earlierBoundary(&facts.validUntil, observed.Add(opts.maximumAge), now)
			}
		}
		if facts.lastSeen.After(now) {
			facts.lastSeen = time.Time{}
		}
		result[id] = facts
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	return result, readMDMGroupInventory(ctx, tx, rule, ids, result, opts, now)
}

func readMDMGroupInventory(ctx context.Context, tx pgx.Tx, rule Rule, ids []uuid.UUID, result map[uuid.UUID]*mdmGroupFacts, opts verdictReadOptions, now time.Time) error {
	var fileVault bool
	requested := map[string]bool{}
	ruleUsesFact(rule, func(p Predicate) bool {
		switch p.Fact {
		case "filevault_on":
			fileVault = true
		case "installed_app":
			requested[p.Value] = true
		}
		return false
	})
	if len(result) == 0 || (!fileVault && len(requested) == 0) {
		return nil
	}
	// A retained fact without its own enrolment's acknowledged queue result
	// proves nothing. Reauthentication clears that queue, not the fact row.
	rows, err := tx.Query(ctx, `SELECT f.enrolment_id,f.path,f.value,f.observed_at,installing.value
 FROM mdm_inventory_facts f
 JOIN mdm_enrolments e ON e.id=f.enrolment_id AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
 JOIN mdm_commands c ON c.id=f.command_id AND c.request_type=f.request_type
 JOIN mdm_enrolment_queue q ON q.enrolment_id=f.enrolment_id AND q.command_id=c.id AND q.state='acknowledged'
 JOIN mdm_command_results r ON r.enrolment_id=q.enrolment_id AND r.command_id=c.id AND r.queue_id=q.id AND r.status='Acknowledged'
 LEFT JOIN mdm_inventory_facts installing ON installing.enrolment_id=f.enrolment_id AND installing.command_id=c.id
 AND installing.path=replace(f.path,'/Identifier','/Installing') AND installing.path<>f.path
 WHERE f.enrolment_id=ANY($1::uuid[]) AND (($2 AND f.path=$3 AND f.request_type='SecurityInfo')
 OR ($4 AND f.request_type='InstalledApplicationList' AND (f.path=$5 OR f.path LIKE 'InstalledApplicationList/InstalledApplicationList/%/Identifier' AND ($6 OR f.value #>> '{}'=ANY($7::text[])))))`, ids, fileVault, fileVaultEnabledPath, len(requested) > 0, inventory.InstalledApplicationsPath,
		opts.maximumAge > 0, slices.Collect(maps.Keys(requested))) // With a maximum age, every row of a Mac's app list also sets its deadline.
	if err != nil {
		return verdictReadFailure{cause: err}
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var path string
		var value, installing []byte
		var observed time.Time
		if err := rows.Scan(&id, &path, &value, &observed, &installing); err != nil {
			return verdictReadFailure{cause: err}
		}
		facts := result[id]
		if facts == nil || observed.After(now) || (opts.maximumAge > 0 && !opts.current(observed, now, opts.maximumAge)) {
			continue
		}
		facts.loadInventory(path, value, installing, requested)
		if opts.maximumAge > 0 {
			earlierBoundary(&facts.validUntil, observed.Add(opts.maximumAge), now)
		}
	}
	if err := rows.Err(); err != nil {
		return verdictReadFailure{cause: err}
	}
	return nil
}

func (facts *mdmGroupFacts) loadInventory(path string, value, installing []byte, requested map[string]bool) {
	switch {
	case path == fileVaultEnabledPath && facts.platform == "macos" && facts.enrolmentType == "device":
		var enabled *bool
		if json.Unmarshal(value, &enabled) == nil {
			facts.fileVault = enabled
		}
	case path == inventory.InstalledApplicationsPath && (facts.platform == "ios" || facts.platform == "ipados"):
		document, err := inventory.DecodeInstalledApplications(value)
		if err != nil || document.State != "reported" {
			return
		}
		facts.appsComplete = facts.enrolmentType == "device"
		facts.installedApps = make(map[string]bool, len(requested))
		for _, item := range document.Items {
			identifier, _ := item["Identifier"].(string) // checked by the decoder
			if requested[identifier] {
				pending, _ := item["Installing"].(bool)
				facts.installedApps[identifier] = !pending
			}
		}
	case path != inventory.InstalledApplicationsPath && facts.platform == "macos":
		// Apple defines Installing=false as already installed and gives no
		// default for omission, so only the paired JSON boolean false proves
		// presence. A missed identifier cannot prove absence on a Mac.
		var identifier string
		if json.Unmarshal(value, &identifier) == nil && requested[identifier] && string(installing) == "false" {
			if facts.installedApps == nil {
				facts.installedApps = map[string]bool{}
			}
			facts.installedApps[identifier] = true
		}
	}
}
