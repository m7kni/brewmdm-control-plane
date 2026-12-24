package declarative

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// The report, item, fact, value and list bounds are in status-report-limits.v1.json.
const (
	maxKeyDepth  = 8
	maxPathBytes = 512
)

const enhancedLoggingEligibilityPath = "enhanced-logging.noninteractive-eligibility"

// SystemHealthStatus reports the state of individual hardware components.
const SystemHealthStatus = "device.system.health"

// BetaEnrollmentStatus is the reported programme name, not a token or an OS build.
const BetaEnrollmentStatus = "softwareupdate.beta-enrollment"

// ValidBetaEnrollmentStatus accepts Apple's string, including an explicit empty
// string when the device reports no enrolment. A JSON null is not that report.
func ValidBetaEnrollmentStatus(raw json.RawMessage) bool {
	var name *string
	return json.Unmarshal(raw, &name) == nil && name != nil
}

type StatusFact struct {
	Path  string
	Value []byte
}
type StatusProjection struct {
	FullReport   bool
	Facts        []StatusFact
	Items        []statusfacts.ItemValue
	DeletedPaths []string
	DroppedTally int
	UnknownTally int
	// FactsOverBound counts the list entries left out because the report held
	// more facts than the bound. They are also in DroppedTally.
	FactsOverBound int
	// Physical target disposition is independent of the closed typed registry.
	// These event-local witnesses neither alter raw facts nor author typed items.
	modelTargetErrors []string
	// Migration consumes the receipt separately. This marker does not alter facts.
	touchesMigrationDeclarations bool
}

// statusBoundError refuses a report that is over the size or item bound. The
// engine logs the Mac that sent it.
type statusBoundError string

func (refusal statusBoundError) Error() string { return string(refusal) }

// ProjectStatusReport produces the bounded path-keyed fact projection used by
// status ingestion. It accepts the flat and nested wire encodings and does not
// infer paths outside the generated status-item table.
func ProjectStatusReport(canonical []byte) (StatusProjection, error) {
	if len(canonical) > maxReportBytes {
		return StatusProjection{}, statusBoundError("declarative status report exceeds maximum size")
	}
	var report struct {
		StatusItems map[string]json.RawMessage `json:"StatusItems"`
		FullReport  bool                       `json:"FullReport"`
		Errors      []struct {
			StatusItem string `json:"StatusItem"`
		} `json:"Errors"`
	}
	if err := json.Unmarshal(canonical, &report); err != nil || report.StatusItems == nil {
		return StatusProjection{}, errors.New("decode canonical declarative status report")
	}
	items := statusItems()
	projection := StatusProjection{FullReport: report.FullReport, touchesMigrationDeclarations: report.FullReport}
	seenItems := map[string]struct{}{}
	var walk func([]string, json.RawMessage) error
	walk = func(segments []string, raw json.RawMessage) error {
		candidate := strings.Join(segments, ".")
		if _, ok := items.names[candidate]; ok {
			if _, credential := statusCredentialItems[candidate]; credential {
				// Credential material is never stored as evidence, even when a
				// device reports it unprompted.
				projection.DroppedTally++
				return nil
			}
			if _, duplicate := seenItems[candidate]; duplicate {
				return fmt.Errorf("declarative status item %q occurs twice", candidate)
			}
			seenItems[candidate] = struct{}{}
			if candidate == "management.declarations" {
				projection.touchesMigrationDeclarations = true
				projection.DeletedPaths = append(projection.DeletedPaths, statusfacts.DeclarationItemErrorPath)
			}
			if candidate == schema.BatteryShipModeStatus {
				var state string
				if json.Unmarshal(raw, &state) != nil || !schema.ValidBatteryShipMode(state) {
					projection.DeletedPaths = append(projection.DeletedPaths, candidate)
					projection.DroppedTally++
					return nil
				}
			}
			// Apple's eligibility item is a required boolean, not a container
			// or a token. Retain the report as evidence without exposing an
			// arbitrary value (or leaving a stale fact) in its projection.
			if candidate == enhancedLoggingEligibilityPath && string(raw) != "true" && string(raw) != "false" {
				projection.DeletedPaths = append(projection.DeletedPaths, candidate)
				projection.DroppedTally++
				return nil
			}
			if candidate == BetaEnrollmentStatus && !ValidBetaEnrollmentStatus(raw) {
				projection.DeletedPaths = append(projection.DeletedPaths, candidate)
				projection.DroppedTally++
				return nil
			}
			projection.Items = append(projection.Items, statusfacts.ItemValue{Name: candidate, Value: append(json.RawMessage(nil), raw...)})
			return projectStatusItem(&projection, candidate, raw, items.incremental[candidate])
		}
		if len(segments) >= maxKeyDepth {
			projection.UnknownTally++
			return nil
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil || object == nil {
			projection.UnknownTally++
			return nil
		}
		keys := make([]string, 0, len(object))
		for key := range object {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if err := walk(append(append([]string(nil), segments...), key), object[key]); err != nil {
				return err
			}
		}
		return nil
	}
	keys := make([]string, 0, len(report.StatusItems))
	for key := range report.StatusItems {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > maxStatusItems {
		return StatusProjection{}, statusBoundError("declarative status report has too many status items")
	}
	for _, key := range keys {
		if err := walk([]string{key}, report.StatusItems[key]); err != nil {
			return StatusProjection{}, err
		}
	}
	// Primary source: immutable declarative/protocol/statusreport.yaml. The
	// canonical parser validates Errors/StatusItem/Reasons before projection.
	// Only exact shipped typed names affect typed state; reason text/details
	// remain solely in the accepted raw report. Errors win over a contradictory
	// value without altering the existing raw fact projection contract.
	errorNames := []string{}
	declarationItemError := false
	for _, reportedError := range report.Errors {
		if declarationStatusError(reportedError.StatusItem) {
			projection.touchesMigrationDeclarations = true
		}
		switch reportedError.StatusItem {
		case schema.BatteryShipModeStatus, BetaEnrollmentStatus, "management.declarations":
			facts := projection.Facts[:0]
			for _, fact := range projection.Facts {
				if fact.Path != reportedError.StatusItem {
					facts = append(facts, fact)
				}
			}
			projection.Facts = facts
			if reportedError.StatusItem == "management.declarations" {
				// Keep the last value and its provenance, but mark it unavailable
				// to current readers until a new declaration item replaces it.
				declarationItemError = true
			} else {
				projection.DeletedPaths = append(projection.DeletedPaths, reportedError.StatusItem)
			}
		case MigrationStatePath, MigrationReportPath, SystemHealthStatus:
			// An item error means the item could not be returned. Replace any
			// earlier or contradictory value with a null witness, not reasons.
			facts := projection.Facts[:0]
			for _, fact := range projection.Facts {
				if fact.Path != reportedError.StatusItem {
					facts = append(facts, fact)
				}
			}
			projection.Facts = append(facts, StatusFact{Path: reportedError.StatusItem, Value: []byte("null")})
		}
		if targetModelPath(reportedError.StatusItem) {
			projection.modelTargetErrors = append(projection.modelTargetErrors, reportedError.StatusItem)
		}
		if _, known := statusfacts.DefinitionFor(reportedError.StatusItem); known {
			errorNames = append(errorNames, reportedError.StatusItem)
		}
	}
	if declarationItemError {
		projection.Facts = append(projection.Facts, StatusFact{Path: statusfacts.DeclarationItemErrorPath, Value: []byte("null")})
	}
	for _, name := range uniqueSorted(errorNames) {
		found := false
		for index := range projection.Items {
			if projection.Items[index].Name == name {
				projection.Items[index].Value = nil
				found = true
				break
			}
		}
		if !found {
			projection.Items = append(projection.Items, statusfacts.ItemValue{Name: name})
		}
	}
	dropEntriesOverBound(&projection, maxStatusFacts)
	projection.DeletedPaths = uniqueSorted(projection.DeletedPaths)
	projection.modelTargetErrors = uniqueSorted(projection.modelTargetErrors)
	return projection, nil
}

// dropEntriesOverBound keeps every whole-item fact, then list entries in report
// order up to bound facts. An entry left out is deleted, so that an earlier
// value of it is not read as current.
func dropEntriesOverBound(p *StatusProjection, bound int) {
	if len(p.Facts) <= bound {
		return
	}
	// Only a list entry's path ends with its identifier in brackets, apart from
	// the server's own witness that the declarations item was unavailable.
	listEntry := func(path string) bool {
		return strings.HasSuffix(path, "]") && path != statusfacts.DeclarationItemErrorPath
	}
	room := bound
	for _, fact := range p.Facts {
		if !listEntry(fact.Path) {
			room--
		}
	}
	kept := p.Facts[:0]
	for _, fact := range p.Facts {
		if listEntry(fact.Path) {
			if room <= 0 {
				p.DeletedPaths = append(p.DeletedPaths, fact.Path)
				p.DroppedTally++
				p.FactsOverBound++
				continue
			}
			room--
		}
		kept = append(kept, fact)
	}
	p.Facts = kept
}

type knownStatusItems struct {
	names       map[string]struct{}
	incremental map[string]bool
}

func statusItems() knownStatusItems {
	result := knownStatusItems{names: map[string]struct{}{}, incremental: map[string]bool{}}
	for _, item := range schema.Items {
		if item.Family != schema.FamilyStatusItem {
			continue
		}
		if item.Path == item.Name {
			result.names[item.Name] = struct{}{}
		}
		if strings.HasSuffix(item.Path, "._removed") {
			result.incremental[item.Name] = true
		}
	}
	return result
}
func projectStatusItem(p *StatusProjection, item string, raw json.RawMessage, incremental bool) error {
	if !incremental {
		return addStatusFact(p, item, raw)
	}
	var elements []json.RawMessage
	if err := json.Unmarshal(raw, &elements); err != nil || elements == nil {
		p.DroppedTally++
		return nil
	}
	if len(elements) > maxArrayItems {
		p.DroppedTally++
		return nil
	}
	identifiers := map[string]struct{}{}
	for _, element := range elements {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(element, &object); err != nil || object == nil {
			p.DroppedTally++
			continue
		}
		var identifier string
		if err := json.Unmarshal(object["identifier"], &identifier); err != nil || identifier == "" {
			p.DroppedTally++
			continue
		}
		if _, duplicate := identifiers[identifier]; duplicate {
			return fmt.Errorf("declarative status item %q has duplicate identifier", item)
		}
		identifiers[identifier] = struct{}{}
		path := item + "[" + identifier + "]"
		removed, exists := object["_removed"]
		if exists {
			var value *bool
			if err := json.Unmarshal(removed, &value); err != nil || value == nil {
				p.DeletedPaths = append(p.DeletedPaths, path)
				p.DroppedTally++
				continue
			}
			if *value {
				p.DeletedPaths = append(p.DeletedPaths, path)
				continue
			}
		}
		if err := addStatusFact(p, path, element); err != nil {
			p.DeletedPaths = append(p.DeletedPaths, path)
			p.DroppedTally++
			continue
		}
	}
	return nil
}
func addStatusFact(p *StatusProjection, path string, raw json.RawMessage) error {
	canonical, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	if len(path) > maxPathBytes || len(canonical) > maxFactValueBytes {
		p.DeletedPaths = append(p.DeletedPaths, path)
		p.DroppedTally++
		return nil
	}
	p.Facts = append(p.Facts, StatusFact{Path: path, Value: canonical})
	return nil
}
func uniqueSorted(values []string) []string {
	set := map[string]struct{}{}
	for _, value := range values {
		set[value] = struct{}{}
	}
	result := make([]string, 0, len(set))
	for value := range set {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
func (p StatusProjection) CapabilityFact() ([]byte, bool) {
	for _, fact := range p.Facts {
		if fact.Path == "management.client-capabilities" {
			return append([]byte(nil), fact.Value...), true
		}
	}
	return nil, false
}
