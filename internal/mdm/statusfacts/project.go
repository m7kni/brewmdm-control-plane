package statusfacts

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// maximumListElements is far above any real device. With the document's byte
// bound it guards a typed list against abuse.
const maximumListElements = 4096

// MaximumDocumentBytes guards one device's whole stored document. It leaves
// room for full lists with the provenance the server adds to every element.
const MaximumDocumentBytes = 8 << 20

// Apply uses server application provenance, never device measurement time.
// Immediate replay is classified by the ingestion cursor before calling Apply.
//
// allowed names the typed items the enrolment's platform subscribes to; the
// caller derives it from the per-platform subscription registry, never from a
// list of its own. A known typed item outside it is dropped: it is not stored,
// and an item of the predecessor outside it is cleared to unreported, so a
// projection written before this rule shed what it should never have held. An
// empty allowed set stores nothing.
func Apply(previous DeviceFacts, items []ItemValue, fullReport bool, reportID uuid.UUID, observedAt time.Time, allowed []string) (DeviceFacts, error) {
	if reportID == uuid.Nil || observedAt.IsZero() {
		return DeviceFacts{}, errors.New("invalid typed status provenance")
	}
	permitted := make(map[string]bool, len(allowed))
	for _, name := range allowed {
		permitted[name] = true
	}
	document := Unreported()
	if previous.SchemaVersion == 0 && len(previous.Items) != 0 {
		return DeviceFacts{}, errors.New("nonempty typed status predecessor lacks version")
	}
	if previous.SchemaVersion != 0 {
		upgraded, err := Upgrade(previous)
		if err != nil {
			return DeviceFacts{}, err
		}
		previous = upgraded
		if !fullReport {
			for i, definition := range document.Items {
				if !permitted[definition.StatusItem] {
					continue
				}
				for _, old := range upgraded.Items {
					if definition.StatusItem == old.StatusItem {
						document.Items[i] = old
						break
					}
				}
			}
		}
	}
	previousValidated := previous.SchemaVersion != 0
	seen := map[string]bool{}
	for _, input := range items {
		d, known := definitionFor(input.Name)
		if !known || !permitted[input.Name] {
			continue
		}
		if seen[input.Name] {
			return DeviceFacts{}, errors.New("duplicate typed status item")
		}
		seen[input.Name] = true
		for index, old := range document.Items {
			if old.StatusItem != input.Name {
				continue
			}
			instant := observedAt.UTC()
			report := reportID.String()
			next := Item{StatusItem: d.Name, Kind: d.Kind, State: "reported", ObservedAt: &instant, ReportID: &report, Value: json.RawMessage("null")}
			if input.Value == nil {
				// An explicit inability to return the item withdraws usability.
				// List history is retained with its original element provenance,
				// including a full report carrying an error rather than a baseline.
				next.State = "invalid"
				if IsList(d.Kind) {
					history := old
					if fullReport && previous.SchemaVersion != 0 {
						if !previousValidated {
							if err := Validate(previous); err != nil {
								return DeviceFacts{}, err
							}
							previousValidated = true
						}
						for _, prior := range previous.Items {
							if prior.StatusItem == d.Name {
								history = prior
								break
							}
						}
					}
					next.Value = json.RawMessage("[]")
					if history.State != "unreported" {
						next.Value = append(json.RawMessage(nil), history.Value...)
					}
				}
			} else if IsList(d.Kind) {
				next.Value, next.State = applyList(d, old, input.Value, fullReport, report, instant)
			} else if IsDictionary(d.Kind) {
				value, ok := projectDictionary(d, input.Value, true)
				if ok {
					next.Value = value
				} else {
					next.State = "invalid"
				}
			} else if validateScalar(d, input.Value) {
				next.Value = append(json.RawMessage(nil), input.Value...)
			} else {
				next.State = "invalid"
			}
			document.Items[index] = next
		}
	}
	if err := Validate(document); err != nil {
		return DeviceFacts{}, err
	}
	encoded, err := json.Marshal(document)
	if err != nil || len(encoded) > MaximumDocumentBytes {
		return DeviceFacts{}, errors.New("typed status projection exceeds byte budget")
	}
	return document, nil
}

// Disallowed names, once each in report order, the known typed items of a
// report that Apply drops for allowed. It reads names only, never values, so a
// caller may count or log its result without carrying device data.
func Disallowed(items []ItemValue, allowed []string) []string {
	permitted := make(map[string]bool, len(allowed))
	for _, name := range allowed {
		permitted[name] = true
	}
	var names []string
	seen := map[string]bool{}
	for _, input := range items {
		if _, known := definitionFor(input.Name); known && !permitted[input.Name] && !seen[input.Name] {
			seen[input.Name] = true
			names = append(names, input.Name)
		}
	}
	return names
}

func IsDictionary(kind string) bool {
	return kind == "software-update-install-reason" || kind == "software-update-pending-version" || kind == "software-update-failure-reason"
}

var installReasons = []string{"system-settings", "install-tonight", "auto-update", "notification", "setup-assistant", "command-line", "mdm", "declaration"}

// Ingested extensions remain raw evidence; stored/public dictionaries are closed.
func projectDictionary(d Definition, raw json.RawMessage, ingesting bool) (json.RawMessage, bool) {
	if len(raw) > 32<<10 {
		return nil, false
	}
	var input map[string]json.RawMessage
	if json.Unmarshal(raw, &input) != nil || input == nil {
		return nil, false
	}
	for _, key := range d.Required {
		if _, ok := input[key]; !ok {
			return nil, false
		}
	}
	output := map[string]json.RawMessage{}
	for key, value := range input {
		kind, known := d.Fields[key]
		if !known {
			if ingesting {
				continue
			}
			return nil, false
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, false
		}
		switch kind {
		case "install-reasons":
			var reasons []string
			if json.Unmarshal(value, &reasons) != nil || reasons == nil {
				return nil, false
			}
			for _, reason := range reasons {
				if !contains(installReasons, reason) {
					return nil, false
				}
			}
		case "failure-count":
			var count int64
			if json.Unmarshal(value, &count) != nil || count < 0 || count > 9007199254740991 {
				return nil, false
			}
		default:
			var text string
			if json.Unmarshal(value, &text) != nil {
				return nil, false
			}
			if kind == "local-date-time" {
				parsed, err := time.Parse("2006-01-02T15:04:05", text)
				if err != nil || parsed.Format("2006-01-02T15:04:05") != text {
					return nil, false
				}
			}
			if kind == "date-time" {
				if _, err := time.Parse(time.RFC3339Nano, text); err != nil {
					return nil, false
				}
			}
		}
		output[key] = append(json.RawMessage(nil), value...)
	}
	if d.Kind == "software-update-install-reason" {
		var reasons []string
		_ = json.Unmarshal(output["reason"], &reasons)
		if _, present := output["declaration-id"]; present && !contains(reasons, "declaration") {
			return nil, false
		}
	}
	if d.Kind == "software-update-failure-reason" {
		var count int64
		_ = json.Unmarshal(output["count"], &count)
		if count == 0 && (output["reason"] != nil || output["timestamp"] != nil) {
			return nil, false
		}
	}
	encoded, err := json.Marshal(output)
	return encoded, err == nil && len(encoded) <= 32<<10
}

func validateScalar(d Definition, raw json.RawMessage) bool {
	if len(raw) > 32<<10 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false
	}
	if d.Kind == "boolean" {
		var v bool
		return json.Unmarshal(raw, &v) == nil
	}
	var v string
	return json.Unmarshal(raw, &v) == nil && (len(d.Enum) == 0 || contains(d.Enum, v))
}

func applyList(d Definition, old Item, raw json.RawMessage, full bool, report string, observed time.Time) (json.RawMessage, string) {
	elements := map[string]map[string]json.RawMessage{}
	if !full && old.Value != nil {
		var existing []map[string]json.RawMessage
		if json.Unmarshal(old.Value, &existing) == nil {
			for _, element := range existing {
				var id string
				if json.Unmarshal(element["identifier"], &id) == nil {
					// A registration stored before ingest stopped retaining the asset
					// server token is not carried forward with it.
					if launchd, present := element["launchd"]; present && d.Kind == "background-tasks" {
						if projected, ok := projectBackgroundLaunchd(launchd, false); ok {
							element["launchd"] = projected
						}
					}
					elements[id] = element
				}
			}
		}
	}
	state := "partial"
	if full || old.State == "reported" {
		state = "reported"
	}
	var incoming []map[string]json.RawMessage
	if json.Unmarshal(raw, &incoming) != nil || incoming == nil || len(incoming) > maximumListElements {
		state = "invalid"
	} else {
		seen := map[string]bool{}
		for _, element := range incoming {
			// macOS 27.3 can pair an installed package with an empty removal.
			// It names no receipt. Ignore only that exact incremental marker,
			// once, and never let it revive invalid history on its own.
			if !full && d.Name == "package.list" && len(element) == 2 && !seen[""] &&
				string(element["identifier"]) == `""` && string(element["_removed"]) == "true" {
				seen[""] = true
				if len(incoming) == 1 && old.State == "invalid" {
					state = "invalid"
				}
				continue
			}
			var identifier string
			if json.Unmarshal(element["identifier"], &identifier) != nil || identifier == "" || seen[identifier] {
				state = "invalid"
				continue
			}
			seen[identifier] = true
			removed := false
			if removal, ok := element["_removed"]; ok {
				if bytes.Equal(bytes.TrimSpace(removal), []byte("null")) || json.Unmarshal(removal, &removed) != nil {
					state = "invalid"
					delete(elements, identifier)
					continue
				}
			}
			if removed {
				if d.Kind == "background-tasks" && len(element) != 2 {
					state = "invalid"
				}
				delete(elements, identifier)
				continue
			}
			value, ok := projectRecord(d, element, true)
			if !ok {
				state = "invalid"
				delete(elements, identifier)
				continue
			}
			value["observedAt"], _ = json.Marshal(observed.UTC())
			value["reportId"], _ = json.Marshal(report)
			elements[identifier] = value
		}
	}
	identifiers := make([]string, 0, len(elements))
	for id := range elements {
		identifiers = append(identifiers, id)
	}
	sort.Strings(identifiers)
	result := make([]map[string]json.RawMessage, 0, len(elements))
	for _, id := range identifiers {
		result = append(result, elements[id])
	}
	value, _ := json.Marshal(result)
	return value, state
}

// The accepted primary schema requires DER certificate data at ingestion, but
// the public typed projection deliberately never returns certificate data.
func projectRecord(d Definition, input map[string]json.RawMessage, ingesting bool) (map[string]json.RawMessage, bool) {
	if d.Kind == "background-tasks" {
		encoded, err := json.Marshal(input)
		if err != nil || len(encoded) > 32<<10 {
			return nil, false
		}
	}
	output := map[string]json.RawMessage{}
	for _, field := range d.Required {
		if _, ok := input[field]; !ok {
			return nil, false
		}
	}
	for field, kind := range d.Fields {
		raw, present := input[field]
		if !present {
			continue
		}
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return nil, false
		}
		switch kind {
		case "background-task-launchd":
			var taskType string
			if json.Unmarshal(input["type"], &taskType) != nil || !contains([]string{"daemon", "agent"}, taskType) {
				return nil, false
			}
			projected, ok := projectBackgroundLaunchd(raw, ingesting)
			if !ok {
				return nil, false
			}
			output[field] = projected
			continue
		case "boolean":
			var v bool
			if json.Unmarshal(raw, &v) != nil {
				return nil, false
			}
		case "integer":
			var v int64
			if json.Unmarshal(raw, &v) != nil || v < -(1<<53-1) || v > 1<<53-1 {
				return nil, false
			}
		default:
			var v string
			if json.Unmarshal(raw, &v) != nil || len(v) > 32<<10 {
				return nil, false
			}
			if field == "identifier" && v == "" {
				return nil, false
			}
			if kind == "app-state" && !contains(appStates, v) || kind == "app-update-state" && !contains(appUpdateStates, v) || kind == "package-state" && !contains(packageStates, v) || kind == "background-task-state" && !contains(backgroundTaskStates, v) || kind == "background-task-type" && !contains(backgroundTaskTypes, v) {
				return nil, false
			}
		}
		output[field] = append(json.RawMessage(nil), raw...)
	}
	if d.Kind == "certificates" && ingesting {
		var data string
		if json.Unmarshal(input["data"], &data) != nil {
			return nil, false
		}
		der, err := base64.StdEncoding.Strict().DecodeString(data)
		if err != nil {
			return nil, false
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			return nil, false
		}
	}
	return output, true
}

// Decode rejects malformed persisted public projections. Dynamic groups treat
// a rejection as unknown; owner reads refuse rather than invent freshness.
func Decode(raw []byte) (DeviceFacts, error) {
	if len(raw) > MaximumDocumentBytes {
		return DeviceFacts{}, errors.New("typed status projection exceeds byte budget")
	}
	var d DeviceFacts
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&d); err != nil {
		return DeviceFacts{}, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return DeviceFacts{}, errors.New("trailing typed status JSON")
	}
	return d, Validate(d)
}
func Validate(document DeviceFacts) error {
	definitions, err := DefinitionsForVersion(document.SchemaVersion)
	if err != nil || len(document.Items) != len(definitions) {
		return errors.New("invalid typed status document")
	}
	seen := map[string]bool{}
	for _, item := range document.Items {
		var d Definition
		known := false
		for _, definition := range definitions {
			if definition.Name == item.StatusItem {
				d = definition
				known = true
				break
			}
		}
		if !known || seen[item.StatusItem] || item.Kind != d.Kind {
			return errors.New("invalid typed status registry")
		}
		seen[item.StatusItem] = true
		if !contains([]string{"reported", "partial", "invalid", "unreported"}, item.State) || item.State == "partial" && !IsList(d.Kind) {
			return errors.New("invalid typed status state")
		}
		if item.State == "unreported" {
			if item.ObservedAt != nil || item.ReportID != nil || string(item.Value) != "null" {
				return errors.New("unreported typed status has provenance")
			}
			continue
		}
		if item.ObservedAt == nil || item.ObservedAt.IsZero() || item.ReportID == nil {
			return errors.New("typed status lacks provenance")
		}
		if !canonicalid.Valid(*item.ReportID) {
			return errors.New("invalid typed report identifier")
		}
		if IsList(d.Kind) {
			var elements []map[string]json.RawMessage
			if json.Unmarshal(item.Value, &elements) != nil || elements == nil || len(elements) > maximumListElements {
				return errors.New("invalid typed list")
			}
			previous := ""
			for _, element := range elements {
				projected, ok := projectRecord(d, element, false)
				if !ok || len(element) != len(projected)+2 {
					return errors.New("invalid typed list record")
				}
				var identifier, report string
				var observed time.Time
				if json.Unmarshal(element["identifier"], &identifier) != nil || identifier <= previous || json.Unmarshal(element["reportId"], &report) != nil || json.Unmarshal(element["observedAt"], &observed) != nil || observed.IsZero() {
					return errors.New("invalid typed list provenance")
				}
				if !canonicalid.Valid(report) {
					return errors.New("invalid typed list report")
				}
				previous = identifier
			}
		} else if item.State == "invalid" {
			if string(item.Value) != "null" {
				return errors.New("invalid scalar retains value")
			}
		} else if IsDictionary(d.Kind) {
			if _, ok := projectDictionary(d, item.Value, false); !ok {
				return errors.New("invalid typed dictionary")
			}
		} else if !validateScalar(d, item.Value) {
			return errors.New("invalid typed scalar")
		}
	}
	return nil
}
