package inventory

import (
	"encoding/json"
	"reflect"
	"strings"

	mdmplatform "github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

// InstalledApplicationsPath is the single inventory fact a mobile device's
// InstalledApplicationList reply is projected into: one closed, versioned
// envelope holding every app, so a reply replaces the whole list at once.
const InstalledApplicationsPath = "InstalledApplicationList/InstalledApplicationList"

const installedApplicationResponsePrefix = "response.InstalledApplicationList.InstalledApplicationListItem."

// InstalledApplications is the stored envelope. Items is null unless State is
// reported. Each item holds only the response keys the generated Apple schema
// types for InstalledApplicationListItem and permits on the target, with the
// generated value type.
type InstalledApplications struct {
	SchemaVersion int              `json:"schemaVersion"`
	State         string           `json:"state"`
	ObservedCount int              `json:"observedCount"`
	Items         []map[string]any `json:"items"`
}

// installedApplicationKeys is the generated response item type: wire key to
// value kind (string, integer or boolean), read from the generated struct.
var installedApplicationKeys = func() map[string]string {
	keys := map[string]string{}
	kind := reflect.TypeOf(mdmschema.CommandInstalledApplicationListResponseInstalledApplicationListItem{})
	for index := 0; index < kind.NumField(); index++ {
		field := kind.Field(index)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		switch field.Type.Elem().Kind() {
		case reflect.String:
			keys[name] = "string"
		case reflect.Int64:
			keys[name] = "integer"
		case reflect.Bool:
			keys[name] = "boolean"
		default:
			panic("generated InstalledApplicationListItem has an unmapped field " + name)
		}
	}
	return keys
}()

// InstalledApplicationKinds returns every generated response key with its
// value kind, whatever the target.
func InstalledApplicationKinds() map[string]string {
	result := make(map[string]string, len(installedApplicationKeys))
	for key, kind := range installedApplicationKeys {
		result[key] = kind
	}
	return result
}

// InstalledApplicationKeys returns the generated response keys the target may
// report, with their value kinds.
func InstalledApplicationKeys(target mdmschema.Target) map[string]string {
	result := map[string]string{}
	for key, kind := range installedApplicationKeys {
		if mdmschema.ValidateKey(mdmschema.FamilyCommand, "InstalledApplicationList", installedApplicationResponsePrefix+key, target) == nil {
			result[key] = kind
		}
	}
	return result
}

// installedApplicationListCommand asks a mobile device for every app, not
// only managed ones (User Enrollment devices still answer with managed apps
// only: that is Apple's limit, not a request option). Items is left out: on
// iOS 26 and later that omits only the sizes Apple marks expensive to compute,
// while naming Items would drop every key outside its range list.
func installedApplicationListCommand(target mdmschema.Target) map[string]any {
	command := map[string]any{"RequestType": "InstalledApplicationList"}
	if mdmplatform.Mobile(target.Platform) && mdmschema.ValidateKey(mdmschema.FamilyCommand, "InstalledApplicationList", "ManagedAppsOnly", target) == nil {
		command["ManagedAppsOnly"] = false
	}
	return command
}

// projectInstalledApplications narrows a mobile device's reply to the stored
// envelope. A malformed list or an element without its identifier is stored as
// invalid, which withdraws the previous list.
func projectInstalledApplications(raw []byte, target mdmschema.Target) []Fact {
	invalid := invalidInstalledApplications
	var root map[string]any
	if plist.Unmarshal(raw, &root) != nil {
		return invalid(0)
	}
	list, ok := root["InstalledApplicationList"].([]any)
	if !ok {
		return invalid(0)
	}
	allowed := InstalledApplicationKeys(target)
	items := make([]map[string]any, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, element := range list {
		record, ok := element.(map[string]any)
		if !ok {
			return invalid(len(list))
		}
		item := map[string]any{}
		for key, value := range record {
			kind, known := allowed[key]
			if !known {
				continue
			}
			if typed, ok := typedApplicationValue(kind, value); ok {
				item[key] = typed
			}
		}
		identifier, ok := item["Identifier"].(string)
		if !ok || identifier == "" {
			return invalid(len(list))
		}
		// A device can list one identifier twice (an app and its App Clip, a
		// reinstall in progress); the first entry is kept, so the stored list
		// is keyed by identifier. observedCount stays what the device sent.
		if seen[identifier] {
			continue
		}
		seen[identifier] = true
		items = append(items, item)
	}
	document := InstalledApplications{SchemaVersion: 1, State: "reported", ObservedCount: len(list), Items: items}
	return []Fact{{Path: InstalledApplicationsPath, Value: document}}
}

func invalidInstalledApplications(count int) []Fact {
	return []Fact{{Path: InstalledApplicationsPath, Value: InstalledApplications{SchemaVersion: 1, State: "invalid", ObservedCount: count}}}
}

func typedApplicationValue(kind string, value any) (any, bool) {
	switch kind {
	case "string":
		text, ok := value.(string)
		return text, ok && len(text) <= maxScalarBytes
	case "boolean":
		flag, ok := value.(bool)
		return flag, ok
	case "integer":
		switch number := value.(type) {
		case int64:
			return number, true
		case uint64:
			return number, number <= 1<<53
		case int:
			return int64(number), true
		}
	}
	return nil, false
}

// DecodeInstalledApplications reads a stored envelope back, refusing anything
// outside its closed shape.
func DecodeInstalledApplications(raw []byte) (InstalledApplications, error) {
	var document InstalledApplications
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	if err := decoder.Decode(&document); err != nil || document.SchemaVersion != 1 || document.ObservedCount < 0 {
		return InstalledApplications{}, ErrUnsupportedQuery
	}
	switch document.State {
	case "reported":
		if document.Items == nil || len(document.Items) > document.ObservedCount {
			return InstalledApplications{}, ErrUnsupportedQuery
		}
	case "invalid":
		if document.Items != nil {
			return InstalledApplications{}, ErrUnsupportedQuery
		}
	default:
		return InstalledApplications{}, ErrUnsupportedQuery
	}
	identifiers := make(map[string]bool, len(document.Items))
	for _, item := range document.Items {
		identifier, ok := item["Identifier"].(string)
		if !ok || identifier == "" || identifiers[identifier] {
			return InstalledApplications{}, ErrUnsupportedQuery
		}
		identifiers[identifier] = true
		for key, value := range item {
			kind, known := installedApplicationKeys[key]
			if !known {
				return InstalledApplications{}, ErrUnsupportedQuery
			}
			switch kind {
			case "string":
				if _, ok := value.(string); !ok {
					return InstalledApplications{}, ErrUnsupportedQuery
				}
			case "boolean":
				if _, ok := value.(bool); !ok {
					return InstalledApplications{}, ErrUnsupportedQuery
				}
			case "integer":
				number, ok := value.(json.Number)
				if !ok {
					return InstalledApplications{}, ErrUnsupportedQuery
				}
				parsed, err := number.Int64()
				if err != nil {
					return InstalledApplications{}, ErrUnsupportedQuery
				}
				item[key] = parsed
			}
		}
	}
	return document, nil
}
