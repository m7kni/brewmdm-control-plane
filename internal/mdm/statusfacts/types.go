// Package statusfacts owns the closed typed DDM projection, independent of
// agent facts and device correlation. These are device reports, not authority.
package statusfacts

import (
	"encoding/json"
	"fmt"
	"time"
)

// Versions 1 to 5 are the stored formats, each the previous plus new items;
// CurrentSchemaVersion is the only version ever written. SchemaVersionV6 is a
// presentation-only format: it is never stored in the projection table (the
// version column stops at 5, and Upgrade takes it back to the current
// document), but export files do persist its bytes, so it is frozen. It is the
// Mac view, the version 5 items without the iOS-only ones, and a Mac read of a
// current document is presented as it (PlatformView). A typed item no platform
// subscribes to breaks that, and a test refuses it. The next stored version is
// 7, and a later Mac view takes a new number; version 6 never changes in place.
const (
	SchemaVersionV1      = 1
	SchemaVersionV2      = 2
	SchemaVersionV3      = 3
	SchemaVersionV4      = 4
	SchemaVersionV5      = 5
	SchemaVersionV6      = 6
	CurrentSchemaVersion = SchemaVersionV5
)

type InstallReason struct {
	Reason        []string `json:"reason"`
	DeclarationID *string  `json:"declaration-id,omitempty"`
}
type PendingVersion struct {
	OSVersion           string  `json:"os-version"`
	BuildVersion        string  `json:"build-version"`
	TargetLocalDateTime *string `json:"target-local-date-time,omitempty"`
}
type FailureReason struct {
	Count     int64   `json:"count"`
	Reason    *string `json:"reason,omitempty"`
	Timestamp *string `json:"timestamp,omitempty"`
}

type DeviceFacts struct {
	SchemaVersion int    `json:"schemaVersion"`
	Items         []Item `json:"items"`
}
type ItemValue struct {
	Name string
	// Nil is an internal explicit status-item error witness, never omission.
	// Ordinary reported JSON null remains a non-nil RawMessage.
	Value json.RawMessage
}
type Item struct {
	StatusItem string          `json:"statusItem"`
	Kind       string          `json:"kind"`
	State      string          `json:"state"`
	ObservedAt *time.Time      `json:"observedAt"`
	ReportID   *string         `json:"reportId"`
	Value      json.RawMessage `json:"value"`
}

// Definition describes only the shipped typed registry. Extension keys remain
// in raw evidence. The separate subscription author also serves update consumers.
type Definition struct {
	Name, Kind string
	Enum       []string
	Fields     map[string]string
	Required   []string
}

// Source: https://raw.githubusercontent.com/apple/device-management/09f249a06e7e3289930bf6d05f38fb562f748ebf/declarative/status/app.managed.list.yaml
var appStates = []string{"optional", "queued", "not-present", "prompting-for-consent", "prompting-for-login", "prompting-for-management", "downloading", "installing", "managed", "managed-but-uninstalled", "failed"}
var appUpdateStates = []string{"available", "prompting-for-update", "prompting-for-update-login", "updating", "failed"}

// Source: same immutable revision, declarative/status/package.list.yaml.
var packageStates = []string{"optional", "queued", "prompting-for-consent", "downloading", "installing", "installed", "failed"}

func buildDefinitions() []Definition {
	result := []Definition{}
	for _, name := range []string{"device.operating-system.version", "device.operating-system.build-version", "device.operating-system.supplemental.build-version", "device.operating-system.supplemental.extra-version"} {
		result = append(result, Definition{Name: name, Kind: "string"})
	}
	result = append(result, Definition{Name: "device.power.battery-health", Kind: "string", Enum: []string{"non-genuine", "normal", "service-recommended", "unknown", "unsupported"}})
	accountExtras := map[string][]string{
		"caldav":              {"hostname", "port", "are-calendars-enabled", "are-reminders-enabled"},
		"carddav":             {"hostname", "port"},
		"exchange":            {"hostname", "port", "is-mail-enabled", "are-calendars-enabled", "are-contacts-enabled", "are-notes-enabled", "are-reminders-enabled"},
		"google":              {"is-mail-enabled", "are-calendars-enabled", "are-contacts-enabled", "are-notes-enabled"},
		"ldap":                {"hostname", "port", "is-enabled"},
		"mail.incoming":       {"hostname", "port", "is-mail-enabled", "are-notes-enabled"},
		"mail.outgoing":       {"hostname", "port"},
		"subscribed-calendar": {"calendar-url", "is-enabled"},
	}
	for _, suffix := range []string{"caldav", "carddav", "exchange", "google", "ldap", "mail.incoming", "mail.outgoing", "subscribed-calendar"} {
		fields := map[string]string{"identifier": "string", "declaration-identifier": "string", "visible-name": "string", "username": "string"}
		for _, field := range accountExtras[suffix] {
			kind := "string"
			if field == "port" {
				kind = "integer"
			}
			if field[:3] == "is-" || field[:4] == "are-" {
				kind = "boolean"
			}
			fields[field] = kind
		}
		result = append(result, Definition{Name: "account.list." + suffix, Kind: "accounts", Fields: fields, Required: []string{"identifier"}})
	}
	result = append(result,
		Definition{Name: "security.certificate.list", Kind: "certificates", Fields: map[string]string{"identifier": "string", "declaration-identifier": "string", "subject-summary": "string", "is-identity": "boolean"}, Required: []string{"identifier", "subject-summary", "is-identity"}},
		Definition{Name: "app.managed.list", Kind: "apps", Fields: map[string]string{"identifier": "string", "declaration-identifier": "string", "name": "string", "external-version-id": "integer", "version": "string", "short-version": "string", "state": "app-state", "update-state": "app-update-state"}, Required: []string{"identifier"}},
		Definition{Name: "package.list", Kind: "packages", Fields: map[string]string{"identifier": "string", "declaration-identifier": "string", "name": "string", "version": "string", "state": "package-state"}, Required: []string{"identifier"}},
		Definition{Name: "security.lockdown-mode", Kind: "boolean"}, Definition{Name: "diskmanagement.filevault.enabled", Kind: "boolean"},
		Definition{Name: "mdm.enrollment-type", Kind: "string", Enum: []string{"none", "supervised", "device", "user"}}, Definition{Name: "mdm.is-awaiting-configuration", Kind: "boolean"},
	)
	return result
}

var registryV1 = buildDefinitions()
var registryV2 = buildV2Definitions()

func buildV2Definitions() []Definition {
	return append(buildDefinitions(),
		Definition{Name: "softwareupdate.device-id", Kind: "string"},
		Definition{Name: "softwareupdate.install-state", Kind: "string", Enum: []string{"none", "downloading", "prepared", "installing", "failed"}},
		Definition{Name: "softwareupdate.install-reason", Kind: "software-update-install-reason", Fields: map[string]string{"reason": "install-reasons", "declaration-id": "string"}, Required: []string{"reason"}},
		Definition{Name: "softwareupdate.pending-version", Kind: "software-update-pending-version", Fields: map[string]string{"os-version": "string", "build-version": "string", "target-local-date-time": "local-date-time"}, Required: []string{"os-version", "build-version"}},
		Definition{Name: "softwareupdate.failure-reason", Kind: "software-update-failure-reason", Fields: map[string]string{"count": "failure-count", "reason": "string", "timestamp": "date-time"}, Required: []string{"count"}},
	)
}

// V1, V2 and V3 are immutable retained formats, not aliases of the current registry.
var registryV3 = append(buildV2Definitions(), Definition{Name: "services.background-task", Kind: "background-tasks", Fields: map[string]string{"identifier": "string", "uid": "integer", "path": "string", "state": "background-task-state", "type": "background-task-type", "code-signature": "string", "launchd": "background-task-launchd"}, Required: []string{"identifier", "uid", "path", "state", "type"}})

// V4 adds the iOS passcode booleans. Source: apple/device-management revision
// 09f249a06e7e3289930bf6d05f38fb562f748ebf, declarative/status/passcode.is-compliant.yaml
// and passcode.is-present.yaml (iOS 16.0, boolean). Which targets may report
// them is the generated status-item support table, never this registry. V4 is
// an immutable retained format once V5 exists.
var registryV4 = append(append([]Definition(nil), registryV3...),
	Definition{Name: "passcode.is-compliant", Kind: "boolean"},
	Definition{Name: "passcode.is-present", Kind: "boolean"},
)

// V5 adds the scalar iOS device metadata the iOS subscription now collects
// (BMC-0439, owner inventory decision: collect everything iOS exposes). Source:
// the same immutable revision, declarative/status/<name>.yaml; each is a
// <string> or <boolean> item, and enhanced-logging.status carries its rangelist.
// Dictionary and array items without a typed shape here (device.system.health,
// mdm.app) are subscribed and kept as raw status facts only.
var registryDefinitions = append(append([]Definition(nil), registryV4...),
	Definition{Name: "device.identifier.serial-number", Kind: "string"},
	Definition{Name: "device.identifier.udid", Kind: "string"},
	Definition{Name: "device.model.family", Kind: "string"},
	Definition{Name: "device.model.identifier", Kind: "string"},
	Definition{Name: "device.model.marketing-name", Kind: "string"},
	Definition{Name: "device.model.number", Kind: "string"},
	Definition{Name: "device.operating-system.family", Kind: "string"},
	Definition{Name: "device.operating-system.marketing-name", Kind: "string"},
	Definition{Name: "enhanced-logging.status", Kind: "string", Enum: enhancedLoggingStates},
	Definition{Name: "enhanced-logging.timestamp", Kind: "string"},
	Definition{Name: "mdm.is-return-to-service", Kind: "boolean"},
	Definition{Name: "mdm.is-shared-ipad", Kind: "boolean"},
)

// macOSViewItems is the item list of version 6, the macOS presentation format.
// It is a literal, frozen the day version 6 shipped: it is NOT derived from the
// current registry, so a typed item added to a later registry never changes what
// version 6 means. A later Mac view takes a new version number (and a new list);
// version 6 is never edited in place, because export files persist its bytes.
// It is the version 5 registry without the items Apple's schema does not offer
// on macOS (the iOS passcode booleans and the two iOS-only mdm booleans). Which
// items a Mac subscribes to is the generated status-item support table, and a
// test holds this list to it.
var macOSViewItems = []string{
	"device.operating-system.version", "device.operating-system.build-version", "device.operating-system.supplemental.build-version", "device.operating-system.supplemental.extra-version",
	"device.power.battery-health",
	"account.list.caldav", "account.list.carddav", "account.list.exchange", "account.list.google", "account.list.ldap", "account.list.mail.incoming", "account.list.mail.outgoing", "account.list.subscribed-calendar",
	"security.certificate.list", "app.managed.list", "package.list", "security.lockdown-mode", "diskmanagement.filevault.enabled", "mdm.enrollment-type", "mdm.is-awaiting-configuration",
	"softwareupdate.device-id", "softwareupdate.install-state", "softwareupdate.install-reason", "softwareupdate.pending-version", "softwareupdate.failure-reason",
	"services.background-task",
	"device.identifier.serial-number", "device.identifier.udid",
	"device.model.family", "device.model.identifier", "device.model.marketing-name", "device.model.number",
	"device.operating-system.family", "device.operating-system.marketing-name",
	"enhanced-logging.status", "enhanced-logging.timestamp",
}

// registryMacOSView resolves the frozen list against the immutable definitions
// of versions 1 to 5, which never change an existing item.
var registryMacOSView = func() []Definition {
	view := make([]Definition, 0, len(macOSViewItems))
	for _, name := range macOSViewItems {
		d, known := registryByName[name]
		if !known {
			panic("macOS view item " + name + " has no definition")
		}
		view = append(view, d)
	}
	return view
}()

// Source: same immutable revision, declarative/status/enhanced-logging.status.yaml.
var enhancedLoggingStates = []string{"none", "waiting-for-consent", "collecting", "follow-up-question", "upload-consent", "uploading", "finished", "failed", "cancelled", "declined"}

var backgroundTaskStates = []string{"not-registered", "enabled", "requires-approval", "not-found"}
var backgroundTaskTypes = []string{"daemon", "agent", "login-item", "app", "user-item"}

func DefinitionsForVersion(version int) ([]Definition, error) {
	var definitions []Definition
	switch version {
	case SchemaVersionV1:
		definitions = registryV1
	case SchemaVersionV2:
		definitions = registryV2
	case SchemaVersionV3:
		definitions = registryV3
	case SchemaVersionV4:
		definitions = registryV4
	case SchemaVersionV5:
		definitions = registryDefinitions
	case SchemaVersionV6:
		definitions = registryMacOSView
	default:
		return nil, fmt.Errorf("unsupported typed status version %d", version)
	}
	result := make([]Definition, len(definitions))
	for i, d := range definitions {
		result[i] = cloneDefinition(d)
	}
	return result, nil
}

// Upgrade never manufactures observation provenance and returns independent storage.
func Upgrade(document DeviceFacts) (DeviceFacts, error) {
	if err := Validate(document); err != nil {
		return DeviceFacts{}, err
	}
	return upgradeValidated(document), nil
}

// upgradeValidated is Upgrade for a document that Validate has accepted.
func upgradeValidated(document DeviceFacts) DeviceFacts {
	if document.SchemaVersion == SchemaVersionV6 {
		return upgradePresentationView(document)
	}
	result := DeviceFacts{SchemaVersion: CurrentSchemaVersion, Items: make([]Item, len(document.Items))}
	for i, old := range document.Items {
		old.Value = append(json.RawMessage(nil), old.Value...)
		if old.ReportID != nil {
			id := *old.ReportID
			old.ReportID = &id
		}
		if old.ObservedAt != nil {
			at := *old.ObservedAt
			old.ObservedAt = &at
		}
		result.Items[i] = old
	}
	oldDefinitions, _ := DefinitionsForVersion(document.SchemaVersion)
	if document.SchemaVersion != CurrentSchemaVersion {
		for _, d := range registryDefinitions[len(oldDefinitions):] {
			result.Items = append(result.Items, Item{StatusItem: d.Name, Kind: d.Kind, State: "unreported", Value: json.RawMessage("null")})
		}
	}
	return result
}

// upgradePresentationView returns the current document for a presentation-only
// view: every item the view carries, untouched, in registry order, and each item
// the view left out as unreported. Consumers that read a presented document
// (the security baseline, the software-update facts) take it back through here.
func upgradePresentationView(view DeviceFacts) DeviceFacts {
	byName := make(map[string]Item, len(view.Items))
	for _, item := range view.Items {
		byName[item.StatusItem] = item
	}
	result := DeviceFacts{SchemaVersion: CurrentSchemaVersion, Items: make([]Item, 0, len(registryDefinitions))}
	for _, d := range registryDefinitions {
		item, present := byName[d.Name]
		if !present {
			result.Items = append(result.Items, Item{StatusItem: d.Name, Kind: d.Kind, State: "unreported", Value: json.RawMessage("null")})
			continue
		}
		item.Value = append(json.RawMessage(nil), item.Value...)
		if item.ReportID != nil {
			id := *item.ReportID
			item.ReportID = &id
		}
		if item.ObservedAt != nil {
			at := *item.ObservedAt
			item.ObservedAt = &at
		}
		result.Items = append(result.Items, item)
	}
	return result
}

var registryByName = func() map[string]Definition {
	result := make(map[string]Definition, len(registryDefinitions))
	for _, d := range registryDefinitions {
		result[d.Name] = d
	}
	return result
}()

func cloneDefinition(d Definition) Definition {
	d.Enum = append([]string(nil), d.Enum...)
	d.Required = append([]string(nil), d.Required...)
	if d.Fields != nil {
		fields := make(map[string]string, len(d.Fields))
		for key, value := range d.Fields {
			fields[key] = value
		}
		d.Fields = fields
	}
	return d
}
func Definitions() []Definition {
	result := make([]Definition, len(registryDefinitions))
	for index, d := range registryDefinitions {
		result[index] = cloneDefinition(d)
	}
	return result
}
func DefinitionFor(name string) (Definition, bool) {
	d, known := definitionFor(name)
	return cloneDefinition(d), known
}
func definitionFor(name string) (Definition, bool) { d, known := registryByName[name]; return d, known }
func Unreported() DeviceFacts {
	document := DeviceFacts{SchemaVersion: CurrentSchemaVersion, Items: []Item{}}
	for _, d := range registryDefinitions {
		document.Items = append(document.Items, Item{StatusItem: d.Name, Kind: d.Kind, State: "unreported", Value: json.RawMessage("null")})
	}
	return document
}

// FieldEnum exposes a copy of source-derived list enums for schema documentation.
func FieldEnum(kind string) []string {
	var values []string
	switch kind {
	case "app-state":
		values = appStates
	case "app-update-state":
		values = appUpdateStates
	case "package-state":
		values = packageStates
	case "background-task-state":
		values = backgroundTaskStates
	case "background-task-type":
		values = backgroundTaskTypes
	}
	return append([]string(nil), values...)
}

func IsList(kind string) bool {
	return kind == "accounts" || kind == "certificates" || kind == "apps" || kind == "packages" || kind == "background-tasks"
}
func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
