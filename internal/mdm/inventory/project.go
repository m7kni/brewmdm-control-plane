// Package inventory narrows acknowledged MDM query replies to safe, durable
// operator facts. It deliberately does not retain whole protocol responses.
package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applist"
	mdmplatform "github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"

	"github.com/micromdm/plist"
)

var ErrUnsupportedQuery = errors.New("unsupported MDM inventory query")

const (
	maxPathBytes   = 512
	maxScalarBytes = 4096
)

// Fact is one allowlisted observation. Its path has the request type prefix
// and uses wire plist keys and zero-based array indexes.
type Fact struct {
	Path  string
	Value any
}

// Project returns only facts that this release explicitly admits. Sensitive
// values such as recovery keys, certificate data and arbitrary plist leaves
// are intentionally ignored.
func Project(requestType string, raw []byte) ([]Fact, error) {
	var root map[string]any
	if requestType == "" || len(raw) == 0 || plist.Unmarshal(raw, &root) != nil {
		return nil, ErrUnsupportedQuery
	}
	switch requestType {
	case "SecurityInfo":
		return projectMap(requestType, root, "SecurityInfo", securityKeys), nil
	case "DeviceInformation":
		facts := projectMap(requestType, root, "QueryResponses", deviceInformationKeys)
		responses, _ := root["QueryResponses"].(map[string]any)
		return append(facts, projectList(requestType+"/QueryResponses", responses, "AutoSetupAdminAccounts", []string{"GUID", "shortName"})...), nil
	case "ProfileList":
		facts, ok := projectProfiles(requestType, root)
		if !ok {
			return nil, ErrUnsupportedQuery
		}
		return facts, nil
	case "CertificateList":
		// Apple sends CommonName, IsIdentity and the DER Data only; the parsed
		// certificate is recorded separately (RecordCertificateList).
		items, _ := root["CertificateList"].([]any)
		facts := []Fact{{Path: requestType + "/_observedCount", Value: len(items)}}
		return append(facts, projectList(requestType, root, "CertificateList", certificateKeys)...), nil
	case "InstalledApplicationList":
		// An acknowledged command without a list does not attest an empty list.
		// The marker ages and is replaced with the rest of this command's facts.
		if items, ok := root[requestType].([]any); ok && len(items) == 0 {
			return []Fact{{Path: macInstalledApplicationsCountPath, Value: 0}}, nil
		}
		return projectList(requestType, root, requestType, applicationKeys), nil
	case "UserList":
		return projectList(requestType, root, "Users", userKeys), nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedQuery, requestType)
	}
}

// ProjectForTarget adds platform-specific inventory only after authentic target
// lookup. Ordinary generic inventory paths retain their existing representation.
func ProjectForTarget(requestType string, raw []byte, target mdmschema.Target) ([]Fact, error) {
	if requestType == "UserList" {
		switch {
		case target.OS == "macOS":
			return projectMacUserList(raw)
		case SharedIPadUserListTarget(target):
			return projectUserListObservation(raw, SharedIPadUserListObservationPath, validSharedIPadUserFields)
		}
	}
	facts, err := Project(requestType, raw)
	if err != nil {
		return facts, err
	}
	if requestType == "DeviceInformation" {
		if mdmplatform.Mobile(target.Platform) {
			facts = projectIOSDeviceInformation(raw, target)
		}
		facts = append(facts, projectAdditionalInformation(raw, target)...)
		if target.Enrollment == "user" {
			// The generic Mac projection also serves ADE and can parse its
			// setup accounts. Check both Apple key tables before persisting
			// any User Enrollment fact, even if it arrived unsolicited.
			facts = slices.DeleteFunc(facts, func(fact Fact) bool {
				path, ok := strings.CutPrefix(fact.Path, informationPath)
				key, _, _ := strings.Cut(path, "/")
				return !ok || !informationKeySupported(key, target)
			})
		}
		return facts, nil
	}
	if requestType == "InstalledApplicationList" && mdmplatform.Mobile(target.Platform) {
		return projectInstalledApplications(raw, target), nil
	}
	if requestType != "SecurityInfo" {
		return facts, nil
	}
	if target.Enrollment == "user" {
		// The command itself is allowed, but Apple withholds some response
		// keys, such as Recovery Lock state on a personal Mac.
		facts = slices.DeleteFunc(facts, func(fact Fact) bool {
			key, ok := strings.CutPrefix(fact.Path, "SecurityInfo/SecurityInfo/")
			return !ok || mdmschema.ValidateKey(mdmschema.FamilyCommand, requestType, "response.SecurityInfo."+key, target) != nil
		})
	}
	if mdmplatform.Mobile(target.Platform) {
		return append(facts, projectIOSPasscode(raw, target)...), nil
	}
	if mdmschema.ValidateKey(mdmschema.FamilyCommand, "SecurityInfo", "response.SecurityInfo.FirewallSettings", target) != nil {
		return facts, nil
	}
	var root map[string]any
	if plist.Unmarshal(raw, &root) != nil {
		return nil, ErrUnsupportedQuery
	}
	security, _ := root["SecurityInfo"].(map[string]any)
	value, present := security["FirewallSettings"]
	if !present {
		return facts, nil
	} // Replacement withdraws prior observations.
	invalid := statusfacts.FirewallFact{SchemaVersion: 1, State: "invalid", Settings: nil}
	fact := invalid
	settings, valid := value.(map[string]any)
	if valid && len(settings) <= 64 {
		safe := map[string]any{}
		for _, name := range []string{"FirewallEnabled", "BlockAllIncoming", "StealthMode", "Applications", "LoggingEnabled", "LoggingOption"} {
			v, ok := settings[name]
			if !ok {
				continue
			}
			if mdmschema.ValidateKey(mdmschema.FamilyCommand, "SecurityInfo", "response.SecurityInfo.FirewallSettings."+name, target) != nil {
				valid = false
				break
			}
			safe[name] = v
		}
		// Narrow nested application dictionaries before validation. No truncation.
		if apps, present := safe["Applications"]; present {
			list, ok := apps.([]any)
			if !ok || len(list) > statusfacts.MaxFirewallApplications {
				valid = false
			} else {
				narrowed := make([]any, 0, len(list))
				for _, app := range list {
					record, ok := app.(map[string]any)
					if !ok || len(record) > 64 {
						valid = false
						break
					}
					safeApp := map[string]any{}
					for _, key := range []string{"Allowed", "BundleID", "Name"} {
						if v, ok := record[key]; ok {
							safeApp[key] = v
						}
					}
					narrowed = append(narrowed, safeApp)
				}
				safe["Applications"] = narrowed
			}
		}
		if valid {
			encoded, marshalErr := json.Marshal(map[string]any{"schemaVersion": 1, "state": "reported", "settings": safe})
			if marshalErr == nil {
				if decoded, decodeErr := statusfacts.DecodeFirewall(encoded); decodeErr == nil {
					fact = decoded
				}
			}
		}
	}
	return append(facts, Fact{Path: statusfacts.FirewallInventoryPath, Value: fact}), nil
}

var securityKeys = []string{
	"FDE_Enabled", "FDE_HasPersonalRecoveryKey", "FDE_HasInstitutionalRecoveryKey",
	"SystemIntegrityProtectionEnabled", "BootstrapTokenRequiredForSoftwareUpdate",
	"BootstrapTokenRequiredForKernelExtensionApproval", "AuthenticatedRootVolumeEnabled",
	"IsRecoveryLockEnabled",
}

// iosPasscodeKeys are the SecurityInfo passcode keys an iPhone or iPad
// reports. Posture reads PasscodePresent and PasscodeCompliant.
var iosPasscodeKeys = []string{"PasscodePresent", "PasscodeCompliant", "PasscodeCompliantWithProfiles"}

// projectIOSPasscode keeps each passcode key Apple's schema offers for the
// target, as reported: User Enrollment keeps PasscodeCompliant only. A value of
// the wrong type is kept, so a reader sees an unreadable report, not none.
func projectIOSPasscode(raw []byte, target mdmschema.Target) []Fact {
	var root map[string]any
	if plist.Unmarshal(raw, &root) != nil {
		return nil
	}
	security, _ := root["SecurityInfo"].(map[string]any)
	var facts []Fact
	for _, name := range iosPasscodeKeys {
		value, ok := scalar(security[name])
		if !ok || mdmschema.ValidateKey(mdmschema.FamilyCommand, "SecurityInfo", "response.SecurityInfo."+name, target) != nil {
			continue
		}
		facts = append(facts, Fact{Path: "SecurityInfo/SecurityInfo/" + name, Value: value})
	}
	return facts
}

var deviceInformationKeys = []string{"Model", "ModelName", "OSVersion", "BuildVersion", "ProductName", "IsSupervised", "IsAppleSilicon", "DeviceName", "DeviceCapacity", "AvailableDeviceCapacity"}
var certificateKeys = []string{"CommonName", "IsIdentity"}
var applicationKeys = []string{"Identifier", "Name", "ShortVersion", "Version", "BundleSize", "DynamicSize", "Installing", "AdHocCodeSigned", "IsValidated", "AppStoreVendable", "DistributorIdentifier"}

// userKeys are Apple's UserList response keys. A Mac reports FullName, UID,
// MobileAccount and HasSecureToken; a Shared iPad reports HasDataToSync,
// DataQuota and DataUsed (bytes) for each signed-in Managed Apple Account.
var userKeys = []string{"UserName", "FullName", "UID", "IsLoggedIn", "MobileAccount", "HasSecureToken", "HasDataToSync", "DataQuota", "DataUsed"}

// MacUserListObservationPath records that the projected Mac list was valid,
// including when the Mac explicitly reported no users.
const MacUserListObservationPath = "UserList/_observedCount"

// macInstalledApplicationsCountPath is emitted only for an explicitly empty list.
const macInstalledApplicationsCountPath = "InstalledApplicationList/_observedCount"

// SharedIPadUserListObservationPath records a complete, valid Shared iPad
// device-channel list, including an explicit empty list. Older unmarked facts
// do not distinguish a valid list from a partial or malformed acknowledgement.
const SharedIPadUserListObservationPath = "UserList/_sharedIPadObservedCount"

// SharedIPadUserListTarget identifies the device channel from stored target
// context, not from anything the UserList reply claims.
func SharedIPadUserListTarget(target mdmschema.Target) bool {
	return target.OS == "iOS" && target.ModelFamily == "iPad" && target.Channel == "device" && target.SharedIPad
}

func projectMacUserList(raw []byte) ([]Fact, error) {
	return projectUserListObservation(raw, MacUserListObservationPath, nil)
}

func projectUserListObservation(raw []byte, observationPath string, validFields func(map[string]any) bool) ([]Fact, error) {
	var reply map[string]any
	if plist.Unmarshal(raw, &reply) != nil {
		return nil, ErrUnsupportedQuery
	}
	users, ok := reply["Users"].([]any)
	if !ok {
		return nil, ErrUnsupportedQuery
	}
	for _, user := range users {
		row, _ := user.(map[string]any)
		name, ok := row["UserName"].(string)
		if !ok || name == "" || len(name) > maxScalarBytes || (validFields != nil && !validFields(row)) {
			return nil, ErrUnsupportedQuery
		}
	}
	facts := projectList("UserList", reply, "Users", userKeys)
	return append(facts, Fact{Path: observationPath, Value: len(users)}), nil
}

func validSharedIPadUserFields(row map[string]any) bool {
	for _, key := range []string{"IsLoggedIn", "HasDataToSync"} {
		if value, present := row[key]; present {
			if _, ok := value.(bool); !ok {
				return false
			}
		}
	}
	for _, key := range []string{"DataQuota", "DataUsed"} {
		switch value := row[key].(type) {
		case nil, uint64:
		case int64:
			if value < 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func projectMap(requestType string, root map[string]any, key string, allow []string) []Fact {
	values, _ := root[key].(map[string]any)
	facts := make([]Fact, 0, len(allow))
	for _, name := range allow {
		if value, ok := scalar(values[name]); ok {
			facts = append(facts, Fact{Path: requestType + "/" + key + "/" + name, Value: value})
		}
	}
	return facts
}

func projectList(requestType string, root map[string]any, key string, allow []string) []Fact {
	items, _ := root[key].([]any)
	facts := make([]Fact, 0)
	for index, item := range items {
		values, _ := item.(map[string]any)
		for _, name := range allow {
			if value, ok := scalar(values[name]); ok {
				facts = appendFact(facts, Fact{Path: fmt.Sprintf("%s/%s/%d/%s", requestType, key, index, name), Value: value})
			}
		}
	}
	return facts
}

func projectProfiles(requestType string, root map[string]any) ([]Fact, bool) {
	raw, present := root["ProfileList"]
	items, ok := raw.([]any)
	if !present || !ok {
		return nil, false
	}
	facts := []Fact{{Path: requestType + "/_observedCount", Value: len(items)}}
	for index, item := range items {
		profile, _ := item.(map[string]any)
		base := fmt.Sprintf("%s/ProfileList/%d", requestType, index)
		for _, name := range []string{"PayloadIdentifier", "PayloadUUID", "PayloadDisplayName", "PayloadOrganization", "IsManaged"} {
			if value, ok := scalar(profile[name]); ok {
				facts = appendFact(facts, Fact{Path: base + "/" + name, Value: value})
			}
		}
		content, _ := profile["PayloadContent"].([]any)
		for contentIndex, item := range content {
			payload, _ := item.(map[string]any)
			for _, name := range []string{"PayloadType", "PayloadIdentifier", "PayloadUUID"} {
				if value, ok := scalar(payload[name]); ok {
					facts = appendFact(facts, Fact{Path: fmt.Sprintf("%s/PayloadContent/%d/%s", base, contentIndex, name), Value: value})
				}
			}
		}
	}
	return facts, true
}

func scalar(value any) (any, bool) {
	switch typed := value.(type) {
	case string:
		return typed, len(typed) <= maxScalarBytes
	case bool, int, int64, uint64, float64:
		return typed, true
	default:
		return nil, false
	}
}

func appendFact(facts []Fact, fact Fact) []Fact {
	if len(fact.Path) > maxPathBytes {
		return facts
	}
	return append(facts, fact)
}

// ApplicationInstalled checks only an acknowledged fresh application-list
// response. It is used with the verification command identity, never with a
// prior inventory fact, so an old observation cannot establish installation.
// While any row of the bundle is still installing the answer proves nothing.
func ApplicationInstalled(raw []byte, bundleIdentifier, version string) bool {
	if bundleIdentifier == "" || version == "" {
		return false
	}
	var root map[string]any
	if plist.Unmarshal(raw, &root) != nil {
		return false
	}
	items, _ := root["InstalledApplicationList"].([]any)
	found := false
	for _, item := range applist.WithoutPlaceholders(items) {
		application, _ := item.(map[string]any)
		if identifier, _ := application["Identifier"].(string); identifier != bundleIdentifier {
			continue
		}
		if !applist.Settled(application) {
			return false
		}
		short, _ := application["ShortVersion"].(string)
		full, _ := application["Version"].(string)
		found = found || short == version || full == version
	}
	return found
}
