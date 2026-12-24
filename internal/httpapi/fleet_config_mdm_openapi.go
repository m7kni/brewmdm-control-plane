package httpapi

import (
	"math"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func fleetADEProfileSpec(name, text map[string]any, maximumDevices int) map[string]any {
	boolean := map[string]any{"type": "boolean"}
	integer := map[string]any{"type": "integer"}
	return closedOpenAPIObject([]string{"name", "serverId", "profileUuid", "platform", "osMajor", "osMinor", "isMandatory", "isSupervised", "isMdmRemovable", "awaitDeviceConfigured", "skipSetupItems"}, map[string]any{
		"name": name, "serverId": map[string]any{"type": "string", "pattern": `^[A-Za-z0-9._-]+$`},
		"profileUuid": map[string]any{"type": "string", "minLength": 1, "maxLength": ade.ProfileIdentifierMaxBytes, "pattern": `^[ -~]+$`, "description": "Opaque, case-sensitive ADE profile identifier"},
		"platform":    map[string]any{"enum": []string{"macos", "ios", "ipados"}},
		"osMajor":     integer, "osMinor": integer, "isMandatory": boolean, "isSupervised": boolean, "isMdmRemovable": boolean, "awaitDeviceConfigured": boolean,
		"skipSetupItems": map[string]any{"type": "array", "items": text}, "department": text, "supportPhoneNumber": text, "supportEmailAddress": text,
		"autoAdvanceSetup": boolean, "language": text, "region": text, "retired": boolean,
		"requireSignIn":         map[string]any{"type": "boolean", "description": "Require Setup Assistant sign-in. The destination derives the web URL from its own MDM origin"},
		"prefillPrimaryAccount": boolean, "lockPrimaryAccount": boolean,
		"assignedDeviceIds": map[string]any{"type": "array", "uniqueItems": true, "maxItems": maximumDevices, "items": map[string]any{"type": "string", "pattern": `^[A-Za-z0-9_-]+$`}, "description": "Source references only; never applied as destinations"},
	})
}

// fleetADEDefinitionSpec is the portable definition Git holds. It names no
// account, profile, device, enrolment URL or support contact.
func fleetADEDefinitionSpec(text map[string]any) map[string]any {
	boolean, integer := map[string]any{"type": "boolean"}, map[string]any{"type": "integer"}
	spec := closedOpenAPIObject([]string{"profileName", "platform", "osMajor", "osMinor", "isMandatory", "isSupervised", "isMdmRemovable", "awaitDeviceConfigured", "skipSetupItems"}, map[string]any{
		"profileName": text, "platform": map[string]any{"type": "string", "enum": []string{"macos", "ios", "ipados"}},
		"osMajor": integer, "osMinor": integer, "isMandatory": boolean, "isSupervised": boolean, "isMdmRemovable": boolean, "awaitDeviceConfigured": boolean,
		"skipSetupItems": map[string]any{"type": "array", "items": text},
		"requireSignIn":  boolean, "prefillPrimaryAccount": boolean, "lockPrimaryAccount": boolean,
		"autoAdvanceSetup": boolean, "language": text, "region": text,
	})
	spec["description"] = "An Automated Device Enrolment profile. Applying it publishes a new profile to Apple; devices and defaults keep the profile they use. A complete export leaves these out."
	return spec
}

func fleetMDMGroupRef(key map[string]any) map[string]any {
	return closedOpenAPIObject([]string{"kind", "key"}, map[string]any{"kind": map[string]any{"type": "string", "enum": []string{"StaticGroup", "DynamicGroup"}}, "key": key})
}

func fleetLayerPrioritySpec(name, key map[string]any) map[string]any {
	return closedOpenAPIObject([]string{"name", "group", "priority"}, map[string]any{
		"name": name, "group": fleetMDMGroupRef(key), "priority": map[string]any{"type": "integer", "minimum": math.MinInt32, "maximum": math.MaxInt32},
	})
}

func addFleetMDMExportSpecs(specs map[string]any, name, key, instance, text map[string]any, maxRequirementBytes, maxADEDevices int) {
	obj := closedOpenAPIObject
	boolean := map[string]any{"type": "boolean"}
	integer := map[string]any{"type": "integer"}
	stringEnum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	ref := map[string]any{"type": "string", "pattern": `^[A-Za-z0-9._-]+$`}
	group := fleetMDMGroupRef(key)
	specs["AppleBusinessBinding"] = obj([]string{"name", "serviceId", "credentialVersion"}, map[string]any{
		"name": stringEnum("Apple Business"), "serviceId": ref, "credentialVersion": ref,
	})
	specs["ADEProfile"] = fleetADEProfileSpec(name, text, maxADEDevices)
	specs["MDMLayerPriority"] = fleetLayerPrioritySpec(name, key)
	policy := obj([]string{"mode", "location"}, map[string]any{
		"mode": stringEnum("enforce", "escrow_only", "exclude"), "location": text,
		"deferForceAtUserLoginMaxBypassAttempts": integer, "deferDontAskAtUserLogout": boolean, "showRecoveryKey": boolean,
	})
	profile := obj([]string{"name", "profileIdentifier"}, map[string]any{
		"name": map[string]any{"type": "string", "minLength": 1, "maxLength": profiles.EditorDisplayNameMaxBytes, "description": "Non-empty NFC UTF-8; editor byte bound; display controls forbidden"}, "profileIdentifier": text, "enrolmentId": instance, "group": group,
		"pppc": fleetPPPCServicesOpenAPI(text, maxRequirementBytes), "fileVault": policy, "rotationIntervalMonths": integer,
	})
	profile["allOf"] = []any{
		map[string]any{"oneOf": []any{map[string]any{"required": []string{"enrolmentId"}}, map[string]any{"required": []string{"group"}}}},
		map[string]any{"oneOf": []any{map[string]any{"required": []string{"pppc"}}, map[string]any{"required": []string{"fileVault"}}}},
	}
	specs["MDMEditorProfile"] = profile
	specs["MDMProfile"] = fleetMDMProfileSpec(text, instance, group)
}

// fleetMDMProfileSpec is the exported uploaded-profile spec, shared by the
// fleet bundle schema and the profile restore request.
func fleetMDMProfileSpec(text, instance, group map[string]any) map[string]any {
	unique := func(items map[string]any, description string) map[string]any {
		return map[string]any{"type": "array", "uniqueItems": true, "items": items, "description": description}
	}
	return closedOpenAPIObject([]string{"name", "mobileconfig"}, map[string]any{
		"name":         map[string]any{"type": "string", "minLength": 1, "maxLength": profiles.EditorDisplayNameMaxBytes, "description": "The saved display name, or Uploaded profile when it cannot be a resource name"},
		"mobileconfig": map[string]any{"type": "string", "contentEncoding": "base64", "description": "Standard padded base64 of the unsigned profile: the exact stored bytes, or with every masked member's value replaced by " + fleetconfig.MaskedProfileValue},
		"maskedPaths":  unique(text, "JSON Pointer paths of the masked members, by key name and payload path. Present only when a value was masked; such a profile cannot be restored until the values are entered again"),
		"enrolmentIds": unique(instance, "Source enrolments whose current assignment claims these bytes. References only; never applied as destinations"),
		"groups":       unique(group, "Source groups whose current layer assignment claims these bytes"),
		"allDevices": unique(closedOpenAPIObject([]string{}, map[string]any{
			"platform":      map[string]any{"enum": []string{"macos", "ios"}, "description": "The platform the standing assignment is limited to. Absent when it covers every platform"},
			"excludeGroups": unique(group, "Groups the standing assignment excludes"),
		}), "Source all-devices assignments that claim these bytes, each with its platform and excluded groups. References only; never applied as destinations"),
	})
}

func fleetPPPCServicesOpenAPI(text map[string]any, maxRequirementBytes int) map[string]any {
	boolean := map[string]any{"type": "boolean"}
	identifierType := map[string]any{"enum": []string{"bundleID", "path"}}
	codeRequirement := map[string]any{
		"type": "string", "minLength": 1, "maxLength": maxRequirementBytes, "x-maxUtf8Bytes": maxRequirementBytes,
		"description": "Non-blank code-signing requirement, preserved without Unicode normalisation; inclusive UTF-8 byte limit",
	}
	entry := closedOpenAPIObject([]string{"Identifier", "IdentifierType", "CodeRequirement"}, map[string]any{
		"Identifier": text, "IdentifierType": identifierType, "CodeRequirement": codeRequirement, "Allowed": boolean,
		"Authorization": map[string]any{"enum": []string{"Allow", "Deny", "AllowStandardUserToSetSystemService"}}, "StaticCode": boolean, "Comment": text,
		"AEReceiverIdentifier": text, "AEReceiverIdentifierType": identifierType, "AEReceiverCodeRequirement": codeRequirement,
	})
	entry["oneOf"] = []any{map[string]any{"required": []string{"Allowed"}}, map[string]any{"required": []string{"Authorization"}}}
	service := closedOpenAPIObject([]string{"name", "entries"}, map[string]any{"name": text, "entries": map[string]any{"type": "array", "minItems": 1, "items": entry}})
	return map[string]any{"type": "array", "minItems": 1, "items": service}
}
