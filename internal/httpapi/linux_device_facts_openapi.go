package httpapi

import (
	"maps"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Linux shares the runtime and hardware measurements with v1. It never
// supplies a marketing name, a serial number or any macOS security fields.
func addLinuxDeviceFactsSchemas(schemas, v1 map[string]any) {
	fields := []string{"hashRevision", "platform", "collectedAt", "operatingSystem", "hardware", "runtime", "security"}
	inherited := v1["properties"].(map[string]any)
	hardware := inherited["hardware"].(map[string]any)
	values := maps.Clone(hardware["properties"].(map[string]any))
	null := map[string]any{"type": "null"}
	values["marketingName"], values["serialNumber"] = null, null
	osFields := []string{"name", "distributionId", "version", "kernelRelease"}
	system := map[string]any{
		"name":           map[string]any{"const": "Linux"},
		"distributionId": map[string]any{"oneOf": []map[string]any{null, {"type": "string", "pattern": "^[a-z0-9._-]+$", "maxLength": protocol.DeviceFactsV3DistributionIdUtf8Bytes}}},
		"version":        map[string]any{"oneOf": []map[string]any{null, {"type": "string", "minLength": 1, "maxLength": protocol.DeviceFactsV1OsVersionUtf8Bytes}}},
		"kernelRelease":  map[string]any{"type": "string", "minLength": 1, "maxLength": protocol.DeviceFactsV3KernelReleaseUtf8Bytes},
	}
	enum := func(states ...string) map[string]any { return map[string]any{"type": "string", "enum": states} }
	linux := map[string]any{
		"hashRevision":    map[string]any{"const": "brewmdm.device-facts/v3"},
		"platform":        map[string]any{"const": string(protocol.DeviceFactsPlatformV3Linux)},
		"collectedAt":     inherited["collectedAt"],
		"operatingSystem": closedOpenAPIObject(osFields, system),
		"hardware":        closedOpenAPIObject(hardware["required"].([]string), values),
		"runtime":         inherited["runtime"],
		"security": closedOpenAPIObject([]string{"uefiSecureBoot", "kernelLockdown", "selinux", "appArmor", "rootVolumeEncryption"}, map[string]any{
			"uefiSecureBoot":       enum("enabled", "disabled", "not-uefi", "unknown"),
			"kernelLockdown":       enum("none", "integrity", "confidentiality", "unknown"),
			"selinux":              enum("enforcing", "permissive", "not-active", "unknown"),
			"appArmor":             enum("enabled", "not-active", "unknown"),
			"rootVolumeEncryption": enum("dm-crypt", "none", "unknown"),
		}),
	}
	schemas["LinuxDeviceFactsV3"] = closedOpenAPIObject(fields, linux)

	ubuntu := maps.Clone(linux)
	noble := maps.Clone(system)
	noble["distributionId"] = map[string]any{"const": "ubuntu"}
	noble["version"] = map[string]any{"const": "24.04"}
	ubuntu["operatingSystem"] = closedOpenAPIObject(osFields, noble)
	ubuntu["hashRevision"] = map[string]any{"const": "brewmdm.device-facts/v5"}
	stamp := map[string]any{"type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"}
	ubuntu["collectedAt"] = stamp
	version := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9.+:~-]+$", "maxLength": protocol.DeviceFactsV5PackageVersionUtf8Bytes}
	update := closedOpenAPIObject([]string{"name", "architecture", "installed", "candidate", "eligibility"}, map[string]any{
		"name":         map[string]any{"type": "string", "pattern": "^[a-z0-9][a-z0-9+.-]+$", "maxLength": protocol.DeviceFactsV5PackageNameUtf8Bytes},
		"architecture": map[string]any{"type": "string", "pattern": "^[a-z0-9-]+$", "maxLength": protocol.DeviceFactsV5PackageArchitectureUtf8Bytes},
		"installed":    version, "candidate": version, "eligibility": enum("eligible", "held", "blocked"),
	})
	ubuntu["ubuntuSecurityUpdates"] = map[string]any{"oneOf": []map[string]any{
		closedOpenAPIObject([]string{"state"}, map[string]any{"state": enum("stale", "unavailable")}),
		closedOpenAPIObject([]string{"state", "observedAt", "indexExpiresAt", "updates"}, map[string]any{
			"state": map[string]any{"const": "complete"}, "observedAt": stamp, "indexExpiresAt": stamp,
			"updates": map[string]any{"type": "array", "maxItems": protocol.DeviceFactsV5MaximumUpdates, "items": update},
		}),
	}}
	schemas["LinuxDeviceFactsV5"] = closedOpenAPIObject(append(fields, "ubuntuSecurityUpdates"), ubuntu)
}
