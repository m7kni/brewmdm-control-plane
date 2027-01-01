// Package httpapi owns route composition and the cross-domain HTTP contracts.
package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewconfiguration"
	"github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/accountdriven"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	operationtransport "github.com/m7kni/brewmdm-control-plane/internal/transport"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Readiness checks dependencies without exposing their failure details.
type Readiness interface {
	Ready(context.Context) error
}

func addDeviceFactsOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	components := document["components"].(map[string]any)
	schemas := components["schemas"].(map[string]any)
	security := components["securitySchemes"].(map[string]any)
	security["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	nullableString := func(maximum uint64) map[string]any {
		return map[string]any{"oneOf": []map[string]any{{"type": "string", "minLength": 1, "maxLength": maximum}, {"type": "null"}}}
	}
	nullableInteger := func(maximum uint64) map[string]any {
		return map[string]any{"oneOf": []map[string]any{{"type": "integer", "minimum": 0, "maximum": maximum}, {"type": "null"}}}
	}
	nullableBoolean := map[string]any{"oneOf": []map[string]any{{"type": "boolean"}, {"type": "null"}}}
	schemas["DeviceFactsV1"] = closedOpenAPIObject([]string{"hashRevision", "collectedAt", "operatingSystem", "hardware", "runtime", "security"}, map[string]any{
		"hashRevision": map[string]any{"const": "brewmdm.device-facts/v1"}, "collectedAt": map[string]any{"type": "string", "format": "date-time"},
		"operatingSystem": closedOpenAPIObject([]string{"name", "version", "build"}, map[string]any{"name": map[string]any{"const": "macOS"}, "version": map[string]any{"type": "string", "minLength": 1, "maxLength": protocol.DeviceFactsV1OsVersionUtf8Bytes}, "build": map[string]any{"type": "string", "minLength": 1, "maxLength": protocol.DeviceFactsV1OsBuildUtf8Bytes}}),
		"hardware": closedOpenAPIObject([]string{"modelIdentifier", "marketingName", "architecture", "chip", "physicalMemoryBytes", "storageCapacityBytes", "storageFreeBytes", "serialNumber"}, map[string]any{
			"modelIdentifier": nullableString(protocol.DeviceFactsV1ModelIdentifierUtf8Bytes), "marketingName": nullableString(protocol.DeviceFactsV1MarketingNameUtf8Bytes), "architecture": map[string]any{"type": "string", "enum": []string{"arm64", "x86_64"}}, "chip": nullableString(protocol.DeviceFactsV1ChipUtf8Bytes),
			"physicalMemoryBytes": nullableInteger(protocol.DeviceFactsV1MaximumByteQuantity), "storageCapacityBytes": nullableInteger(protocol.DeviceFactsV1MaximumByteQuantity), "storageFreeBytes": nullableInteger(protocol.DeviceFactsV1MaximumByteQuantity), "serialNumber": nullableString(protocol.DeviceFactsV1SerialNumberUtf8Bytes),
		}),
		"runtime": closedOpenAPIObject([]string{"uptimeSeconds", "lastBootAt", "locale", "timeZone"}, map[string]any{"uptimeSeconds": nullableInteger(protocol.DeviceFactsV1MaximumUptimeSeconds), "lastBootAt": map[string]any{"oneOf": []map[string]any{{"type": "string", "format": "date-time"}, {"type": "null"}}}, "locale": nullableString(protocol.DeviceFactsV1LocaleUtf8Bytes), "timeZone": nullableString(protocol.DeviceFactsV1TimeZoneUtf8Bytes)}),
		"security": closedOpenAPIObject([]string{"systemIntegrityProtectionEnabled", "fileVaultEnabled", "gatekeeperEnabled", "firewallEnabled", "secureBoot", "xprotectVersion"}, map[string]any{
			"systemIntegrityProtectionEnabled": nullableBoolean, "fileVaultEnabled": nullableBoolean, "gatekeeperEnabled": nullableBoolean, "firewallEnabled": nullableBoolean,
			"secureBoot": map[string]any{"oneOf": []map[string]any{{"type": "string", "enum": []string{"full", "medium", "none"}}, {"type": "null"}}}, "xprotectVersion": nullableString(protocol.DeviceFactsV1XprotectVersionUtf8Bytes),
			"daemonPrivacyGrants": closedOpenAPIObject([]string{"fullDiskAccess", "appManagement"}, map[string]any{
				"fullDiskAccess": map[string]any{"type": "string", "enum": []string{"granted", "denied", "undetermined"}},
				"appManagement":  map[string]any{"type": "string", "enum": []string{"granted", "denied", "undetermined"}},
			}),
		}),
		"configurationProfiles": map[string]any{"type": "array", "maxItems": protocol.DeviceFactsV1MaximumConfigurationProfiles, "items": closedOpenAPIObject([]string{"identifier", "uuid", "displayName", "organization", "installedAt", "scope"}, map[string]any{
			"identifier":   map[string]any{"type": "string", "minLength": 1, "maxLength": protocol.DeviceFactsV1ProfileIdentifierUtf8Bytes},
			"uuid":         map[string]any{"type": "string", "minLength": 1, "maxLength": protocol.DeviceFactsV1ProfileUuidUtf8Bytes},
			"displayName":  nullableString(protocol.DeviceFactsV1ProfileDisplayNameUtf8Bytes),
			"organization": nullableString(protocol.DeviceFactsV1ProfileOrganizationUtf8Bytes),
			"installedAt":  map[string]any{"oneOf": []map[string]any{{"type": "string", "format": "date-time"}, {"type": "null"}}},
			"scope":        map[string]any{"type": "string", "enum": []string{"device", "user"}},
		})},
	})
	// DeviceFactsV2 is a parallel closed record: the v1 members with the v2
	// revision constant plus the optional fixed prefix-observation pair. The
	// two revisions are disjoint by their hashRevision constants.
	factsV1 := schemas["DeviceFactsV1"].(map[string]any)
	factsV2Properties := maps.Clone(factsV1["properties"].(map[string]any))
	prefixState := map[string]any{"type": "string", "enum": []string{"present", "absent", "undetermined"}}
	factsV2Properties["hashRevision"] = map[string]any{"const": "brewmdm.device-facts/v2"}
	factsV2Properties["homebrewPrefixObservations"] = closedOpenAPIObject([]string{"optHomebrew", "usrLocal"}, map[string]any{"optHomebrew": prefixState, "usrLocal": prefixState})
	legacyRequired := factsV1["required"].([]string)
	schemas["DeviceFactsV2"] = closedOpenAPIObject(legacyRequired, factsV2Properties)
	addLinuxDeviceFactsSchemas(schemas, factsV1)
	factsV3MacOSProperties := maps.Clone(factsV2Properties)
	factsV3MacOSProperties["hashRevision"] = map[string]any{"const": "brewmdm.device-facts/v3"}
	factsV3MacOSProperties["platform"] = map[string]any{"const": string(protocol.DeviceFactsPlatformV3MacOS)}
	schemas["MacOSDeviceFactsV3"] = closedOpenAPIObject(append([]string{"platform"}, legacyRequired...), factsV3MacOSProperties)
	factsV4Properties := maps.Clone(factsV3MacOSProperties)
	factsV4Properties["hashRevision"] = map[string]any{"const": "brewmdm.device-facts/v4"}
	installed := string(protocol.CommandLineToolsStateV4Installed)
	null := map[string]any{"type": "null"}
	tools := closedOpenAPIObject([]string{"state", "version", "path"}, map[string]any{
		"state": map[string]any{"enum": []string{installed, string(protocol.CommandLineToolsStateV4NotInstalled), string(protocol.CommandLineToolsStateV4Incomplete), string(protocol.CommandLineToolsStateV4Undetermined)}},
		"version": map[string]any{"oneOf": []map[string]any{null, {
			"type": "string", "pattern": `^[0-9]+(?:\.[0-9]+)*(?![\s\S])`, "maxLength": protocol.DeviceFactsV4CommandLineToolsVersionUtf8Bytes,
		}}},
		"path": map[string]any{"type": []string{"string", "null"}},
	})
	tools["if"] = map[string]any{"properties": map[string]any{"state": map[string]any{"const": installed}}}
	tools["then"] = map[string]any{"properties": map[string]any{"path": map[string]any{"const": protocol.CommandLineToolsPathV4}}}
	tools["else"] = map[string]any{"properties": map[string]any{"version": null, "path": null}}
	factsV4Properties["commandLineTools"] = tools
	schemas["MacOSDeviceFactsV4"] = closedOpenAPIObject(append([]string{"platform", "commandLineTools"}, legacyRequired...), factsV4Properties)
	factsSchema := map[string]any{"oneOf": []map[string]any{
		{"$ref": "#/components/schemas/DeviceFactsV1"},
		{"$ref": "#/components/schemas/DeviceFactsV2"},
		{"$ref": "#/components/schemas/MacOSDeviceFactsV3"},
		{"$ref": "#/components/schemas/MacOSDeviceFactsV4"},
		{"$ref": "#/components/schemas/LinuxDeviceFactsV3"},
		{"$ref": "#/components/schemas/LinuxDeviceFactsV5"},
	}}
	responses := func(statuses ...string) map[string]any {
		result := map[string]any{}
		for _, status := range statuses {
			result[status] = map[string]any{"description": http.StatusText(statusCode(status))}
		}
		return result
	}
	report := map[string]any{
		"summary": "Accept authenticated device facts", "security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"parameters":  []map[string]any{{"name": "Authorization", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}, {"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": factsSchema}}},
		"responses":   responses("200", "400", "401", "409", "413", "503"),
	}
	currentSchema := closedOpenAPIObject([]string{"deviceId", "observationId", "collectedAt", "acceptedAt", "facts"}, map[string]any{
		"deviceId": map[string]any{"type": "string", "format": "uuid"}, "observationId": map[string]any{"type": "string", "format": "uuid"},
		"collectedAt": map[string]any{"type": "string", "format": "date-time"}, "acceptedAt": map[string]any{"type": "string", "format": "date-time"}, "facts": factsSchema,
	})
	currentResponses := responses("200", "400", "401", "403", "404", "503")
	currentResponses["200"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": currentSchema}}
	current := map[string]any{
		"summary": "Read current device facts", "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{{"name": "deviceId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}, {"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}},
		"responses":  currentResponses,
	}
	paths["/agent/v1/device-facts"] = map[string]any{"post": report}
	paths["/api/v1/devices/{deviceId}/facts"] = map[string]any{"get": current}
}

func addExportOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	models := []string{"devices", "installed-packages", "package-rollups", "licences", "operations-outcomes", "policy-revisions", "vulnerability-findings", string(export.CompliancePostureDevices)}
	job := closedOpenAPIObject([]string{"id", "model", "sourceAt", "rowCount", "createdAt", "expiresAt"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "sourceAt": map[string]any{"type": "string", "format": "date-time"}, "rowCount": map[string]any{"type": "integer", "minimum": 0},
		"model":     map[string]any{"type": "string", "enum": models},
		"createdAt": map[string]any{"type": "string", "format": "date-time"}, "expiresAt": map[string]any{"type": "string", "format": "date-time"},
	})
	request := closedOpenAPIObject([]string{"model"}, map[string]any{"model": map[string]any{"type": "string", "enum": models}})
	createResponses := map[string]any{"201": map[string]any{"description": "Created", "content": map[string]any{"application/json": map[string]any{"schema": job}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "413": map[string]any{"description": "The export is larger than the largest file an export can be"}, "503": map[string]any{"description": "Service Unavailable"}}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	history := closedOpenAPIObject([]string{"id", "requestedByUserId", "model", "rowCount", "state", "createdAt", "expiresAt"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "requestedByUserId": map[string]any{"type": "string", "format": "uuid"},
		"model": map[string]any{"type": "string", "enum": models}, "rowCount": map[string]any{"type": "integer", "minimum": 0},
		"state":     map[string]any{"type": "string", "enum": []string{"available", "expired"}},
		"createdAt": map[string]any{"type": "string", "format": "date-time"}, "expiresAt": map[string]any{"type": "string", "format": "date-time"},
	})
	paths["/api/v1/exports"] = map[string]any{"get": map[string]any{
		"summary": "List durable export history", "security": security,
		"parameters": []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}},
		"responses":  map[string]any{"200": map[string]any{"description": "Export history", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": history}})}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Service Unavailable"}},
	}, "post": map[string]any{
		"summary": "Materialize an immutable fleet read-model export", "description": "The compliance-posture-devices model requires both reports.read and fleet.read for creation, history and download.", "security": security,
		"parameters":  []map[string]any{{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}}, {"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 16, "maxLength": 128}}, {"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": request}}}, "responses": createResponses,
	}}
	paths["/api/v1/exports/{exportID}/{format}"] = map[string]any{"get": map[string]any{
		"summary": "Download a stored export artifact", "security": security,
		"parameters": []map[string]any{{"name": "exportID", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}, {"name": "format", "in": "path", "required": true, "schema": map[string]any{"type": "string", "enum": []string{"json", "csv"}}}, {"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}},
		"responses":  map[string]any{"200": map[string]any{"description": "Stored artifact", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}, "text/csv": map[string]any{"schema": map[string]any{"type": "string"}}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "404": map[string]any{"description": "Not Found"}, "503": map[string]any{"description": "Service Unavailable"}},
	}}
}

func addBrewConfigurationOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	booleanNames := []string{"HOMEBREW_NO_ANALYTICS", "HOMEBREW_NO_AUTO_UPDATE", "HOMEBREW_NO_INSTALL_CLEANUP", "HOMEBREW_NO_INSTALL_UPGRADE", "HOMEBREW_NO_ENV_HINTS", "HOMEBREW_DISPLAY_INSTALL_TIMES", "HOMEBREW_VERBOSE", "HOMEBREW_BAT", "HOMEBREW_NO_COLOR", "HOMEBREW_NO_EMOJI", brewconfiguration.VerifyAttestationsSetting}
	settingObject := func(name any, value map[string]any) map[string]any {
		return closedOpenAPIObject([]string{"name", "value"}, map[string]any{"name": name, "value": value})
	}
	setting := map[string]any{"oneOf": []map[string]any{
		settingObject(map[string]any{"type": "string", "enum": booleanNames}, map[string]any{"type": "boolean"}),
		settingObject(map[string]any{"const": "HOMEBREW_AUTO_UPDATE_SECS"}, map[string]any{"type": "integer", "minimum": 60, "maximum": 604800}),
		settingObject(map[string]any{"const": "HOMEBREW_CLEANUP_MAX_AGE_DAYS"}, map[string]any{"type": "integer", "minimum": 0, "maximum": 365}),
		settingObject(map[string]any{"const": "HOMEBREW_DOWNLOAD_CONCURRENCY"}, map[string]any{"type": "integer", "minimum": 1, "maximum": 16}),
	}}
	legacySchema := closedOpenAPIObject([]string{"hashRevision", "revision", "issuedAt", "settings"}, map[string]any{
		"hashRevision": map[string]any{"enum": []string{protocol.BrewConfigurationV1HashRevision, protocol.BrewConfigurationV2HashRevision}}, "revision": map[string]any{"type": "integer", "minimum": 0}, "issuedAt": map[string]any{"type": "string", "format": "date-time"},
		"settings": map[string]any{"type": "array", "maxItems": protocol.BrewConfigurationV2MaximumSettingRecords, "items": setting},
	})
	proxyValue := func(description string) map[string]any {
		return map[string]any{"type": "string", "maxLength": protocol.BrewConfigurationV3MaximumProxyValueBytes, "description": description}
	}
	httpProxy := proxyValue("HTTP or HTTPS URL with a public IP literal and port, without credentials or path.")
	proxy := closedOpenAPIObject([]string{}, map[string]any{"https_proxy": httpProxy, "http_proxy": httpProxy, "all_proxy": proxyValue("HTTP, HTTPS, SOCKS5 or SOCKS5H URL with a public IP literal and port, without credentials or path."), "no_proxy": proxyValue("Comma-separated public IP literals without spaces, or the empty string.")})
	proxy["minProperties"] = 1
	v3Schema := closedOpenAPIObject([]string{"hashRevision", "revision", "issuedAt", "settings", "proxy"}, map[string]any{
		"hashRevision": map[string]any{"const": protocol.BrewConfigurationV3HashRevision}, "revision": map[string]any{"type": "integer", "minimum": 1}, "issuedAt": map[string]any{"type": "string", "format": "date-time"},
		"settings": map[string]any{"type": "array", "maxItems": protocol.BrewConfigurationV3MaximumSettingRecords, "items": setting}, "proxy": proxy,
	})
	documentSchema := map[string]any{"oneOf": []map[string]any{legacySchema, v3Schema}}
	targetGroup := closedOpenAPIObject([]string{"groupId", "revision"}, map[string]any{"groupId": map[string]any{"type": "string", "format": "uuid"}, "revision": map[string]any{"type": "integer", "minimum": 1}})
	setSchema := closedOpenAPIObject([]string{"id", "revision", "targetGroup", "document", "createdAt"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "revision": map[string]any{"type": "integer", "minimum": 1}, "targetGroup": map[string]any{"oneOf": []map[string]any{targetGroup, {"type": "null"}}},
		"document": documentSchema, "createdAt": map[string]any{"type": "string", "format": "date-time"},
	})
	nullableDocument := map[string]any{"oneOf": []map[string]any{documentSchema, {"type": "null"}}}
	nullableTimestamp := map[string]any{"oneOf": []map[string]any{{"type": "string", "format": "date-time"}, {"type": "null"}}}
	nullableRevision := map[string]any{"oneOf": []map[string]any{{"type": "integer", "minimum": 1}, {"type": "null"}}}
	endpointState := closedOpenAPIObject([]string{"endpointId", "intended", "acknowledgedRevision", "acknowledgedAt", "effective", "effectiveAt", "drifted", "attestations"}, map[string]any{
		"endpointId": map[string]any{"type": "string", "format": "uuid"}, "intended": nullableDocument, "acknowledgedRevision": nullableRevision, "acknowledgedAt": nullableTimestamp,
		"effective": nullableDocument, "effectiveAt": nullableTimestamp, "drifted": map[string]any{"type": "boolean"},
		"attestations": map[string]any{"type": "string", "enum": []string{brewconfiguration.AttestationsConfigured, brewconfiguration.AttestationsNotConfigured, brewconfiguration.AttestationsUnknown}},
	})
	schemas["BrewConfigurationV1"] = legacySchema
	schemas["BrewConfigurationV3"] = v3Schema
	schemas["BrewConfigurationSetV1"] = setSchema
	schemas["BrewConfigurationEndpointStateV1"] = endpointState
	browserSecurity := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	agentSecurity := []map[string]any{{"DeviceSessionBearer": []string{}}}
	browserParameters := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
	paths["/api/v1/brew-configuration"] = map[string]any{
		"get":  map[string]any{"summary": "List immutable Brew configuration revisions", "security": browserSecurity, "parameters": browserParameters, "responses": map[string]any{"200": map[string]any{"description": "Configuration revisions", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": setSchema}})}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Service Unavailable"}}},
		"post": map[string]any{"summary": "Publish an immutable Brew configuration revision", "security": browserSecurity, "parameters": browserParameters, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"targetGroup", "settings"}, map[string]any{"proxy": proxy, "targetGroup": map[string]any{"oneOf": []map[string]any{targetGroup, {"type": "null"}}}, "settings": map[string]any{"type": "array", "maxItems": protocol.BrewConfigurationV2MaximumSettingRecords, "items": setting}})}}}, "responses": map[string]any{"201": map[string]any{"description": "Created", "content": map[string]any{"application/json": map[string]any{"schema": setSchema}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Service Unavailable"}}},
	}
	paths["/api/v1/brew-configuration/effective"] = map[string]any{"get": map[string]any{"summary": "List intended and reported effective Brew configuration", "security": browserSecurity, "parameters": browserParameters, "responses": map[string]any{"200": map[string]any{"description": "Endpoint configuration state", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": endpointState}})}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Service Unavailable"}}}}
	document["paths"].(map[string]any)["/agent/v1/brew-configuration/effective"] = map[string]any{"get": map[string]any{"summary": "Fetch the selected Brew configuration document", "security": agentSecurity, "responses": map[string]any{"200": map[string]any{"description": "Selected configuration", "content": map[string]any{"application/json": map[string]any{"schema": documentSchema}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Service Unavailable"}}}, "post": map[string]any{"summary": "Report effective Brew configuration", "security": agentSecurity, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": documentSchema}}}, "responses": map[string]any{"204": map[string]any{"description": "Recorded"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Service Unavailable"}}}}
	acknowledgement := closedOpenAPIObject([]string{"revision", "digest"}, map[string]any{"revision": map[string]any{"type": "integer", "minimum": 1}, "digest": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}})
	document["paths"].(map[string]any)["/agent/v1/brew-configuration/acknowledgements"] = map[string]any{"post": map[string]any{"summary": "Acknowledge receipt of a Brew configuration document", "security": agentSecurity, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": acknowledgement}}}, "responses": map[string]any{"204": map[string]any{"description": "Recorded"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Service Unavailable"}}}}
	addBrowserSessionPaths(document, paths)
}

func statusCode(value string) int {
	code := 0
	for _, digit := range value {
		code = code*10 + int(digit-'0')
	}
	return code
}

type RouterConfig struct {
	ReleaseVersion  string
	BuildCommitSHA  string // Optional revision stamped into the running server binary.
	Ready           Readiness
	NodeReady       Readiness // Optional: this node is serving, not draining, and can write.
	UI              http.Handler
	BrowserSessions *auth.Store
	// BrowserOrigin is the origin browser sessions accept outside the OIDC-only
	// composition. Only tests build that composition; the serving one takes the
	// origin from its sign-in configuration and refuses this field.
	BrowserOrigin string
	// DeviceGroupScopes narrows browser sessions whose role assignment is
	// scoped to device groups (#2927). The serving composition sets it.
	DeviceGroupScopes        DeviceGroupScopeResolver
	MDM                      *MDMRoutesConfig
	MDMProfiles              *MDMProfileRoutesConfig
	MDMLayer                 *MDMLayerRoutesConfig
	MDMCohorts               *MDMCohortRoutesConfig
	MDMWithdrawals           *MDMConfigurationWithdrawalRoutesConfig
	MDMDeclarations          *MDMDeclarationRoutesConfig
	MDMDeclarationsRead      *MDMDeclarationsReadRoutesConfig
	MDMBuilder               *MDMBuilderRoutesConfig
	MDMOnboarding            *MDMPushOnboardingRoutesConfig
	MDMEnrolmentLifecycle    *MDMEnrolmentLifecycleRoutesConfig
	MDMInactiveRetirement    *MDMInactiveRetirementRoutesConfig
	MDMUpdateLatest          *MDMUpdateLatestRoutesConfig
	Posture                  *PostureRoutesConfig
	MDMDevices               *MDMDeviceRoutesConfig
	ADEOnboarding            *MDMADEOnboardingRoutesConfig
	ADERead                  *ADEReadRoutesConfig
	ADEProfiles              *ADEProfileRoutesConfig
	ADEMinimumRefusals       *OwnerADEMinimumRefusalRoutesConfig
	AppsCatalogue            *AppsCatalogueRoutesConfig
	CredentialAlarms         *CredentialAlarmRoutesConfig
	MDMConfiguration         *MDMConfigurationRoutesConfig
	MDMInventory             *MDMInventoryRoutesConfig
	MDMApplications          *MDMApplicationRoutesConfig
	MDMPackageCatalogue      *MDMPackageCatalogueRoutesConfig
	MDMSetupProgress         *MDMSetupProgressRoutesConfig
	MDMRemoteOperations      *MDMRemoteOperationsRoutesConfig
	MDMCommandCancel         *MDMCommandCancelRoutesConfig
	MDMSettingsCommands      *MDMSettingsCommandsRoutesConfig
	MDMLostMode              *MDMLostModeRoutesConfig
	MDMActivationLock        *MDMActivationLockRoutesConfig
	MDMFileVaultReveal       *MDMFileVaultRevealRoutesConfig
	MDMRecoveryLock          *MDMRecoveryLockRoutesConfig
	MDMLocalAdmin            *MDMLocalAdminRoutesConfig
	MDMDestructive           *MDMDestructiveRoutesConfig
	Agent                    *AgentRoutesConfig
	AgentRotation            *AgentRotationRoutesConfig
	CompanionNotices         *CompanionNoticeRoutesConfig
	App                      *AppRoutesConfig
	OwnerEnrollment          *OwnerEnrollmentRoutesConfig
	PreauthorizedEnrollment  *PreauthorizedEnrollmentRoutesConfig
	EnrollmentClaimQueue     *EnrollmentClaimQueueRoutesConfig
	OwnerRevocation          *OwnerRevocationRoutesConfig
	OwnerRetirement          *OwnerRetirementRoutesConfig
	DeviceErasure            *DeviceErasureRoutesConfig
	OwnerOperations          *OwnerOperationRoutesConfig
	OwnerCampaigns           *OwnerCampaignRoutesConfig
	EndpointSecrets          *EndpointSecretRoutesConfig
	PolicyTerms              *PolicyTermRoutesConfig
	DiagnosticsLevel         *DiagnosticsLevelRoutesConfig
	VettedCommands           *VettedCommandRoutesConfig
	ManagedScripts           *ManagedScriptRoutesConfig
	AgentManagedScripts      *AgentManagedScriptRoutesConfig
	AgentScriptWork          *AgentScriptWorkRoutesConfig
	UbuntuUpdates            *UbuntuUpdateRoutesConfig
	AgentUbuntuUpdates       *AgentUbuntuUpdateRoutesConfig
	Notifications            *NotificationRoutesConfig
	Brewfiles                *BrewfileRoutesConfig
	AuditExport              *AuditExportRoutesConfig
	SBOM                     *SBOMRoutesConfig
	SCIM                     *SCIMRoutesConfig
	APITokens                *APITokenRoutesConfig
	FleetConfig              *FleetConfigRoutesConfig
	FleetConfigApply         *FleetConfigApplyRoutesConfig
	CodeOwnership            *CodeOwnershipRoutesConfig
	Remediation              *RemediationRoutesConfig
	DeviceGroups             *DeviceGroupRoutesConfig
	DeviceMetadata           *DeviceMetadataRoutesConfig
	DeviceDetails            *DeviceDetailsRoutesConfig
	AppleBusinessActivities  *AppleBusinessActivityRoutesConfig
	DeviceFacts              *DeviceFactsRoutesConfig
	EffectivePolicyExplainer *EffectivePolicyExplainerRoutesConfig
	PolicyAssignmentState    *PolicyAssignmentStateRoutesConfig
	LifecycleDeadlines       *LifecycleDeadlineRoutesConfig
	OperationSchedules       *OperationScheduleRoutesConfig
	MaintenanceWindows       *MaintenanceWindowRoutesConfig
	AgentOperations          *operationtransport.Config
	UpgradeSafety            *UpgradeSafetyRoutesConfig
	AgentWaveTwo             *AgentWaveTwoRoutesConfig
	AgentEndpointUpdate      *AgentEndpointUpdateRoutesConfig
	AgentDiagnostics         *AgentDiagnosticsRoutesConfig
	AgentEndpointLogStream   *AgentEndpointLogStreamRoutesConfig
	RuntimeSurfaceStatus     *RuntimeSurfaceStatusRoutesConfig
	AgentBrewConfiguration   *AgentBrewConfigurationRoutesConfig
	AgentMirrorAssignment    *AgentMirrorAssignmentRoutesConfig
	MirrorMaterialization    *MirrorMaterializationRoutesConfig
	AgentVersionLockReceipts *VersionLockReceiptRoutesConfig
	AgentTapTrustReports     *TapTrustReportRoutesConfig
	PolicyAcknowledgements   *PolicyAcknowledgementRoutesConfig
	AgentCommands            *AgentCommandRoutesConfig
	OwnerCommands            *OwnerCommandRoutesConfig
	CommandAnalytics         *CommandAnalyticsRoutesConfig
	CommandAnalyticsReads    *CommandAnalyticsReadRoutesConfig
	CommandAnalyticsExport   *CommandAnalyticsExportRoutesConfig
	CommandAnalyticsControl  *CommandAnalyticsControlRoutesConfig
	AgentCustomAttributes    *AgentCustomAttributeRoutesConfig
	OwnerWaveTwo             *OwnerWaveTwoRoutesConfig
	OwnerEndpointUpdate      *OwnerEndpointUpdateRoutesConfig
	OwnerDiagnostics         *OwnerDiagnosticsRoutesConfig
	OwnerEndpointLogStream   *OwnerEndpointLogStreamRoutesConfig
	OwnerBaseline            *OwnerBaselineRoutesConfig
	OwnerServiceCertificates *OwnerServiceCertificateRoutesConfig
	OwnerEnrolmentIssuer     *OwnerEnrolmentIssuerRoutesConfig
	PolicySigningKey         *PolicySigningKeyRoutesConfig
	OwnerBrewConfiguration   *OwnerBrewConfigurationRoutesConfig
	OwnerMirrorAssignment    *OwnerMirrorAssignmentRoutesConfig
	OwnerCustomAttributes    *OwnerCustomAttributeRoutesConfig
	DependencyEdges          *DependencyEdgeRoutesConfig
	Taps                     *TapRoutesConfig
	EndpointUpdatePackages   *EndpointUpdatePackageRoutesConfig
	FleetDepth               *FleetDepthRoutesConfig
	PackageRollups           *PackageRollupRoutesConfig
	VersionLocks             *VersionLockRoutesConfig
	PackageTaxonomy          *PackageTaxonomyRoutesConfig
	LicenseRollups           *LicenseRollupRoutesConfig
	Advisories               *AdvisoryRoutesConfig
	ExternalDeviceMetadata   *ExternalDeviceMetadataRoutesConfig
	OwnerDashboard           *OwnerDashboardRoutesConfig
	WaveFiveReads            *WaveFiveReadRoutesConfig
	Catalogue                *CatalogueBrowserRoutesConfig
	AgentCatalogue           *AgentCatalogueRoutesConfig
	AgentManagedItems        *AgentManagedItemsRoutesConfig
	AgentAppReporting        *AgentAppReportingRoutesConfig
	Reports                  *report.HTTPConfig
	Exports                  *export.HTTPConfig
	Quota                    *quota.HTTPHandler
	Retention                *retention.RuntimePolicyHTTPConfig
	ConfigurableRetention    *ConfigurableRetentionRoutesConfig
	RuntimeSettings          *RuntimeSettingsRoutesConfig
	ThirdPartyPatcher        *ThirdPartyPatcherRoutesConfig
	Maintenance              *maintenance.HTTPHandler
	Onboarding               *OnboardingRoutesConfig
	AdvisoryHealth           *AdvisoryHealthRoutesConfig
	SystemNodes              *SystemNodesRoutesConfig
	MigrationWaves           *MigrationWaveRoutesConfig
	AccessLifecycle          *AccessLifecycleRoutesConfig
	OIDC                     *oidc.HTTPRoutesConfig
	UserEnrolment            *UserEnrolmentRoutesConfig
	// OIDCSessionAuthority selects the OIDC-only composition: no local sign-in,
	// recovery or per-reveal proof route is mounted, and a configuration that
	// supplies one is refused (oidc_only_composition.go). The serving binary
	// always sets it. A router without it is a test composition. Every session is
	// held to the same OIDC rules either way (internal/auth).
	OIDCSessionAuthority bool
	Logger               *slog.Logger
	Observe              interface {
		RequestCompleted(context.Context, obs.RequestEvent)
	}
}

var systemInfoCommitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

func NewRouter(config RouterConfig) (http.Handler, error) {
	return newRouterWithManifest(config, routeAuthorityManifest)
}

func newRouterWithManifest(config RouterConfig, manifest map[string]routeAuthority) (http.Handler, error) {
	if config.ReleaseVersion == "" {
		return nil, errors.New("release version is required")
	}
	if config.Ready == nil {
		return nil, errors.New("readiness dependency is required")
	}

	router := chi.NewRouter()
	agentOperations := map[string]authz.Capability{}
	agentGrants := map[string]apitoken.Scope{}
	readScopeOperations := readScopeRouteOperations{}
	selectedActions := map[string]string{}
	readScopesEnabled := false
	mcpMounted := false
	var vocabulary obs.RouteVocabulary
	var routeAuthorityState routeAuthorityRegistry
	router.Use(requestObservationBoundary(DeviceHostGateObservability{Logger: config.Logger, Observe: config.Observe}, &vocabulary))
	router.Use(backgroundPollMiddleware)
	router.Use(routeAuthorityBoundary(router, &routeAuthorityState))
	oidcOnly := false
	if config.OIDCSessionAuthority {
		if err := requireOIDCOnlyComposition(config); err != nil {
			return nil, err
		}
		oidcOnly = true
	}
	router.Use(stepUpBoundary(oidcOnly))
	fileVaultAgentApproval := false
	if config.APITokens != nil {
		_, granted := config.APITokens.Service.(interface {
			agentAuthority
			grantedAgentAuthority
		})
		fileVaultAgentApproval = oidcOnly && config.MDMFileVaultReveal != nil && granted
		if service, ok := config.APITokens.Service.(agentAuthority); ok {
			router.Use(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), agentAuthorityKey{}, service)))
				})
			})
		}
		if service, ok := config.APITokens.Service.(interface {
			readScopeAuthority
			ReadScopesEnabled() bool
		}); ok && service.ReadScopesEnabled() {
			readScopesEnabled = true
			router.Use(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), readAuthorityKey{}, readScopeAuthority(service))))
				})
			})
		}
	}
	if config.RuntimeSettings != nil {
		if source, ok := config.RuntimeSettings.Service.(runtimesettings.Source); ok {
			router.Use(withRuntimeSettingsSource(source))
		}
	}
	if config.BrowserSessions != nil {
		router.Use(sessionBodyGate(config.BrowserSessions))
	}
	if config.DeviceGroupScopes != nil {
		// A role assignment scoped to device groups narrows every browser
		// session it applies to (#2927), before any handler runs. It reads a
		// bulk action's body to learn the targets, so it sits below the session
		// gate, and below what the gate's check takes from the request.
		router.Use(deviceGroupScopeBoundary(config.DeviceGroupScopes))
	}
	router.Use(admitDefaultAgent)
	router.NotFound(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		// An old emailed link is not found, however its slashes are written; it
		// never opens the console.
		retired := oidcOnly && path.Clean("/"+request.URL.Path) == string(obs.RouteMagicLinkConfirmation)
		if config.UI != nil && !reservedPath(request.URL.Path) && !retired {
			config.UI.ServeHTTP(writer, request)
			return
		}
		http.Error(writer, http.StatusText(http.StatusNotFound), http.StatusNotFound)
	}))
	router.MethodNotAllowed(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		writer.WriteHeader(http.StatusMethodNotAllowed)
	}))

	router.Get("/healthz", func(writer http.ResponseWriter, _ *http.Request) {
		writeJSON(writer, http.StatusOK, map[string]string{"status": "ok"})
	})
	router.Get("/readyz", func(writer http.ResponseWriter, request *http.Request) {
		// A load balancer reads only the status. The body never says which
		// check failed: starting, draining, a read-only session or the database.
		err := config.Ready.Ready(request.Context())
		if err == nil && config.NodeReady != nil {
			err = config.NodeReady.Ready(request.Context())
		}
		if err != nil {
			writer.Header().Set("Cache-Control", "no-store")
			writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"status": "not-ready"})
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"status": "ready"})
	})
	if err := MountDependencyHealthRoutes(router, config.Ready); err != nil {
		return nil, err
	}
	router.Get("/api/v1/system/info", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		info := map[string]any{
			"service": "brewmdm-control-plane",
			"version": config.ReleaseVersion,
		}
		if systemInfoCommitSHA.MatchString(config.BuildCommitSHA) && strings.TrimLeft(config.BuildCommitSHA, "0") != "" {
			info["commitSha"] = config.BuildCommitSHA
		}
		writeJSON(writer, http.StatusOK, info)
	})
	router.Get("/api/v1/openapi.json", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		document := foundationOpenAPI(config.Agent != nil, config.AgentRotation != nil, config.OwnerEnrollment != nil, config.OwnerRevocation != nil, config.OwnerOperations != nil, config.AgentOperations != nil, config.AgentWaveTwo != nil, config.OwnerWaveTwo != nil, config.Quota != nil, config.OIDC != nil, config.Retention != nil, config.BrowserSessions != nil)
		if config.UserEnrolment != nil {
			addUserEnrolmentOpenAPI(document)
		}
		if config.OIDC != nil && config.OIDC.Admission != nil {
			addOIDCAdmissionOpenAPI(document, oidcOnly)
		}
		if config.OwnerRetirement != nil {
			addOwnerRetirementOpenAPI(document, config.OwnerRetirement.MaximumDevices)
		}
		if config.DeviceErasure != nil {
			addDeviceErasureOpenAPI(document)
		}
		if config.Maintenance != nil {
			addMaintenanceHealthOpenAPI(document)
		}
		if config.MDMOnboarding != nil {
			addMDMPushImportOpenAPI(document)
		}
		if config.MDMProfiles != nil {
			addMDMProfileUploadOpenAPI(document)
			addMDMProfileRemovalOpenAPI(document)
			_, download := config.MDMProfiles.Service.(mdmEditorRevisionDownloadService)
			if _, ok := config.MDMProfiles.Service.(mdmProfileEditorService); ok {
				addMDMProfileEditorOpenAPI(document)
				if download {
					addMDMEditorRevisionDownloadOpenAPI(document, mdmPPPCRevisionDownloadPath, "privacy settings")
				}
			}
			if _, ok := config.MDMProfiles.Service.(mdmSystemExtensionsEditorService); ok && download {
				addMDMEditorRevisionDownloadOpenAPI(document, mdmSystemExtensionsRevisionDownloadPath, "system extensions")
			}
			if _, ok := config.MDMProfiles.Service.(mdmCustomPreferenceService); ok {
				addMDMCustomPreferenceOpenAPI(document)
			}
			addMDMFileVaultDeliveryOpenAPI(document)
			if config.MDMProfiles.FileVaultEscrowEnabled {
				_, editor := config.MDMProfiles.Service.(mdmFileVaultEditorService)
				_, schedule := config.MDMProfiles.Service.(mdmFileVaultRotationScheduleService)
				addMDMFileVaultOpenAPI(document, editor, editor && schedule, config.MDMProfiles.FileVaultPool != nil)
				if editor && download {
					addMDMEditorRevisionDownloadOpenAPI(document, mdmFileVaultRevisionDownloadPath, "FileVault")
				}
			}
			boundRefusalParametersOpenAPI(document)
		}
		if config.MDMCohorts != nil {
			addMDMCohortOpenAPI(document)
		}
		if config.MDMWithdrawals != nil {
			AddMDMConfigurationWithdrawalOpenAPI(document)
		}
		if config.MDMLayer != nil {
			addMDMLayerOpenAPI(document)
		}
		if config.MDMDeclarations != nil {
			addMDMDeclarationOpenAPI(document)
		}
		if config.MDMDeclarationsRead != nil {
			addMDMDeclarationsReadOpenAPI(document)
		}
		if config.MDMBuilder != nil {
			addMDMBuilderOpenAPI(document)
		}
		if config.MDMConfiguration != nil {
			addMDMConfigurationReadOpenAPI(document)
		}
		if config.MDMSetupProgress != nil {
			addMDMSetupProgressOpenAPI(document)
			if config.MDMSetupProgress.AgentService != nil {
				addAgentSetupProgressOpenAPI(document)
			}
		}
		if config.ADEOnboarding != nil && config.ADEOnboarding.Enabled {
			addMDMADEOnboardingOpenAPI(document)
		}
		if config.ADERead != nil {
			addADEReadOpenAPI(document)
			if config.ADERead.ManualSync != nil {
				addADEManualSyncOpenAPI(document)
			}
		}
		if config.ADEProfiles != nil {
			addADEProfileOpenAPI(document)
		}
		if config.ADEMinimumRefusals != nil {
			addOwnerADEMinimumRefusalOpenAPI(document)
		}
		if config.AppsCatalogue != nil {
			addAppsCatalogueOpenAPI(document)
			if config.AppsCatalogue.Configurations != nil {
				addAppConfigurationOpenAPI(document)
			}
			if config.AppsCatalogue.Removals != nil {
				addAppsCatalogueRemovalOpenAPI(document)
			}
			if config.AppsCatalogue.Registration != nil {
				addAppsBooksLocationSetupOpenAPI(document)
			}
			if config.AppsCatalogue.Assignments != nil {
				addAppsAssignmentOpenAPI(document)
			}
		}
		if config.CredentialAlarms != nil {
			addCredentialAlarmOpenAPI(document)
		}
		if config.MDMDevices != nil {
			addMDMDeviceFactsOpenAPI(document)
			if config.MDMDevices.FleetCertificates != nil {
				addFleetCertificateOpenAPI(document, config.MDMDevices.Limits)
			}
			addMDMEnrolmentReadOpenAPI(document, oidcOnly)
			addMDMSecurityBaselineOpenAPI(document)
		}
		if config.MDMSettingsCommands != nil {
			addMDMSettingsCommandsOpenAPI(document)
		}
		if config.MDMRemoteOperations != nil {
			addMDMRemoteOperationsOpenAPI(document)
		}
		if config.MDMCommandCancel != nil {
			addMDMCommandCancelOpenAPI(document)
		}
		if config.MDMLostMode != nil {
			addMDMLostModeOpenAPI(document)
		}
		if config.MDMActivationLock != nil {
			addMDMActivationLockOpenAPI(document)
		}
		if config.MDMFileVaultReveal != nil {
			addMDMFileVaultRevealOpenAPI(document, fileVaultAgentApproval)
		}
		if config.MDMRecoveryLock != nil {
			addMDMRecoveryLockOpenAPI(document)
		}
		if config.MDMLocalAdmin != nil {
			addMDMLocalAdminOpenAPI(document)
		}
		if config.MDMDestructive != nil {
			addMDMDestructiveOpenAPI(document)
		}
		if config.MDMApplications != nil {
			addMDMApplicationAgentOpenAPI(document)
			addMDMApplicationDeliveriesOpenAPI(document)
		}
		if config.MDMPackageCatalogue != nil {
			addMDMPackageCatalogueOpenAPI(document)
			addMDMSelfServiceOpenAPI(document)
		}
		if config.MDMEnrolmentLifecycle != nil {
			addMDMEnrolmentLifecycleOpenAPI(document)
			if config.MDMEnrolmentLifecycle.Links != nil {
				addMDMEnrolmentLinksOpenAPI(document, config.UserEnrolment != nil)
			}
		}
		if config.MDMInactiveRetirement != nil {
			addMDMInactiveRetirementOpenAPI(document)
		}
		if config.MDMUpdateLatest != nil {
			addMDMUpdateLatestOpenAPI(document, config.MDMUpdateLatest.Limits)
		}
		if config.Posture != nil {
			addPostureOpenAPI(document, config.Posture.Limits)
			if config.Posture.Benchmarks != nil {
				addPostureBenchmarkOpenAPI(document, config.Posture.Limits)
			}
		}
		if config.WaveFiveReads != nil {
			addWaveFiveReadOpenAPI(document)
		}
		if config.Catalogue != nil {
			addCatalogueOpenAPI(document)
		}
		if config.AgentCatalogue != nil {
			addAgentCatalogueOpenAPI(document)
		}
		if config.AgentManagedItems != nil {
			addAgentManagedItemsOpenAPI(document)
		}
		if config.CompanionNotices != nil {
			addCompanionNoticeOpenAPI(document)
		}
		if config.App != nil {
			addAppOpenAPI(document)
		}
		if config.AgentAppReporting != nil {
			addAgentAppReportingOpenAPI(document)
		}
		if config.AgentEndpointUpdate != nil {
			addAgentEndpointUpdateOpenAPI(document)
		}
		if config.OwnerEndpointUpdate != nil {
			addOwnerEndpointUpdateOpenAPI(document)
		}
		if config.PreauthorizedEnrollment != nil {
			addPreauthorizedEnrollmentOpenAPI(document)
		}
		if config.Agent != nil && config.Agent.PreauthorizedClaims != nil {
			addPreauthorizedClaimOpenAPI(document)
		}
		if config.AgentEndpointLogStream != nil || config.OwnerEndpointLogStream != nil {
			addEndpointLogStreamOpenAPI(document, config.AgentEndpointLogStream != nil, config.OwnerEndpointLogStream != nil)
		}
		if config.OwnerBaseline != nil {
			addOwnerBaselineOpenAPI(document, config.OwnerBaseline.Limits)
		}
		if config.OwnerServiceCertificates != nil {
			addOwnerServiceCertificateOpenAPI(document, config.OwnerServiceCertificates.Limits, oidcOnly)
			if config.OwnerServiceCertificates.BuiltInCA != nil {
				addOwnerServiceCAOpenAPI(document, config.OwnerServiceCertificates.Limits, oidcOnly)
			}
		}
		if config.OwnerEnrolmentIssuer != nil {
			addOwnerEnrolmentIssuerOpenAPI(document, config.OwnerEnrolmentIssuer.Limits, oidcOnly)
		}
		if config.PolicySigningKey != nil {
			addPolicySigningKeyOpenAPI(document, oidcOnly)
		}
		if config.EndpointUpdatePackages != nil {
			addEndpointUpdatePackageOpenAPI(document)
		}
		if config.EnrollmentClaimQueue != nil || config.FleetDepth != nil {
			addWaveSixDepthOpenAPI(document, config.EnrollmentClaimQueue != nil, config.FleetDepth != nil)
		}
		if config.PackageRollups != nil {
			addPackageRollupOpenAPI(document)
		}
		if config.VersionLocks != nil {
			addVersionLockOpenAPI(document)
			if config.VersionLocks.CompareManifests != nil {
				addVersionLockCompareOpenAPI(document)
			}
			if config.VersionLocks.Author != nil {
				addVersionLockAuthorOpenAPI(document)
			}
			if config.VersionLocks.GroupLocks != nil {
				addVersionLockGroupLockOpenAPI(document)
			}
		}
		if config.AgentVersionLockReceipts != nil {
			addVersionLockReceiptOpenAPI(document)
		}
		if config.AgentTapTrustReports != nil {
			addTapTrustReportOpenAPI(document)
		}
		if config.LicenseRollups != nil {
			addLicenseRollupOpenAPI(document)
		}
		if config.Advisories != nil {
			addAdvisoryOpenAPI(document)
			if config.Advisories.Risk != nil {
				addAdvisoryRiskOpenAPI(document)
			}
		}
		if config.OwnerDashboard != nil {
			addOwnerDashboardOpenAPI(document)
		}
		if config.Reports != nil {
			addReportOpenAPI(document)
		}
		if config.Exports != nil {
			addExportOpenAPI(document)
		}
		if config.DeviceGroups != nil {
			addDeviceGroupOpenAPI(document)
			if config.DeviceGroups.Assignments != nil {
				addDeviceGroupAssignedItemsOpenAPI(document)
			}
		}
		if config.DeviceMetadata != nil {
			addDeviceMetadataOpenAPI(document)
		}
		if config.DeviceDetails != nil {
			addDeviceDetailsOpenAPI(document)
		}
		if config.AppleBusinessActivities != nil {
			addAppleBusinessActivityOpenAPI(document)
		}
		if config.DeviceFacts != nil {
			addDeviceFactsOpenAPI(document)
		}
		if config.EffectivePolicyExplainer != nil {
			AddEffectivePolicyExplainerOpenAPI(document)
		}
		if config.PolicyAssignmentState != nil {
			AddPolicyAssignmentStateOpenAPI(document)
		}
		if config.LifecycleDeadlines != nil {
			addLifecycleDeadlineOpenAPI(document)
		}
		if config.AgentBrewConfiguration != nil || config.OwnerBrewConfiguration != nil {
			addBrewConfigurationOpenAPI(document)
		}
		if config.AgentMirrorAssignment != nil || config.OwnerMirrorAssignment != nil {
			addMirrorAssignmentOpenAPI(document)
		}
		if config.OwnerMirrorAssignment != nil {
			addMirrorWithdrawalOpenAPI(document)
		}
		if config.MirrorMaterialization != nil {
			addMirrorMaterializationOpenAPI(document)
		}
		if config.PolicyAcknowledgements != nil {
			addPolicyAcknowledgementOpenAPI(document)
		}
		if config.UpgradeSafety != nil {
			addUpgradeSafetyOpenAPI(document)
		}
		if config.RuntimeSurfaceStatus != nil {
			addRuntimeSurfaceStatusOpenAPI(document)
		}
		if config.AgentCommands != nil || config.OwnerCommands != nil {
			addCommandOpenAPI(document)
		}
		addCommandAnalyticsOpenAPI(document, config.CommandAnalytics)
		addCommandAnalyticsControlOpenAPI(document, config.CommandAnalyticsControl)
		addCommandAnalyticsExportOpenAPI(document, config.CommandAnalyticsExport)
		if config.AgentCustomAttributes != nil || config.OwnerCustomAttributes != nil {
			addCustomAttributeOpenAPI(document)
		}
		if config.DependencyEdges != nil {
			addDependencyEdgeOpenAPI(document)
		}
		if config.Taps != nil {
			addTapOpenAPI(document)
		}
		if config.OperationSchedules != nil {
			addOperationScheduleOpenAPI(document)
		}
		if config.MaintenanceWindows != nil {
			addMaintenanceWindowOpenAPI(document)
		}
		if config.OwnerCampaigns != nil {
			addOwnerCampaignOpenAPI(document)
		}
		addEndpointSecretOpenAPI(document, config.EndpointSecrets)
		if config.PackageTaxonomy != nil {
			addPackageTaxonomyOpenAPI(document)
		}
		addPolicyTermOpenAPI(document, config.PolicyTerms)
		if config.OwnerWaveTwo != nil {
			if _, ok := config.OwnerWaveTwo.Reads.(ownerUpgradeDeferralReader); ok {
				addOwnerUpgradeDeferralsOpenAPI(document)
			}
		}
		addDiagnosticsLevelOpenAPI(document, config.DiagnosticsLevel)
		addVettedCommandOpenAPI(document, config.VettedCommands)
		addManagedScriptOpenAPI(document, config.ManagedScripts, config.AgentManagedScripts)
		addUbuntuUpdateOpenAPI(document, config.UbuntuUpdates, config.AgentUbuntuUpdates)
		addNotificationOpenAPI(document, config.Notifications)
		addBrewfileOpenAPI(document, config.Brewfiles)
		addAuditExportOpenAPI(document, config.AuditExport, oidcOnly)
		addSBOMOpenAPI(document, config.SBOM)
		addSCIMOpenAPI(document, config.SCIM)
		if config.APITokens != nil {
			AddAPITokenOpenAPI(document)
		}
		if config.FleetConfig != nil {
			if err := AddFleetConfigOpenAPI(document); err != nil {
				writeFailure(writer, FailureSet{Dependency: err})
				return
			}
			if config.FleetConfigApply != nil {
				if err := AddFleetConfigApplyOpenAPI(document); err != nil {
					writeFailure(writer, FailureSet{Dependency: err})
					return
				}
			}
		}
		if config.CodeOwnership != nil {
			if err := AddCodeOwnershipOpenAPI(document); err != nil {
				writeFailure(writer, FailureSet{Dependency: err})
				return
			}
		}
		addRemediationOpenAPI(document, config.Remediation)
		addOnboardingOpenAPI(document, config.Onboarding)
		addAdvisoryHealthOpenAPI(document, config.AdvisoryHealth)
		addSystemNodesOpenAPI(document, config.SystemNodes)
		addMigrationWaveOpenAPI(document, config.MigrationWaves)
		if config.AccessLifecycle != nil {
			addAccessLifecycleOpenAPI(document)
			if config.AccessLifecycle.CustomRoles != nil {
				addCustomRoleOpenAPI(document)
			}
		}
		if config.ConfigurableRetention != nil {
			addConfigurableRetentionOpenAPI(document)
		}
		if config.RuntimeSettings != nil {
			addRuntimeSettingsOpenAPI(document)
			if _, ok := config.RuntimeSettings.Service.(deviceViewPreferencesService); ok {
				addDeviceViewPreferencesOpenAPI(document)
			}
			if config.RuntimeSettings.OutboundMail != nil {
				addOutboundMailOpenAPI(document)
			}
			if config.RuntimeSettings.PackageStorage != nil {
				addPackageStorageOpenAPI(document)
			}
			if config.RuntimeSettings.GitCredential != nil {
				addGitCredentialOpenAPI(document)
				addGitWebhookOpenAPI(document)
			}
		}
		if config.ThirdPartyPatcher != nil {
			addThirdPartyPatcherOpenAPI(document)
		}
		addOperatorOpenAPI(document, config)
		if config.APITokens != nil {
			addAgentOperationsOpenAPI(document, agentOperations, agentGrants)
			if readScopesEnabled {
				addReadScopeOpenAPI(document, readScopeOperations)
			}
			if len(selectedActions) != 0 {
				addSelectedActionsOpenAPI(document, selectedActions)
			}
			if mcpMounted {
				addMCPReadOpenAPI(document)
			}
		}
		if oidcOnly {
			retireHumanOpenAPI(document)
		}
		addMatchingExportOpenAPI(document)
		addHandlerContracts(document)
		addUnsupportedHeadParameters(document)
		writeJSON(writer, http.StatusOK, document)
	})
	if config.BrowserSessions != nil {
		sessions := browserSessionRoutesTestConfig{
			Store:                config.BrowserSessions,
			OIDCOnly:             oidcOnly,
			DeviceErasureMounted: config.DeviceErasure != nil,
			// The device read runtime is composed whenever Apple MDM is
			// configured, before any credential is installed.
			AppleMDMDisabled:       config.MDMDevices == nil,
			LinuxEnrolmentDisabled: config.PreauthorizedEnrollment == nil,
			DeviceGroupScopes:      config.DeviceGroupScopes,
		}
		if config.MDMDeclarations != nil {
			sessions.ProtectedRelayWriter, _ = config.MDMDeclarations.Service.(protectedRelayEligibility)
		}
		if oidcOnly {
			sessions.ExpectedOrigin = config.OIDC.ExpectedOrigin
		} else {
			sessions.ExpectedOrigin = config.BrowserOrigin
		}
		if err := mountBrowserSessionRoutes(router, sessions); err != nil {
			return nil, err
		}
	}
	if config.MDMConfiguration != nil {
		if err := MountMDMConfigurationRoutes(router, *config.MDMConfiguration); err != nil {
			return nil, err
		}
	}
	if config.MDMSetupProgress != nil {
		if err := MountMDMSetupProgressRoutes(router, *config.MDMSetupProgress); err != nil {
			return nil, err
		}
	}
	if config.ADEOnboarding != nil {
		if err := MountMDMADEOnboardingRoutes(router, *config.ADEOnboarding); err != nil {
			return nil, err
		}
	}
	if config.ADERead != nil {
		if err := MountADEReadRoutes(router, *config.ADERead); err != nil {
			return nil, err
		}
	}
	if config.ADEProfiles != nil {
		if err := MountADEProfileRoutes(router, *config.ADEProfiles); err != nil {
			return nil, err
		}
	}
	if config.ADEMinimumRefusals != nil {
		if err := MountOwnerADEMinimumRefusalRoutes(router, *config.ADEMinimumRefusals); err != nil {
			return nil, err
		}
	}
	if config.AppsCatalogue != nil {
		if err := MountAppsCatalogueRoutes(router, *config.AppsCatalogue); err != nil {
			return nil, err
		}
	}
	if config.CredentialAlarms != nil {
		if err := MountCredentialAlarmRoutes(router, *config.CredentialAlarms); err != nil {
			return nil, err
		}
	}
	if config.MDMDevices != nil {
		deviceReads := *config.MDMDevices
		deviceReads.FileVaultRotationEnabled = config.MDMProfiles != nil && config.MDMProfiles.FileVaultEscrowEnabled && config.MDMProfiles.FileVaultPool != nil
		deviceReads.SetupAssistantReleaseEnabled = config.MDMRemoteOperations != nil
		deviceReads.FileVaultRevealEnabled = config.MDMFileVaultReveal != nil
		deviceReads.FileVaultAgentApprovalEnabled = fileVaultAgentApproval
		if config.MDMDestructive != nil {
			deviceReads.returnToService = config.MDMDestructive.Service
		}
		if err := MountMDMDeviceRoutes(router, deviceReads); err != nil {
			return nil, err
		}
		if err := MountMDMSecurityBaselineRoutes(router, *config.MDMDevices); err != nil {
			return nil, err
		}
	}
	if config.MDMSettingsCommands != nil {
		if err := MountMDMSettingsCommandsRoutes(router, *config.MDMSettingsCommands); err != nil {
			return nil, err
		}
	}
	if config.MDMRemoteOperations != nil {
		if err := MountMDMRemoteOperationsRoutes(router, *config.MDMRemoteOperations); err != nil {
			return nil, err
		}
	}
	if config.MDMCommandCancel != nil {
		if err := MountMDMCommandCancelRoutes(router, *config.MDMCommandCancel); err != nil {
			return nil, err
		}
	}
	if config.MDMLostMode != nil {
		if err := MountMDMLostModeRoutes(router, *config.MDMLostMode); err != nil {
			return nil, err
		}
	}
	if config.MDMActivationLock != nil {
		if err := MountMDMActivationLockRoutes(router, *config.MDMActivationLock); err != nil {
			return nil, err
		}
	}
	if config.MDMFileVaultReveal != nil {
		fileVaultReveal := *config.MDMFileVaultReveal
		fileVaultReveal.agentApproval = fileVaultAgentApproval
		if err := MountMDMFileVaultRevealRoutes(router, fileVaultReveal); err != nil {
			return nil, err
		}
	}
	if config.MDMRecoveryLock != nil {
		if err := MountMDMRecoveryLockRoutes(router, *config.MDMRecoveryLock); err != nil {
			return nil, err
		}
	}
	if config.MDMLocalAdmin != nil {
		if err := MountMDMLocalAdminRoutes(router, *config.MDMLocalAdmin); err != nil {
			return nil, err
		}
	}
	if config.MDMDestructive != nil {
		if err := MountMDMDestructiveRoutes(router, *config.MDMDestructive); err != nil {
			return nil, err
		}
	}
	if config.MDMInventory != nil {
		if err := MountMDMInventoryRoutes(router, *config.MDMInventory); err != nil {
			return nil, err
		}
	}
	if config.MDMApplications != nil {
		if err := MountMDMApplicationRoutes(router, *config.MDMApplications); err != nil {
			return nil, err
		}
	}
	if config.MDMPackageCatalogue != nil {
		if err := MountMDMPackageCatalogueRoutes(router, *config.MDMPackageCatalogue); err != nil {
			return nil, err
		}
	}
	if config.MDMProfiles != nil {
		if err := MountMDMProfileRoutes(router, *config.MDMProfiles); err != nil {
			return nil, err
		}
	}
	if config.MDMCohorts != nil {
		if err := MountMDMCohortRoutes(router, *config.MDMCohorts); err != nil {
			return nil, err
		}
	}
	if config.MDMWithdrawals != nil {
		if err := MountMDMConfigurationWithdrawalRoutes(router, *config.MDMWithdrawals); err != nil {
			return nil, err
		}
	}
	if config.MDMLayer != nil {
		if err := MountMDMLayerRoutes(router, *config.MDMLayer); err != nil {
			return nil, err
		}
	}
	if config.MDMDeclarations != nil {
		if err := MountMDMDeclarationRoutes(router, *config.MDMDeclarations); err != nil {
			return nil, err
		}
	}
	if config.MDMDeclarationsRead != nil {
		if err := MountMDMDeclarationsReadRoutes(router, *config.MDMDeclarationsRead); err != nil {
			return nil, err
		}
	}
	if config.MDMBuilder != nil {
		if err := MountMDMBuilderRoutes(router, *config.MDMBuilder); err != nil {
			return nil, err
		}
	}
	if config.MDMOnboarding != nil {
		if err := MountMDMPushOnboardingRoutes(router, *config.MDMOnboarding); err != nil {
			return nil, err
		}
	}
	if config.MDMEnrolmentLifecycle != nil {
		if err := MountMDMEnrolmentLifecycleRoutes(router, *config.MDMEnrolmentLifecycle); err != nil {
			return nil, err
		}
		if config.MDMEnrolmentLifecycle.Links != nil {
			mountMDMEnrolmentLinkRoutes(router, *config.MDMEnrolmentLifecycle, config.UserEnrolment)
		}
	}
	if config.MDMInactiveRetirement != nil {
		if err := MountMDMInactiveRetirementRoutes(router, *config.MDMInactiveRetirement); err != nil {
			return nil, err
		}
	}
	if config.MDMUpdateLatest != nil {
		if err := MountMDMUpdateLatestRoutes(router, *config.MDMUpdateLatest); err != nil {
			return nil, err
		}
	}
	if config.Posture != nil {
		if err := MountPostureRoutes(router, *config.Posture); err != nil {
			return nil, err
		}
	}
	if config.MDM != nil {
		if err := MountMDMRoutes(router, *config.MDM); err != nil {
			return nil, err
		}
	}
	if config.Agent != nil {
		if err := MountAgentRoutes(router, *config.Agent); err != nil {
			return nil, err
		}
	}
	if config.AgentRotation != nil {
		if err := MountAgentRotationRoutes(router, *config.AgentRotation); err != nil {
			return nil, err
		}
	}
	if config.CompanionNotices != nil {
		if err := MountCompanionNoticeRoutes(router, *config.CompanionNotices); err != nil {
			return nil, err
		}
	}
	if config.App != nil {
		if err := MountAppRoutes(router, *config.App); err != nil {
			return nil, err
		}
	}
	if config.OwnerEnrollment != nil {
		if err := MountOwnerEnrollmentRoutes(router, *config.OwnerEnrollment); err != nil {
			return nil, err
		}
	}
	if config.PreauthorizedEnrollment != nil {
		if err := MountPreauthorizedEnrollmentRoutes(router, *config.PreauthorizedEnrollment); err != nil {
			return nil, err
		}
	}
	if config.EnrollmentClaimQueue != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("enrollment claim queue requires browser sessions")
		}
		if err := MountEnrollmentClaimQueueRoutes(router, *config.EnrollmentClaimQueue); err != nil {
			return nil, err
		}
	}
	if config.OwnerRevocation != nil {
		if err := MountOwnerRevocationRoutes(router, *config.OwnerRevocation); err != nil {
			return nil, err
		}
	}
	if config.OwnerRetirement != nil {
		if err := MountOwnerRetirementRoutes(router, *config.OwnerRetirement); err != nil {
			return nil, err
		}
	}
	if config.DeviceErasure != nil {
		if err := MountDeviceErasureRoutes(router, *config.DeviceErasure); err != nil {
			return nil, err
		}
	}
	if config.OwnerOperations != nil {
		if err := MountOwnerOperationRoutes(router, *config.OwnerOperations); err != nil {
			return nil, err
		}
	}
	if config.OwnerCampaigns != nil {
		if err := MountOwnerCampaignRoutes(router, *config.OwnerCampaigns); err != nil {
			return nil, err
		}
	}
	if config.DeviceGroups != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("device groups require browser sessions")
		}
		groupRoutes := *config.DeviceGroups
		// Mirror the source route mounts, not the presence of dormant services
		// or retained assignments in storage.
		groupRoutes.assignmentRuntimes.Cohorts = config.MDMCohorts != nil
		groupRoutes.assignmentRuntimes.Layers = config.MDMLayer != nil
		groupRoutes.assignmentRuntimes.Posture = config.Posture != nil
		groupRoutes.assignmentRuntimes.InactiveRetirement = config.MDMInactiveRetirement != nil
		groupRoutes.assignmentRuntimes.TapDistribution = config.Taps != nil
		groupRoutes.assignmentRuntimes.PreauthorisedEnrolment = config.PreauthorizedEnrollment != nil
		if err := MountDeviceGroupRoutes(router, groupRoutes); err != nil {
			return nil, err
		}
		if err := MountDeviceGroupRuleRoutes(router, *config.DeviceGroups); err != nil {
			return nil, err
		}
	}
	if config.DeviceMetadata != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("device metadata requires browser sessions")
		}
		if err := MountDeviceMetadataRoutes(router, *config.DeviceMetadata); err != nil {
			return nil, err
		}
	}
	if config.DeviceDetails != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("device details require browser sessions")
		}
		if err := MountDeviceDetailsRoutes(router, *config.DeviceDetails); err != nil {
			return nil, err
		}
	}
	if config.AppleBusinessActivities != nil {
		if err := mountAppleBusinessActivityRoutes(router, *config.AppleBusinessActivities); err != nil {
			return nil, err
		}
	}
	if config.DeviceFacts != nil {
		if err := MountDeviceFactsRoutes(router, *config.DeviceFacts); err != nil {
			return nil, err
		}
	}
	if config.EffectivePolicyExplainer != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("effective-policy explainer requires browser sessions")
		}
		if err := MountEffectivePolicyExplainerRoutes(router, *config.EffectivePolicyExplainer); err != nil {
			return nil, err
		}
	}
	if config.PolicyAssignmentState != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("policy assignment state requires browser sessions")
		}
		if err := MountPolicyAssignmentStateRoutes(router, *config.PolicyAssignmentState); err != nil {
			return nil, err
		}
	}
	if config.LifecycleDeadlines != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("lifecycle deadlines require browser sessions")
		}
		if err := MountLifecycleDeadlineRoutes(router, *config.LifecycleDeadlines); err != nil {
			return nil, err
		}
	}
	if config.OperationSchedules != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("operation schedules require browser sessions")
		}
		if err := MountOperationScheduleRoutes(router, *config.OperationSchedules); err != nil {
			return nil, err
		}
	}
	if config.MaintenanceWindows != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("maintenance windows require browser sessions")
		}
		if err := MountMaintenanceWindowRoutes(router, config.MaintenanceWindows); err != nil {
			return nil, err
		}
	}
	if config.AgentOperations != nil {
		if err := operationtransport.Mount(router, *config.AgentOperations); err != nil {
			return nil, err
		}
	}
	if config.UpgradeSafety != nil {
		if err := MountUpgradeSafetyRoutes(router, *config.UpgradeSafety); err != nil {
			return nil, err
		}
	}
	if config.AgentWaveTwo != nil {
		if err := MountAgentWaveTwoRoutes(router, *config.AgentWaveTwo); err != nil {
			return nil, err
		}
	}
	if config.AgentEndpointUpdate != nil {
		if err := MountAgentEndpointUpdateRoutes(router, *config.AgentEndpointUpdate); err != nil {
			return nil, err
		}
	}
	if config.AgentDiagnostics != nil {
		if err := MountAgentDiagnosticsRoutes(router, *config.AgentDiagnostics); err != nil {
			return nil, err
		}
	}
	if config.AgentEndpointLogStream != nil {
		if err := MountAgentEndpointLogStreamRoutes(router, *config.AgentEndpointLogStream); err != nil {
			return nil, err
		}
	}
	if config.RuntimeSurfaceStatus != nil {
		if err := MountRuntimeSurfaceStatusRoutes(router, *config.RuntimeSurfaceStatus); err != nil {
			return nil, err
		}
	}
	if config.AgentBrewConfiguration != nil {
		if err := MountAgentBrewConfigurationRoutes(router, *config.AgentBrewConfiguration); err != nil {
			return nil, err
		}
	}
	if config.AgentMirrorAssignment != nil {
		if err := MountAgentMirrorAssignmentRoutes(router, *config.AgentMirrorAssignment); err != nil {
			return nil, err
		}
	}
	if config.MirrorMaterialization != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("mirror materialisation owner route requires browser sessions")
		}
		if err := MountMirrorMaterializationRoutes(router, *config.MirrorMaterialization); err != nil {
			return nil, err
		}
	}
	if config.AgentVersionLockReceipts != nil {
		if err := MountVersionLockReceiptRoutes(router, *config.AgentVersionLockReceipts); err != nil {
			return nil, err
		}
	}
	if config.AgentTapTrustReports != nil {
		if err := MountTapTrustReportRoutes(router, *config.AgentTapTrustReports); err != nil {
			return nil, err
		}
	}
	if config.AgentCommands != nil {
		if err := MountAgentCommandRoutes(router, *config.AgentCommands); err != nil {
			return nil, err
		}
	}
	if config.OwnerCommands != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("owner commands require browser sessions")
		}
		if err := MountOwnerCommandRoutes(router, *config.OwnerCommands); err != nil {
			return nil, err
		}
	}
	if err := registerCommandAnalyticsRoutes(router, config.CommandAnalytics); err != nil {
		return nil, err
	}
	if err := registerCommandAnalyticsReadRoutes(router, config.CommandAnalyticsReads); err != nil {
		return nil, err
	}
	if err := registerCommandAnalyticsExportRoutes(router, config.CommandAnalyticsExport); err != nil {
		return nil, err
	}
	if err := registerCommandAnalyticsControlRoutes(router, config.CommandAnalyticsControl); err != nil {
		return nil, err
	}
	if config.AgentCustomAttributes != nil {
		if err := MountAgentCustomAttributeRoutes(router, *config.AgentCustomAttributes); err != nil {
			return nil, err
		}
	}
	if config.OwnerCustomAttributes != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("owner custom attributes require browser sessions")
		}
		if err := MountOwnerCustomAttributeRoutes(router, *config.OwnerCustomAttributes); err != nil {
			return nil, err
		}
	}
	if config.DependencyEdges != nil {
		if err := MountDependencyEdgeRoutes(router, *config.DependencyEdges); err != nil {
			return nil, err
		}
	}
	if config.Taps != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("taps require browser sessions")
		}
		if err := MountTapRoutes(router, *config.Taps); err != nil {
			return nil, err
		}
	}
	if config.OwnerWaveTwo != nil {
		if err := MountOwnerWaveTwoRoutes(router, *config.OwnerWaveTwo); err != nil {
			return nil, err
		}
	}
	if config.OwnerEndpointUpdate != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("endpoint update owner routes require browser sessions")
		}
		if err := MountOwnerEndpointUpdateRoutes(router, *config.OwnerEndpointUpdate); err != nil {
			return nil, err
		}
	}
	if config.OwnerDiagnostics != nil {
		if err := MountOwnerDiagnosticsRoutes(router, *config.OwnerDiagnostics); err != nil {
			return nil, err
		}
	}
	if config.OwnerEndpointLogStream != nil {
		if err := MountOwnerEndpointLogStreamRoutes(router, *config.OwnerEndpointLogStream); err != nil {
			return nil, err
		}
	}
	if config.OwnerBaseline != nil {
		if err := MountOwnerBaselineRoutes(router, *config.OwnerBaseline); err != nil {
			return nil, err
		}
	}
	if config.OwnerServiceCertificates != nil {
		if err := MountOwnerServiceCertificateRoutes(router, *config.OwnerServiceCertificates); err != nil {
			return nil, err
		}
	}
	if config.OwnerEnrolmentIssuer != nil {
		if err := MountOwnerEnrolmentIssuerRoutes(router, *config.OwnerEnrolmentIssuer); err != nil {
			return nil, err
		}
	}
	if config.PolicySigningKey != nil {
		if err := MountPolicySigningKeyRoutes(router, *config.PolicySigningKey); err != nil {
			return nil, err
		}
	}
	if config.OwnerBrewConfiguration != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("brew configuration owner routes require browser sessions")
		}
		if err := MountOwnerBrewConfigurationRoutes(router, *config.OwnerBrewConfiguration); err != nil {
			return nil, err
		}
	}
	if config.OwnerMirrorAssignment != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("mirror assignment owner routes require browser sessions")
		}
		if err := MountOwnerMirrorAssignmentRoutes(router, *config.OwnerMirrorAssignment); err != nil {
			return nil, err
		}
	}
	if config.PolicyAcknowledgements != nil {
		if err := MountPolicyAcknowledgementRoutes(router, *config.PolicyAcknowledgements); err != nil {
			return nil, err
		}
	}
	if config.EndpointUpdatePackages != nil {
		if err := MountEndpointUpdatePackageRoutes(router, *config.EndpointUpdatePackages); err != nil {
			return nil, err
		}
	}
	if config.FleetDepth != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("fleet depth requires browser sessions")
		}
		if err := MountFleetDepthRoutes(router, *config.FleetDepth); err != nil {
			return nil, err
		}
	}
	if config.PackageRollups != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("package rollups require browser sessions")
		}
		if err := MountPackageRollupRoutes(router, *config.PackageRollups); err != nil {
			return nil, err
		}
	}
	if config.VersionLocks != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("version-lock visibility requires browser sessions")
		}
		if err := MountVersionLockRoutes(router, *config.VersionLocks); err != nil {
			return nil, err
		}
	}
	if config.PackageTaxonomy != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("package-taxonomy visibility requires browser sessions")
		}
		if err := MountPackageTaxonomyRoutes(router, *config.PackageTaxonomy); err != nil {
			return nil, err
		}
	}
	if config.LicenseRollups != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("licence rollups require browser sessions")
		}
		if err := MountLicenseRollupRoutes(router, *config.LicenseRollups); err != nil {
			return nil, err
		}
	}
	if config.Advisories != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("advisory reads require browser sessions")
		}
		if err := MountAdvisoryRoutes(router, *config.Advisories); err != nil {
			return nil, err
		}
	}
	if config.ExternalDeviceMetadata != nil {
		if err := MountExternalDeviceMetadataRoutes(router, *config.ExternalDeviceMetadata); err != nil {
			return nil, err
		}
	}
	if config.OwnerDashboard != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("owner dashboard requires browser sessions")
		}
		if err := MountOwnerDashboardRoutes(router, *config.OwnerDashboard); err != nil {
			return nil, err
		}
	}
	if config.WaveFiveReads != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("wave 5 reads require browser sessions")
		}
		if err := MountWaveFiveReadRoutes(router, *config.WaveFiveReads); err != nil {
			return nil, err
		}
	}
	if config.Catalogue != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("catalogue browser routes require browser sessions")
		}
		if err := MountCatalogueBrowserRoutes(router, *config.Catalogue); err != nil {
			return nil, err
		}
	}
	if config.AgentCatalogue != nil {
		if err := MountAgentCatalogueRoutes(router, *config.AgentCatalogue); err != nil {
			return nil, err
		}
	}
	if config.AgentManagedItems != nil {
		if err := MountAgentManagedItemsRoutes(router, *config.AgentManagedItems); err != nil {
			return nil, err
		}
	}
	if config.AgentAppReporting != nil {
		if err := MountAgentAppReportingRoutes(router, *config.AgentAppReporting); err != nil {
			return nil, err
		}
	}
	if config.Reports != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("report routes require browser sessions")
		}
		reports := *config.Reports
		reports.WrapReportRead = func(handler http.HandlerFunc) http.Handler { return agentOperation{authz.ReportsRead, handler} }
		reports.WrapScheduleWrite = func(handler http.HandlerFunc) http.Handler { return agentOperation{authz.ReportsManage, handler} }
		if err := report.MountHTTPRoutes(router, reports); err != nil {
			return nil, err
		}
	}
	if config.Exports != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("export routes require browser sessions")
		}
		exports := *config.Exports
		exports.WrapOperation = func(h http.HandlerFunc) http.Handler { return agentOperation{authz.FleetRead, h} }
		if err := export.MountHTTPRoutes(router, exports); err != nil {
			return nil, err
		}
	}
	if config.Quota != nil {
		router.Method(http.MethodGet, string(obs.RouteAdmissionQuotas), agentOperation{authz.GovernanceRead, config.Quota.GetAdmissionQuotas})
	}
	if config.Retention != nil {
		ret := *config.Retention
		ret.WrapRead = func(h http.HandlerFunc) http.Handler { return agentOperation{authz.GovernanceRead, h} }
		ret.WrapMutation = func(h http.HandlerFunc) http.Handler { return agentOperation{authz.GovernanceMutate, h} }
		if err := retention.MountRuntimePolicyHTTPRoutes(router, ret); err != nil {
			return nil, err
		}
	}
	if config.ConfigurableRetention != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("configurable retention requires browser sessions")
		}
		if err := MountConfigurableRetentionRoutes(router, *config.ConfigurableRetention); err != nil {
			return nil, err
		}
	}
	if config.RuntimeSettings != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("runtime settings require browser sessions")
		}
		if err := MountRuntimeSettingsRoutes(router, *config.RuntimeSettings); err != nil {
			return nil, err
		}
	}
	if config.ThirdPartyPatcher != nil {
		if config.BrowserSessions == nil {
			return nil, errors.New("third-party patcher settings require browser sessions")
		}
		if err := MountThirdPartyPatcherRoutes(router, *config.ThirdPartyPatcher); err != nil {
			return nil, err
		}
	}
	if config.Maintenance != nil {
		router.Method(http.MethodGet, string(obs.RouteMaintenanceHealth), agentOperation{authz.GovernanceRead, config.Maintenance.GetHealth})
	}
	if err := MountOnboardingRoutes(router, config.Onboarding); err != nil {
		return nil, err
	}
	if err := MountAdvisoryHealthRoutes(router, config.AdvisoryHealth); err != nil {
		return nil, err
	}
	if err := MountSystemNodesRoutes(router, config.SystemNodes); err != nil {
		return nil, err
	}
	if err := MountMigrationWaveRoutes(router, config.MigrationWaves); err != nil {
		return nil, err
	}
	if config.AccessLifecycle != nil {
		accessLifecycle := *config.AccessLifecycle
		accessLifecycle.oidcOnly = oidcOnly
		if err := MountAccessLifecycleRoutes(router, &accessLifecycle); err != nil {
			return nil, err
		}
	}
	if config.UserEnrolment != nil {
		if config.OIDC == nil || config.OIDC.ExpectedOrigin != config.UserEnrolment.ExpectedOrigin {
			return nil, errors.New("user enrolment requires OIDC on the same origin")
		}
		if err := MountUserEnrolmentRoutes(router, *config.UserEnrolment); err != nil {
			return nil, err
		}
	}
	if config.OIDC != nil {
		oidcRoutes := *config.OIDC
		oidcRoutes.WrapConnectionRead = func(h http.HandlerFunc) http.Handler { return agentOperation{authz.AccessRead, h} }
		if err := oidc.MountHTTPRoutes(router, oidcRoutes); err != nil {
			return nil, err
		}
	}
	if err := MountEndpointSecretRoutes(router, config.EndpointSecrets); err != nil {
		return nil, err
	}
	if err := MountPolicyTermRoutes(router, config.PolicyTerms); err != nil {
		return nil, err
	}
	if err := MountDiagnosticsLevelRoutes(router, config.DiagnosticsLevel); err != nil {
		return nil, err
	}
	if err := MountVettedCommandRoutes(router, config.VettedCommands); err != nil {
		return nil, err
	}
	if err := MountManagedScriptRoutes(router, config.ManagedScripts); err != nil {
		return nil, err
	}
	if err := MountAgentScriptWorkRoutes(router, config.AgentScriptWork); err != nil {
		return nil, err
	}
	if err := MountUbuntuUpdateRoutes(router, config.UbuntuUpdates); err != nil {
		return nil, err
	}
	if err := MountAgentUbuntuUpdateRoutes(router, config.AgentUbuntuUpdates); err != nil {
		return nil, err
	}
	if err := MountAgentManagedScriptRoutes(router, config.AgentManagedScripts); err != nil {
		return nil, err
	}
	if err := MountNotificationRoutes(router, config.Notifications); err != nil {
		return nil, err
	}
	if err := MountBrewfileRoutes(router, config.Brewfiles); err != nil {
		return nil, err
	}
	if err := MountAuditExportRoutes(router, config.AuditExport); err != nil {
		return nil, err
	}
	if err := MountSBOMRoutes(router, config.SBOM); err != nil {
		return nil, err
	}
	if err := MountSCIMRoutes(router, config.SCIM); err != nil {
		return nil, err
	}
	if config.APITokens != nil {
		if err := MountAPITokenRoutes(router, *config.APITokens); err != nil {
			return nil, err
		}
	}
	if config.FleetConfig != nil {
		if err := MountFleetConfigRoutes(router, *config.FleetConfig); err != nil {
			return nil, err
		}
	}
	if config.CodeOwnership != nil {
		if err := MountCodeOwnershipRoutes(router, *config.CodeOwnership); err != nil {
			return nil, err
		}
	}
	if config.FleetConfigApply != nil {
		if config.FleetConfig == nil {
			return nil, errors.New("fleet configuration apply requires the export and plan routes")
		}
		if err := MountFleetConfigApplyRoutes(router, *config.FleetConfigApply); err != nil {
			return nil, err
		}
		mountFleetConfigConsoleApply(router, *config.FleetConfig, config.FleetConfigApply.Service)
	}
	if err := MountRemediationRoutes(router, config.Remediation); err != nil {
		return nil, err
	}
	if oidcOnly {
		if err := refuseRetiredHumanRoutes(router); err != nil {
			return nil, err
		}
	}
	if config.APITokens != nil {
		maskedGETs := map[string]readScopedOperation{}
		_, selected := config.APITokens.Service.(selectedAuthority)
		if _, ok := config.APITokens.Service.(agentAuthority); ok {
			if err := chi.Walk(router, func(method, pattern string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
				// An unusable declaration fails router initialisation below.
				if capability, grant, ok, err := agentAdmission(manifest[method+" "+pattern], handler); ok && err == nil {
					agentOperations[method+" "+pattern] = capability
					if grant != "" {
						agentGrants[method+" "+pattern] = grant
					} else if action := apitoken.SelectedAction(method + " " + pattern); selected && action != "" {
						selectedActions[method+" "+pattern] = action
					}
				}
				if op, ok := handler.(registeredReadScopeOperation); ok && readScopesEnabled {
					readScopeOperations[method+" "+pattern] = op.readScope()
				}
				if op, ok := handler.(readScopedOperation); ok && readScopesEnabled && method == http.MethodGet {
					maskedGETs[pattern] = op
				}
				return nil
			}); err != nil {
				return nil, err
			}
		}
		if authority, ok := config.APITokens.Service.(mcpReadAuthority); ok && readScopesEnabled {
			var err error
			mcpMounted, err = mountMCPReadRoute(router, authority, config.ReleaseVersion, maskedGETs)
			if err != nil {
				return nil, err
			}
		}
	}
	var err error
	routeAuthorityState, err = compileRouteAuthority(router, manifest)
	if err != nil {
		return nil, err
	}
	vocabulary, err = mountedRouteVocabulary(router)
	if err != nil {
		return nil, err
	}
	return router, nil
}

// mountedRouteVocabulary is called once after all conditional mounts and before
// the router is published. Only trusted chi metadata, never request paths, enter
// the vocabulary. The synthetic refusal route belongs to the outer host gate.
func mountedRouteVocabulary(router chi.Routes) (obs.RouteVocabulary, error) {
	patterns := []string{deviceHostRefusedRoute}
	err := chi.Walk(router, func(_ string, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		// Walk collapses wildcard mount joins only once; RoutePattern repeats
		// that normalization for stacked root composers. Use the same trusted
		// metadata normalization at startup as completion uses at request time.
		patternContext := chi.NewRouteContext()
		patternContext.RoutePatterns = []string{pattern}
		patterns = append(patterns, patternContext.RoutePattern())
		return nil
	})
	return obs.NewRouteVocabulary(patterns), err
}

type requestObservationBoundaryKey struct{}

// ObserveHTTPRoutes freezes the complete mounted topology at server assembly,
// after all application composers. Do not mount more routes after publishing it.
// The outer boundary owns logging, request IDs and spans; inner NewRouter
// boundaries remain useful standalone but are bypassed under this boundary.
func ObserveHTTPRoutes(base http.Handler, observation DeviceHostGateObservability) (http.Handler, error) {
	if _, ok := base.(chi.Routes); !ok {
		return nil, errors.New("HTTP observation requires a chi router")
	}
	router := chi.NewRouter()
	var vocabulary obs.RouteVocabulary
	router.Use(requestObservationBoundary(observation, &vocabulary))
	router.Mount("/", base)
	var err error
	vocabulary, err = mountedRouteVocabulary(router)
	if err != nil {
		return nil, err
	}
	return router, nil
}

func requestObservationBoundary(observation DeviceHostGateObservability, vocabulary *obs.RouteVocabulary) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		observed := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestObservationBoundaryKey{}, true)))
		}))
		if observation.Observe != nil {
			observed = observabilityMiddleware(observation.Observe, vocabulary)(observed)
		}
		observed = RequestLoggingMiddleware(observation.Logger)(observed)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Context().Value(requestObservationBoundaryKey{}) == true {
				next.ServeHTTP(w, r)
				return
			}
			observed.ServeHTTP(w, r)
		})
	}
}

// requestStartRoute gives the pre-routing observer only fixed probe paths,
// mounted Platform SSO templates, or the host gate's synthetic refusal.
// Other route templates are resolved on completion, after chi has routed.
func requestStartRoute(request *http.Request, vocabulary *obs.RouteVocabulary) string {
	if route := chi.RouteContext(request.Context()); route != nil && route.RoutePattern() == deviceHostRefusedRoute {
		return deviceHostRefusedRoute
	}
	if request.URL == nil || request.URL.RawPath != "" {
		return ""
	}
	path := request.URL.Path
	switch path {
	case string(obs.RouteHealth):
		return string(obs.RouteHealth)
	case string(obs.RouteReady):
		return string(obs.RouteReady)
	case "/readyz/database":
		return "/readyz/database"
	}
	if request.Method == http.MethodGet {
		if accountdriven.IsAuthenticationPath(path) {
			return string(vocabulary.Lookup(accountdriven.AuthenticationPattern))
		}
		if path == accountdriven.EmployeeCallbackPath || path == accountdriven.DiscoveryPath {
			return string(vocabulary.Lookup(path))
		}
		if path == enrol.ADEWebPath || path == oidc.ADECallbackPath {
			return string(vocabulary.Lookup(path))
		}
		if path == oidc.PlatformSSOCallbackPath {
			return string(vocabulary.Lookup(oidc.PlatformSSOCallbackPath))
		}
		if enrol.IsPlatformSSOStartPath(path) {
			return string(vocabulary.Lookup(enrol.PlatformSSOStartPattern))
		}
	}
	return ""
}

func observabilityMiddleware(observer interface {
	RequestCompleted(context.Context, obs.RequestEvent)
}, vocabulary *obs.RouteVocabulary) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			started := time.Now()
			remote := trace.SpanContextFromContext(propagation.TraceContext{}.Extract(context.Background(), propagation.HeaderCarrier(request.Header)))
			method, _ := observedMethod(request.Method)
			var span trace.Span
			if starter, ok := observer.(interface {
				RequestStarted(context.Context, obs.Method, string, string) (context.Context, trace.Span)
			}); ok {
				// Continue the inbound trace (in production, the edge's) so the
				// edge and origin spans form one trace. Its sampled flag is
				// inbound data: the sampler applies the local ratio instead.
				ctx := request.Context()
				// Its tracestate is caller text, so it is not kept.
				if remote.IsValid() {
					ctx = trace.ContextWithRemoteSpanContext(ctx, remote.WithTraceState(trace.TraceState{}))
				}
				ctx, span = starter.RequestStarted(ctx, method, requestStartRoute(request, vocabulary), RequestID(request.Context()))
				request = request.WithContext(ctx)
			}
			attribution, _ := request.Context().Value(requestLogAttributionKey{}).(*requestLogAttribution)
			if attribution == nil {
				attribution = &requestLogAttribution{}
				request = request.WithContext(context.WithValue(request.Context(), requestLogAttributionKey{}, attribution))
			}
			attribution.bind(request.Context(), span)
			captured := &statusWriter{ResponseWriter: writer, status: http.StatusOK, attribution: attribution}
			defer func() {
				// Record even when a handler panics. Preserve the panic for the server's
				// recovery boundary, but do not report an unwritten response as a success.
				panicValue := recover()
				route := vocabulary.Lookup(chi.RouteContext(request.Context()).RoutePattern())
				status := captured.status
				if panicValue != nil {
					status = http.StatusInternalServerError
				} else if logged, ok := writer.(*requestLogStatusWriter); ok {
					status = logged.status
				} else if request.Context().Err() != nil && !captured.wroteHeader {
					status = clientClosedRequestStatus
				}
				errorType := obs.ErrorNone
				if status >= http.StatusInternalServerError {
					errorType = obs.ErrorUnexpected
				}
				observer.RequestCompleted(request.Context(), obs.RequestEvent{Method: method, Route: route, StatusCode: status, ErrorType: errorType, Duration: time.Since(started), Vocabulary: vocabulary})
				// End while the panic is recovered. A directly deferred SDK End
				// records the raw panic as an exception, even on injected providers.
				if span != nil {
					span.End()
				}
				if panicValue != nil {
					panic(panicValue)
				}
			}()
			next.ServeHTTP(captured, request)
		})
	}
}

type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	attribution *requestLogAttribution
}

// Unwrap lets transport controls traverse this attribution wrapper without
// changing its response status or event reporting behavior.
func (writer *statusWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}

func (writer *statusWriter) WriteHeader(status int) {
	if writer.wroteHeader {
		return
	}
	writer.wroteHeader = true
	writer.status = status
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *statusWriter) Write(body []byte) (int, error) {
	if !writer.wroteHeader {
		writer.WriteHeader(http.StatusOK)
	}
	return writer.ResponseWriter.Write(body)
}

func (writer *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	connection, buffered, err := http.NewResponseController(writer.ResponseWriter).Hijack()
	if err == nil {
		writer.status = http.StatusSwitchingProtocols
		writer.wroteHeader = true
	}
	return connection, buffered, err
}

func observedMethod(value string) (obs.Method, bool) {
	switch value {
	case http.MethodGet:
		return obs.MethodGet, true
	case http.MethodPost:
		return obs.MethodPost, true
	case http.MethodPut:
		return obs.MethodPut, true
	case http.MethodDelete:
		return obs.MethodDelete, true
	case http.MethodHead:
		return obs.MethodHead, true
	case http.MethodPatch:
		return obs.MethodPatch, true
	case http.MethodOptions:
		return obs.MethodOptions, true
	case http.MethodConnect:
		return obs.MethodConnect, true
	case http.MethodTrace:
		return obs.MethodTrace, true
	default:
		return obs.MethodOther, true
	}
}

// observedRoute is the legacy closed authentication vocabulary used by older
// contract tests. Request telemetry uses mountedRouteVocabulary instead.
func observedRoute(value string) (obs.Route, bool) {
	switch value {
	case deviceHostRefusedRoute:
		return obs.RouteDeviceHostRefused, true
	case string(obs.RouteHealth):
		return obs.RouteHealth, true
	case string(obs.RouteReady):
		return obs.RouteReady, true
	case string(obs.RouteSystemInfo):
		return obs.RouteSystemInfo, true
	case string(obs.RouteOpenAPI):
		return obs.RouteOpenAPI, true
	case string(obs.RouteDevelopmentSession):
		return obs.RouteDevelopmentSession, true
	case string(obs.RouteBrowserSession):
		return obs.RouteBrowserSession, true
	case string(obs.RouteBrowserSessionRefresh):
		return obs.RouteBrowserSessionRefresh, true
	case string(obs.RouteBrowserSessionLogout):
		return obs.RouteBrowserSessionLogout, true
	case string(obs.RouteAgentEnrollmentClaims):
		return obs.RouteAgentEnrollmentClaims, true
	case string(obs.RouteAgentReaderSelection):
		return obs.RouteAgentReaderSelection, true
	case string(obs.RouteAgentEnrollmentChallenges):
		return obs.RouteAgentEnrollmentChallenges, true
	case string(obs.RouteAgentEnrollmentComplete):
		return obs.RouteAgentEnrollmentComplete, true
	case string(obs.RouteAgentAuthenticationChallenges):
		return obs.RouteAgentAuthenticationChallenges, true
	case string(obs.RouteAgentAuthenticationSession):
		return obs.RouteAgentAuthenticationSession, true
	case string(obs.RouteAgentRotationChallenges):
		return obs.RouteAgentRotationChallenges, true
	case string(obs.RouteAgentRotationComplete):
		return obs.RouteAgentRotationComplete, true
	case string(obs.RouteOwnerEnrollmentClaims):
		return obs.RouteOwnerEnrollmentClaims, true
	case string(obs.RouteOwnerEnrollmentApprove):
		return obs.RouteOwnerEnrollmentApprove, true
	case string(obs.RouteOwnerEnrollmentReject):
		return obs.RouteOwnerEnrollmentReject, true
	case string(obs.RouteOwnerDeviceRevoke):
		return obs.RouteOwnerDeviceRevoke, true
	case string(obs.RouteOwnerDeviceRetirements):
		return obs.RouteOwnerDeviceRetirements, true
	case string(obs.RouteAgentHomebrewInventory):
		return obs.RouteAgentHomebrewInventory, true
	case string(obs.RouteAgentPolicyBootstrap):
		return obs.RouteAgentPolicyBootstrap, true
	case string(obs.RouteAgentEffectivePolicy):
		return obs.RouteAgentEffectivePolicy, true
	case string(obs.RouteAgentHomebrewContainment):
		return obs.RouteAgentHomebrewContainment, true
	case string(obs.RouteAgentEndpointUpdateResolve):
		return obs.RouteAgentEndpointUpdateResolve, true
	case string(obs.RouteAgentEndpointUpdateStages):
		return obs.RouteAgentEndpointUpdateStages, true
	case string(obs.RouteAgentEndpointUpdateOutcomes):
		return obs.RouteAgentEndpointUpdateOutcomes, true
	case string(obs.RouteOwnerDeviceUpdateRing):
		return obs.RouteOwnerDeviceUpdateRing, true
	case string(obs.RouteOwnerEndpointUpdateReleases):
		return obs.RouteOwnerEndpointUpdateReleases, true
	case string(obs.RouteOwnerEndpointUpdateRelease):
		return obs.RouteOwnerEndpointUpdateRelease, true
	case string(obs.RouteOwnerEndpointUpdateRollbacks):
		return obs.RouteOwnerEndpointUpdateRollbacks, true
	case string(obs.RouteOwnerEndpointUpdatePromote):
		return obs.RouteOwnerEndpointUpdatePromote, true
	case string(obs.RouteOwnerEndpointUpdateHalt):
		return obs.RouteOwnerEndpointUpdateHalt, true
	case string(obs.RouteOwnerEndpointUpdatePackage):
		return obs.RouteOwnerEndpointUpdatePackage, true
	case string(obs.RouteAgentEndpointUpdatePackage):
		return obs.RouteAgentEndpointUpdatePackage, true
	case string(obs.RouteOwnerDevices):
		return obs.RouteOwnerDevices, true
	case string(obs.RouteOwnerDevice):
		return obs.RouteOwnerDevice, true
	case string(obs.RouteOwnerDeviceInventory):
		return obs.RouteOwnerDeviceInventory, true
	case string(obs.RouteOwnerDeviceCompliance):
		return obs.RouteOwnerDeviceCompliance, true
	case string(obs.RouteOwnerDeviceInventoryHistory):
		return obs.RouteOwnerDeviceInventoryHistory, true
	case string(obs.RouteOwnerDeviceInventoryDiff):
		return obs.RouteOwnerDeviceInventoryDiff, true
	case string(obs.RouteOwnerPackageInventory):
		return obs.RouteOwnerPackageInventory, true
	case string(obs.RouteOwnerPackageInventoryHistory):
		return obs.RouteOwnerPackageInventoryHistory, true
	case string(obs.RouteOwnerHomebrewBreach):
		return obs.RouteOwnerHomebrewBreach, true
	case string(obs.RouteOwnerHomebrewBreachClearance):
		return obs.RouteOwnerHomebrewBreachClearance, true
	case string(obs.RouteOwnerDeviceComplianceHistory):
		return obs.RouteOwnerDeviceComplianceHistory, true
	case string(obs.RouteOwnerDeviceTimeline):
		return obs.RouteOwnerDeviceTimeline, true
	case string(obs.RouteOwnerDevicePackageAdoption):
		return obs.RouteOwnerDevicePackageAdoption, true
	case string(obs.RouteOwnerPolicy):
		return obs.RouteOwnerPolicy, true
	case string(obs.RouteOwnerPolicyActivate):
		return obs.RouteOwnerPolicyActivate, true
	case string(obs.RouteOwnerOperations):
		return obs.RouteOwnerOperations, true
	case string(obs.RouteOwnerOperation):
		return obs.RouteOwnerOperation, true
	case string(obs.RouteOwnerOperationCancel):
		return obs.RouteOwnerOperationCancel, true
	case string(obs.RouteOwnerOperationCampaigns):
		return obs.RouteOwnerOperationCampaigns, true
	case string(obs.RouteOwnerOperationCampaign):
		return obs.RouteOwnerOperationCampaign, true
	case string(obs.RouteOwnerOperationCampaignPromote):
		return obs.RouteOwnerOperationCampaignPromote, true
	case string(obs.RouteOwnerOperationCampaignCancel):
		return obs.RouteOwnerOperationCampaignCancel, true
	case string(obs.RouteOwnerOperationCampaignStopRemaining):
		return obs.RouteOwnerOperationCampaignStopRemaining, true
	case string(obs.RouteAgentUbuntuUpdatesStatus):
		return obs.RouteAgentUbuntuUpdatesStatus, true
	case string(obs.RouteAgentUbuntuUpdatesWork):
		return obs.RouteAgentUbuntuUpdatesWork, true
	case string(obs.RouteAgentUbuntuUpdatesResults):
		return obs.RouteAgentUbuntuUpdatesResults, true
	case string(obs.RouteUbuntuUpdatesDevice):
		return obs.RouteUbuntuUpdatesDevice, true
	case string(obs.RouteUbuntuUpdatesDevicePlan):
		return obs.RouteUbuntuUpdatesDevicePlan, true
	case string(obs.RouteUbuntuUpdatesList):
		return obs.RouteUbuntuUpdatesList, true
	case string(obs.RouteUbuntuUpdatesDetail):
		return obs.RouteUbuntuUpdatesDetail, true
	case string(obs.RouteUbuntuUpdatesCancel):
		return obs.RouteUbuntuUpdatesCancel, true
	case string(obs.RouteDeviceGroups):
		return obs.RouteDeviceGroups, true
	case string(obs.RouteDeviceGroup):
		return obs.RouteDeviceGroup, true
	case string(obs.RouteDeviceGroupRevisions):
		return obs.RouteDeviceGroupRevisions, true
	case string(obs.RouteDeviceGroupRevision):
		return obs.RouteDeviceGroupRevision, true
	case string(obs.RouteDeviceCustodians):
		return obs.RouteDeviceCustodians, true
	case string(obs.RouteDeviceDetails):
		return obs.RouteDeviceDetails, true
	case string(obs.RouteDeviceAttachments):
		return obs.RouteDeviceAttachments, true
	case string(obs.RouteDeviceAttachment):
		return obs.RouteDeviceAttachment, true
	case string(obs.RouteDeviceAttachmentContent):
		return obs.RouteDeviceAttachmentContent, true
	case string(obs.RouteAppleBusinessDeviceActivities):
		return obs.RouteAppleBusinessDeviceActivities, true
	case string(obs.RouteDeviceDetailsExport):
		return obs.RouteDeviceDetailsExport, true
	case string(obs.RouteDeviceDetailsImportPreview):
		return obs.RouteDeviceDetailsImportPreview, true
	case string(obs.RouteDeviceDetailsImport):
		return obs.RouteDeviceDetailsImport, true
	case string(obs.RouteDeviceTags):
		return obs.RouteDeviceTags, true
	case string(obs.RouteDeviceDirectoryAssignment):
		return obs.RouteDeviceDirectoryAssignment, true
	case string(obs.RouteDirectoryUserSearch):
		return obs.RouteDirectoryUserSearch, true
	case string(obs.RouteDirectoryUser):
		return obs.RouteDirectoryUser, true
	case string(obs.RouteDeviceNotes):
		return obs.RouteDeviceNotes, true
	case string(obs.RouteDeviceNoteSearch):
		return obs.RouteDeviceNoteSearch, true
	case string(obs.RouteDeviceNoteSupersede):
		return obs.RouteDeviceNoteSupersede, true
	case string(obs.RouteDeviceNoteRedact):
		return obs.RouteDeviceNoteRedact, true
	case string(obs.RouteOperationSchedules):
		return obs.RouteOperationSchedules, true
	case string(obs.RouteOperationSchedule):
		return obs.RouteOperationSchedule, true
	case string(obs.RouteOperationScheduleCancel):
		return obs.RouteOperationScheduleCancel, true
	case string(obs.RouteAgentOperationPoll):
		return obs.RouteAgentOperationPoll, true
	case string(obs.RouteAgentOperationStream):
		return obs.RouteAgentOperationStream, true
	case string(obs.RouteAgentOperationAcknowledge):
		return obs.RouteAgentOperationAcknowledge, true
	case string(obs.RouteAgentOperationStart):
		return obs.RouteAgentOperationStart, true
	case string(obs.RouteAgentOperationOutputChunk):
		return obs.RouteAgentOperationOutputChunk, true
	case string(obs.RouteAgentOperationResult):
		return obs.RouteAgentOperationResult, true
	case string(obs.RouteOIDCConnection):
		return obs.RouteOIDCConnection, true
	case string(obs.RouteOIDCAdmission):
		return obs.RouteOIDCAdmission, true
	case string(obs.RouteOIDCStart):
		return obs.RouteOIDCStart, true
	case string(obs.RouteOIDCCallback):
		return obs.RouteOIDCCallback, true
	case string(obs.RouteUserEnrolmentCallback):
		return obs.RouteUserEnrolmentCallback, true
	case string(obs.RouteMagicLinkConfirmation):
		return obs.RouteMagicLinkConfirmation, true
	case string(obs.RouteAdmissionQuotas):
		return obs.RouteAdmissionQuotas, true
	case string(obs.RouteRetentionPolicy):
		return obs.RouteRetentionPolicy, true
	case string(obs.RouteRetentionPreview):
		return obs.RouteRetentionPreview, true
	case string(obs.RouteMaintenanceHealth):
		return obs.RouteMaintenanceHealth, true
	case string(obs.RoutePolicyRevisions):
		return obs.RoutePolicyRevisions, true
	case string(obs.RoutePolicyRevision):
		return obs.RoutePolicyRevision, true
	case string(obs.RouteAccessUsers):
		return obs.RouteAccessUsers, true
	case string(obs.RouteAccessRoles):
		return obs.RouteAccessRoles, true
	case string(obs.RouteCatalogue):
		return obs.RouteCatalogue, true
	case string(obs.RouteCatalogueRequests):
		return obs.RouteCatalogueRequests, true
	case string(obs.RouteCatalogueRequestApprove):
		return obs.RouteCatalogueRequestApprove, true
	case string(obs.RouteCatalogueRequestReject):
		return obs.RouteCatalogueRequestReject, true
	case string(obs.RouteCatalogueRequestWithdraw):
		return obs.RouteCatalogueRequestWithdraw, true
	case string(obs.RouteAgentAppReportingScope):
		return obs.RouteAgentAppReportingScope, true
	case string(obs.RouteAgentAppReportingPending):
		return obs.RouteAgentAppReportingPending, true
	case string(obs.RouteAgentAppReportingPatcher):
		return obs.RouteAgentAppReportingPatcher, true
	case string(obs.RouteAgentDefinitionFiles):
		return obs.RouteAgentDefinitionFiles, true
	case string(obs.RouteAgentDefinitionFilesScope):
		return obs.RouteAgentDefinitionFilesScope, true
	case string(obs.RouteAgentCatalogueSelfInstall):
		return obs.RouteAgentCatalogueSelfInstall, true
	case string(obs.RouteAgentCatalogueQuery):
		return obs.RouteAgentCatalogueQuery, true
	case string(obs.RouteAgentCatalogueRequest):
		return obs.RouteAgentCatalogueRequest, true
	case string(obs.RouteReports):
		return obs.RouteReports, true
	case string(obs.RouteReport):
		return obs.RouteReport, true
	case string(obs.RouteReportRecipients):
		return obs.RouteReportRecipients, true
	case string(obs.RouteReportSchedules):
		return obs.RouteReportSchedules, true
	case string(obs.RouteReportSchedule):
		return obs.RouteReportSchedule, true
	case string(obs.RouteReportScheduleNextRun):
		return obs.RouteReportScheduleNextRun, true
	default:
		return "", false
	}
}

// reservedPath reports a path the console page never answers. The account-driven
// discovery path is a device protocol URL: a device reads an error status as
// "no service here", but a console page as a malformed document that cancels
// its enrolment.
func reservedPath(value string) bool {
	return value == "/healthz" || value == "/readyz" ||
		value == mdm.DiscoveryPath || value == accountdriven.DiscoveryPath ||
		strings.HasPrefix(value, "/api/") || strings.HasPrefix(value, "/agent/") ||
		strings.HasPrefix(value, "/mdm/") || strings.HasPrefix(value, "/app/v1/")
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func foundationOpenAPI(includeAgent, includeAgentRotation, includeOwnerEnrollment, includeOwnerRevocation, includeOwnerOperations, includeAgentOperations, includeAgentWaveTwo, includeOwnerWaveTwo, includeQuota, includeOIDC, includeRetention, includeBrowserSessions bool) map[string]any {
	get := func(description string) map[string]any {
		return map[string]any{
			"description": description,
			"responses": map[string]any{
				"200": map[string]any{"description": "Success"},
				"405": map[string]any{"description": "Method not allowed"},
			},
		}
	}
	unsupportedHead := map[string]any{
		"description": "HEAD is not supported",
		"responses": map[string]any{
			"405": map[string]any{"description": "Method not allowed"},
		},
	}
	document := map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": "BrewMDM control plane", "version": "v1"},
		"paths": map[string]any{
			"/healthz":             map[string]any{"get": get("Liveness")},
			"/readyz":              map[string]any{"get": get("Readiness")},
			"/api/v1/system/info":  map[string]any{"get": get("System information")},
			"/api/v1/openapi.json": map[string]any{"get": get("OpenAPI document")},
		},
	}
	paths := document["paths"].(map[string]any)
	closedPost := func(description string, statuses ...string) map[string]any {
		responses := make(map[string]any, len(statuses))
		for _, status := range statuses {
			responses[status] = map[string]any{"description": http.StatusText(map[string]int{
				"101": 101, "200": 200, "201": 201, "204": 204, "400": 400, "401": 401,
				"403": 403, "404": 404, "405": 405, "409": 409, "413": 413, "429": 429, "503": 503,
			}[status])}
		}
		return map[string]any{"description": description, "responses": responses}
	}
	addClosedPath := func(path, description string, statuses ...string) {
		paths[path] = map[string]any{"post": closedPost(description, statuses...), "head": unsupportedHead}
	}
	if includeBrowserSessions {
		paths["/api/v1/session"] = map[string]any{
			"get":  closedPost("Read the current browser session without extending it", "200", "400", "405", "503"),
			"head": unsupportedHead,
		}
		addClosedPath("/api/v1/session/refresh", "Refresh the current browser session idle expiry", "200", "400", "401", "405", "503")
		addClosedPath("/api/v1/session/logout", "Revoke the current browser session", "200", "400", "401", "405", "503")
		paths["/api/v1/session/step-up"] = map[string]any{
			"get":  closedPost("Read the current session's elevated mode", "200", "400", "401", "405", "503"),
			"head": unsupportedHead,
		}
		addClosedPath("/api/v1/session/step-up/end", "End the current session's elevated mode now", "200", "400", "401", "405", "503")
		addBrowserSessionOpenAPI(document, paths)
	}
	if includeAgent {
		addClosedPath("/agent/v1/enrollment/claims", "Create an interactive enrollment claim", "201", "400", "405", "429", "503")
		addClosedPath("/agent/v1/enrollment/challenges", "Create the approved claim-consumption challenge", "200", "400", "401", "405", "503")
		addClosedPath(readerSelectionPath, "Read the Owner-confirmed selection for this interactive claim", "200", "204", "400", "401", "403", "404", "405")
		addClosedPath("/agent/v1/enrollment/complete", "Verify preapproval proof or complete enrollment", "200", "204", "400", "401", "405", "409", "503")
		addClosedPath("/agent/v1/authentication/challenges", "Create a device authentication challenge", "200", "400", "401", "405", "409", "429", "503")
		addClosedPath("/agent/v1/authentication/session", "Issue a bound device session", "200", "400", "401", "405", "409", "429", "503")
		addAgentEnrollmentCommitmentOpenAPI(document, paths)
	}
	if includeAgentRotation {
		addClosedPath("/agent/v1/device-key-rotation/challenges", "Create paired device key rotation challenges", "200", "400", "401", "405", "409", "503")
		addClosedPath("/agent/v1/device-key-rotation/complete", "Complete an authorized device key rotation", "200", "400", "401", "405", "409", "429", "503")
		addAgentRotationOpenAPI(paths)
	}
	if includeOwnerEnrollment {
		claims := make(map[string]any)
		claims["/api/v1/device-enrollment/claims/{claimId}/approve"] = withUUIDPath(map[string]any{
			"post": closedPost("Approve a proof-verified enrollment claim", "200", "400", "401", "403", "404", "405", "409", "503"),
			"head": unsupportedHead,
		}, "claimId")
		claims["/api/v1/device-enrollment/claims/{claimId}/reject"] = withUUIDPath(map[string]any{
			"post": closedPost("Reject a proof-verified enrollment claim", "200", "400", "401", "403", "404", "405", "409", "503"),
			"head": unsupportedHead,
		}, "claimId")
		addBrowserSessionPaths(document, claims)
	}
	if includeOwnerRevocation {
		operation := closedPost("Revoke all authority for a managed endpoint", "200", "400", "401", "403", "404", "405", "409", "503")
		operation["parameters"] = []map[string]any{
			{"name": "deviceId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		}
		operation["requestBody"] = map[string]any{
			"required": true,
			"content": map[string]any{"application/json": map[string]any{
				"schema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			}},
		}
		receiptSchema := map[string]any{
			"type": "object", "additionalProperties": false,
			"required": []string{"schemaVersion", "deviceId", "oldKeyId", "generation", "authorityVersion", "committedAt", "publicState"},
			"properties": map[string]any{
				"schemaVersion":    map[string]any{"const": 1},
				"deviceId":         map[string]any{"type": "string", "format": "uuid"},
				"oldKeyId":         map[string]any{"type": "string", "format": "uuid"},
				"generation":       map[string]any{"type": "integer"},
				"authorityVersion": map[string]any{"type": "integer"},
				"committedAt":      map[string]any{"type": "integer"},
				"publicState":      map[string]any{"const": "revoked"},
			},
		}
		operation["responses"].(map[string]any)["200"].(map[string]any)["content"] = map[string]any{
			"application/json": map[string]any{"schema": map[string]any{
				"type": "object", "additionalProperties": false,
				"required": []string{"messageType", "protocolVersion", "receipt"},
				"properties": map[string]any{
					"messageType":     map[string]any{"const": "device-revocation-result"},
					"protocolVersion": map[string]any{"const": 1},
					"receipt":         receiptSchema,
				},
			}},
		}
		operation["parameters"] = browserSessionParameters(operation["parameters"], true)
		paths["/api/v1/devices/{deviceId}/revoke"] = map[string]any{"post": operation, "head": unsupportedHead}
	}
	if includeOwnerOperations {
		paths["/api/v1/operations"] = map[string]any{
			"get":  closedPost("List immutable Owner operations", "200", "400", "401", "403", "405", "503"),
			"post": closedPost("Create an immutable targeted Owner operation", "201", "400", "401", "403", "405", "409", "503"),
			"head": unsupportedHead,
		}
		paths["/api/v1/operations"].(map[string]any)["post"].(map[string]any)["description"] = installTapAuthorityDescription + " A full-access agent credential can request a direct Linux formula operation on one active device. Use homebrew-install, homebrew-upgrade or homebrew-uninstall with a tap-qualified formula and one targetEndpointIds entry. The Linux agent needs a live session with the contained executor and its signed policy. Installs and upgrades require a current bottle for the device architecture and must satisfy version ceilings. Version locks are advisory. The agent checks upgrade holds. Linux targets cannot be scheduled or selected in bulk."
		paths["/api/v1/operations/{operationId}"] = map[string]any{
			"get":  closedPost("Read an immutable Owner operation", "200", "400", "401", "403", "404", "405", "503"),
			"head": unsupportedHead,
		}
		addClosedPath("/api/v1/operations/{operationId}/cancel", "Cancel an Owner operation before execution starts", "200", "400", "401", "403", "404", "405", "409", "503")
	}
	if includeAgentOperations {
		paths["/agent/v1/operations/stream"] = map[string]any{
			"get":  closedPost("Stream exact persisted offers for an authenticated endpoint", "101", "400", "401", "405", "503"),
			"head": unsupportedHead,
		}
		addClosedPath("/agent/v1/operations/poll", "Long-poll the exact persisted offer for an authenticated endpoint", "200", "204", "400", "401", "405", "503")
		for path, description := range map[string]string{
			"/agent/v1/operations/{operationId}/acknowledgements": "Acknowledge durable receipt and preflight evidence for an exact offer",
			"/agent/v1/operations/{operationId}/starts":           "Commit the final authority and policy interlock before process launch",
			"/agent/v1/operations/{operationId}/output-chunks":    "Persist one bounded redacted output chunk",
			"/agent/v1/operations/{operationId}/results":          "Commit the exact report-bound operation result",
		} {
			addClosedPath(path, description, "200", "400", "401", "405", "409", "413", "503")
		}
	}
	if includeAgentWaveTwo {
		addClosedPath("/agent/v1/inventory/homebrew/snapshots", "Accept an authenticated Homebrew inventory observation", "200", "400", "401", "405", "409", "413", "503")
		addClosedPath("/agent/v1/policy/trust-bootstrap", "Issue enrollment-bound policy trust bootstrap", "200", "400", "401", "405", "503")
		paths["/agent/v1/policy/effective"] = map[string]any{"get": closedPost("Fetch the current device-bound effective policy", "200", "400", "401", "404", "405", "503"), "head": unsupportedHead}
		addClosedPath("/agent/v1/policy/homebrew/containment-reports", "Accept authenticated Homebrew containment evidence", "200", "400", "401", "405", "409", "413", "503")
		addAgentWaveTwoOpenAPI(document, paths)
	}
	if includeOwnerWaveTwo {
		paths["/api/v1/devices"] = map[string]any{"get": closedPost("List managed devices", "200", "400", "401", "403", "405", "503"), "head": unsupportedHead}
		paths["/api/v1/devices/{deviceId}"] = map[string]any{"get": closedPost("Read a managed device", "200", "400", "401", "403", "404", "405", "503"), "head": unsupportedHead}
		paths["/api/v1/devices/{deviceId}/inventory/homebrew"] = map[string]any{"get": closedPost("Read current Homebrew inventory", "200", "400", "401", "403", "404", "405", "503"), "head": unsupportedHead}
		paths["/api/v1/devices/{deviceId}/compliance/homebrew"] = map[string]any{"get": closedPost("Read current Homebrew compliance state", "200", "400", "401", "403", "404", "405", "503"), "head": unsupportedHead}
		paths["/api/v1/policy"] = map[string]any{"get": closedPost("Read the current baseline policy", "200", "400", "401", "403", "405", "503"), "head": unsupportedHead}
		addClosedPath("/api/v1/policy/activate", "Activate a baseline policy revision", "200", "400", "401", "403", "405", "409", "503")
		addOwnerWaveTwoOpenAPI(document, paths)
		addHomebrewBreachOpenAPI(document, paths)
	}
	if includeQuota {
		addQuotaOpenAPI(document, paths)
	}
	if includeOIDC {
		addOIDCOpenAPI(document, paths)
	}
	if includeRetention {
		addRetentionOpenAPI(document, paths)
	}
	addWaveThreeOperationOpenAPI(document, paths, includeOwnerOperations, includeAgentOperations)
	return document
}

func addWaveThreeOperationOpenAPI(document, paths map[string]any, owner, agent bool) {
	if !owner && !agent {
		return
	}
	security, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuid := map[string]any{"type": "string", "format": "uuid"}
	digest := map[string]any{"type": "string"}
	integer := map[string]any{"type": "integer", "minimum": 0}
	nullableDigest := map[string]any{"type": []string{"string", "null"}}
	base := func(schemaID string, fields map[string]any, required ...string) map[string]any {
		properties := map[string]any{"schemaId": map[string]any{"const": schemaID}, "protocolVersion": map[string]any{"const": protocol.OperationCommandProtocolVersion}}
		for name, field := range fields {
			properties[name] = field
		}
		return closedOpenAPIObject(append([]string{"schemaId", "protocolVersion"}, required...), properties)
	}
	packageReference := closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{
		"kind":     map[string]any{"type": "string", "enum": []string{"formula", "cask"}},
		"identity": map[string]any{"type": "string", "maxLength": protocol.OperationCommandPackageIdentityUtf8Bytes},
	})
	policyIdentity := closedOpenAPIObject([]string{"effectiveRevision", "authenticatedEnvelopeDigest"}, map[string]any{
		"effectiveRevision": integer, "authenticatedEnvelopeDigest": digest,
	})
	targetBinding := closedOpenAPIObject([]string{"endpointId", "deviceKeyId", "deviceKeyFingerprint", "authorityVersion"}, map[string]any{
		"endpointId": uuid, "deviceKeyId": uuid, "deviceKeyFingerprint": digest, "authorityVersion": integer,
	})
	manifest := base(protocol.OperationOutputManifestV1SchemaID, map[string]any{
		"disposition":     map[string]any{"type": "string", "enum": []string{"not-captured", "captured", "truncated"}},
		"chunkDigests":    map[string]any{"type": "array", "maxItems": protocol.OperationOutputChunkCount, "items": digest},
		"aggregateDigest": digest, "redactedBytes": map[string]any{"type": "integer", "minimum": 0, "maximum": protocol.OperationOutputTotalBytes},
		"truncated": map[string]any{"type": "boolean"},
	}, "disposition", "chunkDigests", "aggregateDigest", "redactedBytes", "truncated")
	identity := map[string]any{"operationId": uuid, "deliveryAttemptId": uuid, "offerDigest": digest}
	copyFields := func(extra map[string]any) map[string]any {
		fields := make(map[string]any, len(identity)+len(extra))
		for key, value := range identity {
			fields[key] = value
		}
		for key, value := range extra {
			fields[key] = value
		}
		return fields
	}
	schemas["OperationOfferV1"] = base(protocol.OperationOfferV1SchemaID, map[string]any{
		"operationId": uuid, "deliveryAttemptId": uuid, "requestDigest": digest, "targetBinding": targetBinding,
		"operation": map[string]any{"type": "string", "enum": []string{"install", "upgrade", "uninstall"}}, "target": packageReference,
		"caskUpgradePolicy": map[string]any{"type": "string", "enum": []string{"skip-self-updating", "include-self-updating"}},
		"policyIdentity":    policyIdentity, "offeredAt": integer, "leaseExpiresAt": integer, "offerDigest": digest,
	}, "operationId", "deliveryAttemptId", "requestDigest", "targetBinding", "operation", "target", "policyIdentity", "offeredAt", "leaseExpiresAt", "offerDigest")
	schemas["OperationAcknowledgementRequestV1"] = base(protocol.OperationAcknowledgementRequestV1SchemaID, copyFields(map[string]any{"journalDigest": digest, "acknowledgedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "acknowledgedAt")
	schemas["OperationAcknowledgementReceiptV1"] = base(protocol.OperationAcknowledgementReceiptV1SchemaID, copyFields(map[string]any{"journalDigest": digest, "state": map[string]any{"const": "acknowledged"}, "acceptedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "state", "acceptedAt")
	schemas["OperationStartRequestV1"] = base(protocol.OperationStartRequestV1SchemaID, copyFields(map[string]any{"journalDigest": digest, "policyIdentity": policyIdentity, "preStateDigest": digest, "requestedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "policyIdentity", "preStateDigest", "requestedAt")
	schemas["OperationStartReceiptV1"] = base(protocol.OperationStartReceiptV1SchemaID, copyFields(map[string]any{"state": map[string]any{"const": "running"}, "policyIdentity": policyIdentity, "acceptedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "state", "policyIdentity", "acceptedAt")
	schemas["OperationOutputChunkV1"] = base(protocol.OperationOutputChunkV1SchemaID, copyFields(map[string]any{"ordinal": map[string]any{"type": "integer", "minimum": 0, "exclusiveMaximum": protocol.OperationOutputChunkCount}, "payloadDigest": digest, "payload": map[string]any{"type": "string"}}), "operationId", "deliveryAttemptId", "offerDigest", "ordinal", "payloadDigest", "payload")
	schemas["OperationOutputChunkReceiptV1"] = base(protocol.OperationOutputChunkReceiptV1SchemaID, copyFields(map[string]any{"ordinal": integer, "payloadDigest": digest, "acceptedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "ordinal", "payloadDigest", "acceptedAt")
	schemas["OperationResultV1"] = base(protocol.OperationResultV1SchemaID, copyFields(map[string]any{"journalDigest": digest, "postStateDigest": nullableDigest, "containmentReportDigest": digest, "outputManifest": manifest, "completedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "postStateDigest", "containmentReportDigest", "outputManifest", "completedAt")
	schemas["OperationResultReceiptV1"] = base(protocol.OperationResultReceiptV1SchemaID, copyFields(map[string]any{"containmentReportDigest": digest, "outputManifestDigest": digest, "targetState": map[string]any{"type": "string", "enum": []string{"succeeded", "failed"}}, "acceptedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "containmentReportDigest", "outputManifestDigest", "targetState", "acceptedAt")

	operation := func(path, method string) map[string]any { return paths[path].(map[string]any)[method].(map[string]any) }
	setSuccess := func(value map[string]any, status, schema string) {
		response := value["responses"].(map[string]any)[status].(map[string]any)
		response["content"] = map[string]any{"application/json": map[string]any{"schema": ref(schema)}}
		response["headers"] = map[string]any{
			"Cache-Control":          map[string]any{"schema": map[string]any{"const": "no-store"}},
			"X-Content-Type-Options": map[string]any{"schema": map[string]any{"const": "nosniff"}},
		}
	}
	if agent {
		security["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
		bearer := map[string]any{"DeviceSessionBearer": []string{}}
		stream := operation("/agent/v1/operations/stream", "get")
		stream["security"] = []map[string]any{bearer}
		stream["x-brewmdm-websocket-message"] = ref("OperationOfferV1")
		streamResponse := stream["responses"].(map[string]any)["101"].(map[string]any)
		streamResponse["headers"] = map[string]any{
			"Cache-Control":          map[string]any{"schema": map[string]any{"const": "no-store"}},
			"X-Content-Type-Options": map[string]any{"schema": map[string]any{"const": "nosniff"}},
		}
		poll := operation("/agent/v1/operations/poll", "post")
		poll["security"] = []map[string]any{bearer}
		setSuccess(poll, "200", "OperationOfferV1")
		for _, entry := range []struct{ path, request, receipt string }{
			{"/agent/v1/operations/{operationId}/acknowledgements", "OperationAcknowledgementRequestV1", "OperationAcknowledgementReceiptV1"},
			{"/agent/v1/operations/{operationId}/starts", "OperationStartRequestV1", "OperationStartReceiptV1"},
			{"/agent/v1/operations/{operationId}/output-chunks", "OperationOutputChunkV1", "OperationOutputChunkReceiptV1"},
			{"/agent/v1/operations/{operationId}/results", "OperationResultV1", "OperationResultReceiptV1"},
		} {
			value := operation(entry.path, "post")
			value["security"] = []map[string]any{bearer}
			value["parameters"] = []map[string]any{
				{"name": "operationId", "in": "path", "required": true, "schema": uuid},
				{"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"}},
			}
			value["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref(entry.request)}}}
			setSuccess(value, "200", entry.receipt)
		}
	}
	if owner {
		addOwnerOperationOpenAPI(document, paths, schemas)
	}
}

func addOwnerOperationOpenAPI(document, paths map[string]any, schemas map[string]any) {
	security, _ := openAPIComponents(document)
	security["OwnerSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["OwnerCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuid := map[string]any{"type": "string", "format": "uuid"}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	packageReference := func(kind string) map[string]any {
		return closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{"kind": map[string]any{"const": kind}, "identity": map[string]any{"type": "string", "maxLength": protocol.OperationCommandPackageIdentityUtf8Bytes}})
	}
	formulaCommand := closedOpenAPIObject([]string{"kind", "target"}, map[string]any{
		"kind": map[string]any{"enum": []string{"homebrew-install", "homebrew-upgrade", "homebrew-uninstall"}}, "target": packageReference("formula"),
	})
	caskUninstallCommand := closedOpenAPIObject([]string{"kind", "target"}, map[string]any{
		"kind": map[string]any{"const": "homebrew-uninstall"}, "target": packageReference("cask"),
	})
	caskUpgradeCommand := closedOpenAPIObject([]string{"kind", "target", "caskUpgradePolicy"}, map[string]any{
		"kind": map[string]any{"const": "homebrew-upgrade"}, "target": packageReference("cask"),
		"caskUpgradePolicy": map[string]any{"type": "string", "enum": []string{"skip-self-updating", "include-self-updating"}},
	})
	command := map[string]any{"oneOf": []any{formulaCommand, caskUninstallCommand, caskUpgradeCommand}}
	counts := closedOpenAPIObject([]string{"queued", "offered", "acknowledged", "running", "succeeded", "failed", "cancelled", "expired", "targetAuthorityRevoked"}, map[string]any{
		"queued": map[string]any{"type": "integer"}, "offered": map[string]any{"type": "integer"}, "acknowledged": map[string]any{"type": "integer"},
		"running": map[string]any{"type": "integer"}, "succeeded": map[string]any{"type": "integer"}, "failed": map[string]any{"type": "integer"},
		"cancelled": map[string]any{"type": "integer"}, "expired": map[string]any{"type": "integer"}, "targetAuthorityRevoked": map[string]any{"type": "integer"},
	})
	_, consoleCreator, deviceCreator := catalogueCreatorOpenAPISchemas()
	creator := map[string]any{"oneOf": []any{consoleCreator, deviceCreator}}
	groupProvenance := closedOpenAPIObject([]string{"groupId", "revision", "name", "membershipDigest"}, map[string]any{
		"groupId": uuid, "revision": map[string]any{"type": "integer", "minimum": 1}, "name": map[string]any{"type": "string"}, "membershipDigest": map[string]any{"type": "string"}, "skippedTargets": skippedTargetsSchema(),
	})
	campaignChild := closedOpenAPIObject([]string{"campaignId", "stageNumber", "batchNumber"}, map[string]any{
		"campaignId": uuid, "stageNumber": map[string]any{"type": "integer", "minimum": 1}, "batchNumber": map[string]any{"type": "integer", "minimum": 1},
	})
	summary := closedOpenAPIObject([]string{"schemaVersion", "operationId", "operation", "createdAt", "creator", "targetSnapshotDigest", "state", "targetCounts"}, map[string]any{
		"schemaVersion": map[string]any{"const": protocol.OperationCommandFormatVersion}, "operationId": uuid, "operation": command,
		"createdAt": map[string]any{"type": "integer"}, "creator": creator, "targetSnapshotDigest": map[string]any{"type": "string"},
		"targetGroup": groupProvenance,
		"campaign":    campaignChild,
		"state":       map[string]any{"enum": []string{"active", "cancelled", "terminal"}}, "targetCounts": counts,
	})
	manifest := closedOpenAPIObject([]string{"disposition", "chunkCount", "redactedBytes", "truncated", "digest"}, map[string]any{
		"disposition": map[string]any{"enum": []string{"not-captured", "captured", "truncated"}}, "chunkCount": map[string]any{"type": "integer"},
		"redactedBytes": map[string]any{"type": "integer"}, "truncated": map[string]any{"type": "boolean"}, "digest": map[string]any{"type": "string"},
	})
	outputCategory := map[string]any{"type": "string", "enum": []string{
		"progress-download", "progress-install", "progress-upgrade", "progress-uninstall", "progress-pour", "progress-link", "progress-cleanup",
		"failure-package-unavailable", "failure-not-installed", "failure-already-installed", "failure-dependency", "failure-download", "failure-checksum", "failure-permission", "failure-network", "failure-generic", "failure-missing-bottle", "warning", "unrecognised",
	}}
	outputSummary := closedOpenAPIObject([]string{"stdoutCategories", "stderrCategories", "termination"}, map[string]any{
		"stdoutCategories": map[string]any{"type": "array", "uniqueItems": true, "items": outputCategory},
		"stderrCategories": map[string]any{"type": "array", "uniqueItems": true, "items": outputCategory},
		"termination":      map[string]any{"type": "string", "enum": []string{"succeeded", "exited-nonzero", "terminated", "timed-out", "cancelled", "io-failed"}},
	})
	transitionEvidence := func(source, description string) map[string]any {
		schema := closedOpenAPIObject([]string{"at", "source"}, map[string]any{
			"at":     map[string]any{"type": "integer", "minimum": 0, "description": "Server-recorded Unix seconds."},
			"source": map[string]any{"type": "string", "const": source},
		})
		schema["description"] = description
		return schema
	}
	failureSchema := func(group bool) map[string]any {
		required := []string{"platform", "outcome", "policyUnchanged"}
		fields := map[string]any{
			"platform":        map[string]any{"type": "string", "enum": []string{"macos", "linux"}},
			"outcome":         map[string]any{"type": "string", "description": "Accepted containment outcome, agent failure reason or terminal disposition."},
			"policyUnchanged": map[string]any{"type": "boolean", "description": "The latest recorded policy bundle matches the attempted bundle for every device represented."},
		}
		if group {
			required = append(required, "count")
			fields["count"] = map[string]any{"type": "integer", "minimum": 1}
		}
		return closedOpenAPIObject(required, fields)
	}
	target := closedOpenAPIObject([]string{"endpointId", "state", "attemptCount", "terminalDisposition", "outputManifest", "outputSummary"}, map[string]any{
		"failureCause":         failureSchema(false),
		"initialQueueEvidence": transitionEvidence(operationQueueEvidenceSource, "Initial queue entry; not the time of a retry."),
		"acceptanceEvidence":   transitionEvidence(operationAcceptanceEvidenceSource, "Server receipt of an acknowledgement for the target's current attempt; not completion."),
		"terminalEvidence":     transitionEvidence(operationTerminalEvidenceSource, "Server-recorded end of the target, including refusal, expiry or cancellation; not device inventory."),
		"endpointId":           uuid, "state": map[string]any{"enum": []string{"queued", "offered", "acknowledged", "running", "succeeded", "failed", "cancelled", "expired", "target-authority-revoked"}},
		"attemptCount": map[string]any{"type": "integer"}, "terminalDisposition": nullableString,
		"endpointName":     map[string]any{"type": "string", "minLength": 1, "description": "Current device name, only when fleet.read covers this target."},
		"offerBlockReason": map[string]any{"type": "string", "enum": []string{"missing-bottle", "policy-unavailable"}},
		"outputManifest":   map[string]any{"oneOf": []map[string]any{manifest, {"type": "null"}}},
		"outputSummary":    map[string]any{"oneOf": []map[string]any{outputSummary, {"type": "null"}}},
	})
	detailProperties := make(map[string]any, len(summary["properties"].(map[string]any))+2)
	for key, value := range summary["properties"].(map[string]any) {
		detailProperties[key] = value
	}
	detailProperties["failureGroups"] = map[string]any{"type": "array", "items": failureSchema(true)}
	detailProperties["targets"] = map[string]any{"type": "array", "maxItems": protocol.OperationCommandOperationTargets, "items": target}
	detailProperties["nextCursor"] = nullableString
	detailProperties["leftOut"] = leftOutOpenAPI()
	detail := closedOpenAPIObject(append(summary["required"].([]string), "targets", "nextCursor"), detailProperties)
	groupTarget := closedOpenAPIObject([]string{"groupId", "revision"}, map[string]any{"groupId": uuid, "revision": map[string]any{"type": "integer", "minimum": 1}})
	create := closedOpenAPIObject([]string{"schemaVersion", "operation"}, map[string]any{"schemaVersion": map[string]any{"const": protocol.OperationCommandFormatVersion}, "operation": command, "targetEndpointIds": map[string]any{"type": "array", "minItems": 1, "maxItems": protocol.OperationCommandOperationTargets, "items": uuid}, "targetGroup": groupTarget})
	create["oneOf"] = []map[string]any{{"required": []string{"targetEndpointIds"}}, {"required": []string{"targetGroup"}}}
	schemas["OwnerOperationCreateV1"] = create
	schemas["OwnerOperationSummaryV1"], schemas["OwnerOperationDetailV1"] = summary, detail
	schemas["OwnerOperationDetailEnvelopeV1"] = closedOpenAPIObject([]string{"operation"}, map[string]any{"operation": ref("OwnerOperationDetailV1")})
	schemas["ClosedTapV1"] = closedOpenAPIObject([]string{"operationId", "endpointId", "tapName", "reason"}, map[string]any{
		"operationId": map[string]any{"type": "string", "format": "uuid"}, "endpointId": map[string]any{"type": "string", "format": "uuid"}, "tapName": map[string]any{"type": "string"}, "reason": map[string]any{"const": "requester-ended"},
	})
	schemas["OwnerOperationListV1"] = closedOpenAPIObject([]string{"schemaVersion", "items", "nextCursor"}, map[string]any{"schemaVersion": map[string]any{"const": protocol.OperationCommandFormatVersion}, "items": map[string]any{"type": "array", "items": ref("OwnerOperationSummaryV1")}, "nextCursor": nullableString, "closedTaps": map[string]any{"type": "array", "items": ref("ClosedTapV1")}})
	secure := []map[string]any{{"OwnerSessionCookie": []string{}, "OwnerCSRFCookie": []string{}}}
	operation := func(path, method string) map[string]any { return paths[path].(map[string]any)[method].(map[string]any) }
	operation("/api/v1/operations", "get")["parameters"] = []map[string]any{
		{"name": "state", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"active", "cancelled", "terminal", "completed-with-failures"}}},
		{"name": "completedBy", "in": "query", "required": false, "description": "With completed-with-failures, restrict completion to the 24 hours ending at this instant.", "schema": map[string]any{"type": "string", "format": "date-time"}},
		{"name": "endpointId", "in": "query", "required": false, "schema": uuid},
		{"name": "from", "in": "query", "required": false, "schema": map[string]any{"type": "string", "format": "date-time"}},
		{"name": "to", "in": "query", "required": false, "schema": map[string]any{"type": "string", "format": "date-time"}},
		{"name": "search", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		{"name": "sort", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"createdAt", "packageIdentity"}}},
		{"name": "direction", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"asc", "desc"}}},
		{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
	}
	operationID := map[string]any{"name": "operationId", "in": "path", "required": true, "schema": uuid}
	operation("/api/v1/operations/{operationId}", "get")["parameters"] = []map[string]any{
		operationID,
		{"name": "state", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"queued", "offered", "acknowledged", "running", "succeeded", "failed", "cancelled", "expired", "target-authority-revoked"}}},
		{"name": "terminalDisposition", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"succeeded", "failed", "authority-revoked", "requester-ended", "authority-revoked-postcondition-unavailable", "cancelled", "expired", "attempts-exhausted", "policy-changed", "policy-unavailable"}}},
		{"name": "search", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		{"name": "sort", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"endpointId"}}},
		{"name": "direction", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"asc", "desc"}}},
		{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
	}
	operation("/api/v1/operations/{operationId}/cancel", "post")["parameters"] = []map[string]any{operationID}
	operation("/api/v1/operations", "post")["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref("OwnerOperationCreateV1")}}}
	operation("/api/v1/operations/{operationId}/cancel", "post")["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{}, map[string]any{})}}}
	for _, entry := range []struct{ path, method, success, schema string }{{"/api/v1/operations", "get", "200", "OwnerOperationListV1"}, {"/api/v1/operations", "post", "201", "OwnerOperationDetailEnvelopeV1"}, {"/api/v1/operations/{operationId}", "get", "200", "OwnerOperationDetailEnvelopeV1"}, {"/api/v1/operations/{operationId}/cancel", "post", "200", "OwnerOperationDetailEnvelopeV1"}} {
		value := operation(entry.path, entry.method)
		value["security"] = secure
		value["parameters"] = browserSessionParameters(value["parameters"], entry.method != "get")
		response := value["responses"].(map[string]any)[entry.success].(map[string]any)
		response["content"] = map[string]any{"application/json": map[string]any{"schema": ref(entry.schema)}}
		response["headers"] = map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}
	}
}

func addBrowserSessionOpenAPI(document, paths map[string]any) {
	operation := func(path, method string) map[string]any {
		return paths[path].(map[string]any)[method].(map[string]any)
	}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	empty := closedOpenAPIObject([]string{}, map[string]any{})
	nullableString := func(format ...string) map[string]any {
		value := map[string]any{"type": []string{"string", "null"}}
		if len(format) == 1 {
			value["format"] = format[0]
		}
		return value
	}
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}

	session := closedOpenAPIObject(
		[]string{"authenticated", "userId", "displayName", "role", "capabilities", "scope", "ownerAuthority", "idleExpiresAt", "absoluteExpiresAt"},
		map[string]any{
			"authenticated":     map[string]any{"type": "boolean"},
			"userId":            nullableString("uuid"),
			"displayName":       nullableString(),
			"role":              map[string]any{"type": []string{"string", "null"}, "enum": []any{nil, "owner", "admin", "operator", "auditor"}},
			"capabilities":      map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string", "enum": authz.SessionCapabilityNames()}},
			"scope":             map[string]any{"type": []string{"string", "null"}, "enum": []any{nil, "general"}},
			"ownerAuthority":    map[string]any{"type": "boolean", "description": "True exactly when the session holds the Owner role. The console gates structural Owner-only actions on this member, never on the role name, so a custom role is judged by capability."},
			"idleExpiresAt":     nullableString("date-time"),
			"absoluteExpiresAt": nullableString("date-time"),
			"appleMDMDisabled": map[string]any{
				"type": "boolean", "const": true,
				"description": "Present on an authenticated session with access to Apple device management functions when the Apple device management runtime is not configured.",
			},
			"linuxEnrolmentDisabled": map[string]any{
				"type": "boolean", "const": true,
				"description": "Present on an authenticated session with enrolment approval permission when the server cannot issue pre-authorised enrolment tokens.",
			},
			"deviceDataErasureAuthority": map[string]any{
				"type": "boolean", "const": true,
				"description": "Present only on an OIDC-only authenticated browser session when the device data erasure route is served and the session holds a built-in Owner or Admin preset (never a custom role). The erasure route rechecks fresh identity-provider proof on every write.",
			},
			"protectedRelayWriteEligible": map[string]any{
				"type": "boolean", "const": true,
				"description": "Present only when the current browser session is eligible to supply or keep protected relay values and the request matched the paired CSRF header. This is a display hint; the writer rechecks authority on every write.",
			},
			"assignments": dtoSchema[[]sessionAssignment](),
			"deviceGroupScoped": map[string]any{
				"type": "boolean", "const": true,
				"description": "Indicates group limits when the session has neither an Owner nor an Admin assignment. For mixed scopes, check each assignment's capabilities and limited flag together. The combined capabilities are for navigation only. The server checks each operation.",
			},
			"endReason": map[string]any{
				"type": "string", "enum": []any{string(auth.SessionEndedIdleTimeout), string(auth.SessionEndedAbsoluteLifetime)},
				"description": "Present only when authenticated is false and the browser still presents the exact credentials of a session that ended on its own: idle-timeout when it made no request for the idle timeout set in Settings, absolute-lifetime when it reached the absolute lifetime set in Settings. Absent for a revoked, unknown or missing session.",
			},
		},
	)
	schemas["BrowserSessionView"] = session
	schemas["BrowserSessionEnvelope"] = closedOpenAPIObject([]string{"session"}, map[string]any{"session": ref("BrowserSessionView")})
	schemas["BrowserLogoutResponse"] = closedOpenAPIObject([]string{"status"}, map[string]any{"status": map[string]any{"const": "logged-out"}})
	schemas["BrowserSessionElevation"] = closedOpenAPIObject([]string{"method", "elevatedUntil", "windowSeconds"}, map[string]any{
		"method":        map[string]any{"type": "string", "enum": []string{string(auth.StepUpMethodIdentityProvider), string(auth.StepUpMethodNone)}},
		"elevatedUntil": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
		"windowSeconds": map[string]any{"type": "integer", "minimum": 1},
	})

	fetchParameters := func(originRequired bool, csrf bool) []map[string]any {
		parameters := []map[string]any{
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			{"name": "Origin", "in": "header", "required": originRequired, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "When present, must exactly equal the configured canonical origin"},
		}
		if csrf {
			parameters = append(parameters, map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"})
		}
		return parameters
	}
	secure := func(value map[string]any, originRequired, csrf bool) {
		value["security"] = []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
		value["parameters"] = fetchParameters(originRequired, csrf)
	}
	jsonBody := func(schema map[string]any) map[string]any {
		return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	setSuccess := func(value map[string]any, status string, schema map[string]any) {
		response := value["responses"].(map[string]any)[status].(map[string]any)
		response["content"] = map[string]any{"application/json": map[string]any{"schema": schema}}
		response["headers"] = map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}
	}
	decorateMutation := func(value map[string]any, requestSchema map[string]any) {
		secure(value, true, true)
		value["parameters"] = append(value["parameters"].([]map[string]any), map[string]any{
			"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"},
		})
		value["requestBody"] = jsonBody(requestSchema)
	}

	current := operation("/api/v1/session", "get")
	current["security"] = []map[string]any{{}, {"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	current["parameters"] = append(fetchParameters(false, false), map[string]any{
		"name": "X-CSRF-Token", "in": "header", "required": false, "schema": map[string]any{"type": "string"},
		"description": "Omit this header for the ordinary session view without protected relay writer eligibility. If supplied, it must match the CSRF cookie in a well-formed browser cookie pair, or the request returns 401.",
	})
	setSuccess(current, "200", ref("BrowserSessionView"))
	addOpenAPIErrorSchemas(current, map[string]string{"400": "invalid-request", "401": "unauthorized", "503": "unavailable"})

	refresh := operation("/api/v1/session/refresh", "post")
	decorateMutation(refresh, empty)
	setSuccess(refresh, "200", ref("BrowserSessionEnvelope"))
	addOpenAPIErrorSchemas(refresh, map[string]string{"400": "invalid-request", "401": "unauthorized", "503": "unavailable"})

	logout := operation("/api/v1/session/logout", "post")
	decorateMutation(logout, empty)
	setSuccess(logout, "200", ref("BrowserLogoutResponse"))
	addOpenAPIErrorSchemas(logout, map[string]string{"400": "invalid-request", "401": "unauthorized", "503": "unavailable"})

	// Elevated mode (#1550 AC7): after a step-up every step-up action runs
	// without asking again until the window closes or the user ends it.
	elevation := operation("/api/v1/session/step-up", "get")
	secure(elevation, false, true)
	elevation["description"] = "How the current general session steps up in place, and while its proof is inside the step-up window, when that window closes. The window length is the browser authentication fresh-authentication lifetime."
	setSuccess(elevation, "200", ref("BrowserSessionElevation"))
	addOpenAPIErrorSchemas(elevation, map[string]string{"400": "invalid-request", "401": "unauthorized", "503": "unavailable"})

	endElevation := operation("/api/v1/session/step-up/end", "post")
	decorateMutation(endElevation, empty)
	endElevation["description"] = "End the current session's elevated mode now, so the next step-up action asks again. The session stays signed in; cookies and lifetimes are unchanged. Ending an open window appends one session.elevation.ended audit event naming the user and the session."
	setSuccess(endElevation, "200", ref("BrowserSessionElevation"))
	addOpenAPIErrorSchemas(endElevation, map[string]string{"400": "invalid-request", "401": "unauthorized", "503": "unavailable"})
}

func addAgentWaveTwoOpenAPI(document, paths map[string]any) {
	operation := func(path, method string) map[string]any {
		return paths[path].(map[string]any)[method].(map[string]any)
	}
	header := func(name string, required bool, schema map[string]any, description string) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": required, "schema": schema, "description": description}
	}
	bearer := header("Authorization", true, map[string]any{"type": "string"}, "Exact singleton Bearer device-session credential")
	contentType := header("Content-Type", true, map[string]any{"const": "application/json"}, "Exact singleton media type; Content-Encoding and Idempotency-Key must be absent")
	protocolRef := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	jsonBody := func(schema map[string]any) map[string]any {
		return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	setSuccess := func(value map[string]any, schema map[string]any, nosniff bool) {
		response := value["responses"].(map[string]any)["200"].(map[string]any)
		response["content"] = map[string]any{"application/json": map[string]any{"schema": schema}}
		headers := map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}
		if nosniff {
			headers["X-Content-Type-Options"] = map[string]any{"schema": map[string]any{"const": "nosniff"}}
		}
		response["headers"] = headers
	}

	addWaveTwoProtocolSchemas(document)

	inventory := operation("/agent/v1/inventory/homebrew/snapshots", "post")
	inventory["description"] = "Accept an authenticated Homebrew inventory observation. Authorization is resolved before the body is read; Content-Encoding and Idempotency-Key must be absent."
	inventory["parameters"] = []map[string]any{bearer, contentType}
	inventory["requestBody"] = jsonBody(protocolRef("HomebrewInventorySnapshotV2"))
	setSuccess(inventory, closedOpenAPIObject(
		[]string{"status", "receipt"},
		map[string]any{
			"status": map[string]any{"type": "string", "enum": []string{"committed", "replayed"}},
			"receipt": closedOpenAPIObject([]string{"id", "collectedAt", "acceptedAt", "becameCurrent"}, map[string]any{
				"id": map[string]any{"type": "string", "format": "uuid"}, "collectedAt": map[string]any{"type": "string", "format": "date-time"},
				"acceptedAt": map[string]any{"type": "string", "format": "date-time"}, "becameCurrent": map[string]any{"type": "boolean"},
			}),
		},
	), false)
	addOpenAPIErrorSchemas(inventory, map[string]string{"400": "invalid-request", "401": "unauthorized", "409": "inventory-observation-conflict", "413": "request-too-large", "503": "unavailable"})

	bootstrap := operation("/agent/v1/policy/trust-bootstrap", "post")
	bootstrap["description"] = "Issue the exact enrollment-bound policy trust-bootstrap document. The request has no body; Content-Type, Content-Encoding and Idempotency-Key must be absent."
	bootstrap["parameters"] = []map[string]any{bearer}
	setSuccess(bootstrap, protocolRef("PolicyTrustBootstrapV2"), true)
	addOpenAPIErrorSchemas(bootstrap, map[string]string{"400": "invalid-request", "401": "unauthorized", "503": "unavailable"})

	effective := operation("/agent/v1/policy/effective", "get")
	effective["description"] = "Fetch the exact current device-bound effective-policy document. The request has no body; Content-Type, Content-Encoding and Idempotency-Key must be absent."
	effective["parameters"] = []map[string]any{bearer}
	setSuccess(effective, protocolRef("EffectivePolicyBundleV2"), true)
	effective["responses"].(map[string]any)["200"].(map[string]any)["headers"].(map[string]any)[policyDeliveryHeader] = map[string]any{
		"description": "Opaque singleton issued for the exact authenticated endpoint, served revision and current verified macOS enrolment and generation. Absent when that binding is ineligible or the channel is busy. Not a credential or signed data.",
		"schema":      policyDeliveryHeaderSchema(),
	}
	addOpenAPIErrorSchemas(effective, map[string]string{"400": "invalid-request", "401": "unauthorized", "404": "not-found", "503": "unavailable"})

	containment := operation("/agent/v1/policy/homebrew/containment-reports", "post")
	containment["description"] = "Accept authenticated Homebrew containment evidence. Authorization is resolved before the body is read; Content-Encoding and Idempotency-Key must be absent."
	containment["parameters"] = []map[string]any{bearer, contentType}
	containment["requestBody"] = jsonBody(protocolRef("HomebrewContainmentReportV1"))
	setSuccess(containment, closedOpenAPIObject(
		[]string{"status", "receipt"},
		map[string]any{
			"status": map[string]any{"type": "string", "enum": []string{"committed", "replayed"}},
			"receipt": closedOpenAPIObject([]string{"executionId", "acceptedAt", "complianceStatus", "outcome"}, map[string]any{
				"executionId":      map[string]any{"type": "string", "format": "uuid"},
				"acceptedAt":       map[string]any{"type": "string", "format": "date-time"},
				"complianceStatus": map[string]any{"type": "string", "enum": []string{"compliant", "non-compliant"}},
				"outcome": map[string]any{"type": "string", "enum": []string{
					"policy-unavailable-or-corrupt", "target-denied", "prediction-unavailable-or-ambiguous", "predicted-member-denied", "pre-state-changed",
					"executed-contained", "executed-with-admitted-divergence", "execution-failed-contained", "containment-breach", "containment-unknown",
				}},
			}),
		},
	), false)
	addOpenAPIErrorSchemas(containment, map[string]string{"400": "invalid-request", "401": "unauthorized", "409": "containment-conflict", "413": "request-too-large", "503": "unavailable"})
}

func addWaveTwoProtocolSchemas(document map[string]any) {
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	nullableString := map[string]any{"type": []string{"string", "null"}}
	formulaIdentity := closedOpenAPIObject([]string{"kind", "tap", "token"}, map[string]any{
		"kind": map[string]any{"const": "formula"}, "tap": nullableString, "token": map[string]any{"type": "string"},
	})
	caskIdentity := closedOpenAPIObject([]string{"kind", "tap", "token"}, map[string]any{
		"kind": map[string]any{"const": "cask"}, "tap": nullableString, "token": map[string]any{"type": "string"},
	})
	identity := map[string]any{"oneOf": []map[string]any{ref("HomebrewFormulaIdentity"), ref("HomebrewCaskIdentity")}}
	installedVersion := closedOpenAPIObject([]string{"version", "installedOnRequest"}, map[string]any{
		"version": map[string]any{"type": "string"}, "installedOnRequest": map[string]any{"type": "boolean"},
	})
	formula := closedOpenAPIObject([]string{"identity", "installed", "linkedVersion", "kegOnly", "pinned", "outdated"}, map[string]any{
		"identity": ref("HomebrewFormulaIdentity"), "installed": map[string]any{"type": "array", "items": installedVersion}, "linkedVersion": nullableString,
		"kegOnly": map[string]any{"type": "boolean"}, "pinned": map[string]any{"type": "boolean"}, "outdated": map[string]any{"type": "boolean"},
	})
	cask := closedOpenAPIObject([]string{"identity", "installedVersion", "pinned", "pinnedVersion", "autoUpdates", "outdated"}, map[string]any{
		"identity": ref("HomebrewCaskIdentity"), "installedVersion": map[string]any{"type": "string"}, "pinned": map[string]any{"type": "boolean"},
		"pinnedVersion": nullableString, "autoUpdates": map[string]any{"type": []string{"boolean", "null"}}, "outdated": map[string]any{"type": "boolean"},
	})
	installed := closedOpenAPIObject([]string{"hashRevision", "sourceFormat", "formulae", "casks"}, map[string]any{
		"hashRevision": map[string]any{"const": "brewmdm.homebrew-inventory-content/v1"}, "sourceFormat": map[string]any{"const": "homebrew-info-json-v2"},
		"formulae": map[string]any{"type": "array", "items": formula}, "casks": map[string]any{"type": "array", "items": cask},
	})
	outdatedRecord := closedOpenAPIObject([]string{"identity", "installedVersions", "currentVersion", "pinned", "pinnedVersion"}, map[string]any{
		"identity": ref("HomebrewPackageIdentity"), "installedVersions": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"currentVersion": map[string]any{"type": "string"}, "pinned": map[string]any{"type": "boolean"}, "pinnedVersion": nullableString,
	})
	outdated := closedOpenAPIObject([]string{"sourceFormat", "formulae", "casks"}, map[string]any{
		"sourceFormat": map[string]any{"const": "homebrew-outdated-json-v2"}, "formulae": map[string]any{"type": "array", "items": outdatedRecord},
		"casks": map[string]any{"type": "array", "items": outdatedRecord},
	})
	content := closedOpenAPIObject([]string{"hashRevision", "installed", "outdated"}, map[string]any{
		"hashRevision": map[string]any{"const": "brewmdm.homebrew-inventory-content/v2"}, "installed": installed, "outdated": outdated,
	})
	sourceVersions := closedOpenAPIObject([]string{"homebrewVersion", "workbrewVersion"}, map[string]any{
		"homebrewVersion": map[string]any{"type": "string"}, "workbrewVersion": nullableString,
	})
	schemas["HomebrewFormulaIdentity"] = formulaIdentity
	schemas["HomebrewCaskIdentity"] = caskIdentity
	schemas["HomebrewPackageIdentity"] = identity
	schemas["HomebrewInventorySnapshotV2"] = closedOpenAPIObject([]string{"collectedAt", "agentVersion", "endpointUpdateVariant", "sourceVersions", "content", "contentHash"}, map[string]any{
		"collectedAt": map[string]any{"type": "string", "format": "date-time"}, "agentVersion": map[string]any{"type": "string"}, "endpointUpdateVariant": endpointUpdateVariantOpenAPI(), "sourceVersions": sourceVersions,
		"content": content, "contentHash": map[string]any{"type": "string"},
	})

	uuid := map[string]any{"type": "string", "format": "uuid"}
	integer := map[string]any{"type": "integer"}
	base64url := map[string]any{"type": "string"}
	schemas["PolicyTrustBootstrapV2"] = closedOpenAPIObject(
		[]string{"schemaId", "protocolVersion", "instanceId", "deviceId", "deviceKeyFingerprint", "deviceAuthorityVersion", "canonicalOrigin", "policyKeyEpoch", "policyRootPublicKey", "policyRootFingerprint", "signature"},
		map[string]any{
			"schemaId": map[string]any{"const": "urn:brewmdm:protocol:policy-trust-bootstrap:v2"}, "protocolVersion": map[string]any{"const": 2},
			"instanceId": uuid, "deviceId": uuid, "deviceKeyFingerprint": base64url, "deviceAuthorityVersion": integer,
			"canonicalOrigin": map[string]any{"type": "string", "format": "uri"}, "policyKeyEpoch": integer, "policyRootPublicKey": base64url,
			"policyRootFingerprint": base64url, "signature": base64url,
		},
	)
	policySection := closedOpenAPIObject([]string{"admission", "allowed", "required", "prohibited"}, map[string]any{
		"admission": map[string]any{"type": "string", "enum": []string{"open", "allowlist"}},
		"allowed":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "required": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"prohibited": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
	})
	payload := closedOpenAPIObject([]string{"schemaRevision", "formulae", "casks"}, map[string]any{
		"schemaRevision": map[string]any{"const": "brewmdm.effective-policy/v2"}, "formulae": policySection, "casks": policySection,
	})
	signature := closedOpenAPIObject([]string{"epoch", "signature"}, map[string]any{"epoch": integer, "signature": base64url})
	schemas["EffectivePolicyBundleV2"] = closedOpenAPIObject(
		[]string{"schemaId", "protocolVersion", "instanceId", "deviceId", "baselineRevision", "effectiveRevision", "signingKeyEpoch", "issuedAt", "payload", "canonicalPayloadSha256", "canonicalPayloadLength", "signatures"},
		map[string]any{
			"schemaId": map[string]any{"const": "urn:brewmdm:protocol:effective-policy:v2"}, "protocolVersion": map[string]any{"const": 2},
			"instanceId": uuid, "deviceId": uuid, "baselineRevision": integer, "effectiveRevision": integer, "signingKeyEpoch": integer, "issuedAt": integer,
			"payload": payload, "canonicalPayloadSha256": base64url, "canonicalPayloadLength": integer,
			"signatures": map[string]any{"type": "array", "items": signature},
		},
	)
	packageReference := closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{
		"kind":     map[string]any{"type": "string", "enum": []string{"formula", "cask"}},
		"identity": map[string]any{"type": "string"},
	})
	containmentChange := closedOpenAPIObject([]string{"reference", "change", "admission"}, map[string]any{
		"reference": packageReference,
		"change":    map[string]any{"type": "string", "enum": []string{"added", "changed", "removed"}},
		"admission": map[string]any{"type": "string", "enum": []string{"admitted", "denied"}},
	})
	schemas["HomebrewContainmentReportV1"] = closedOpenAPIObject(
		[]string{"schemaId", "protocolVersion", "executionId", "operation", "target", "effectiveRevision", "authenticatedEnvelopeDigest", "planDigest", "preStateDigest", "postStateDigest", "outcome", "unexpectedChanges"},
		map[string]any{
			"schemaId":                    map[string]any{"const": "urn:brewmdm:protocol:homebrew-containment-report:v1"},
			"protocolVersion":             map[string]any{"const": 1},
			"executionId":                 uuid,
			"operation":                   map[string]any{"type": "string", "enum": []string{"install", "upgrade", "uninstall"}},
			"target":                      packageReference,
			"effectiveRevision":           integer,
			"authenticatedEnvelopeDigest": base64url,
			"planDigest":                  base64url,
			"preStateDigest":              base64url,
			"postStateDigest":             nullableString,
			"outcome":                     map[string]any{"type": "string", "enum": []string{"policy-unavailable-or-corrupt", "target-denied", "prediction-unavailable-or-ambiguous", "predicted-member-denied", "pre-state-changed", "executed-contained", "executed-with-admitted-divergence", "execution-failed-contained", "containment-breach", "containment-unknown"}},
			"unexpectedChanges":           map[string]any{"type": "array", "items": containmentChange},
		},
	)
}

func addOwnerWaveTwoOpenAPI(document, paths map[string]any) {
	operation := func(path, method string) map[string]any {
		return paths[path].(map[string]any)[method].(map[string]any)
	}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	nullableString := func(format ...string) map[string]any {
		value := map[string]any{"type": []string{"string", "null"}}
		if len(format) == 1 {
			value["format"] = format[0]
		}
		return value
	}
	stringArray := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	policySection := closedOpenAPIObject([]string{"admission", "allowed", "required", "prohibited"}, map[string]any{
		"admission": map[string]any{"type": "string", "enum": []string{"open", "allowlist"}}, "allowed": stringArray,
		"required": stringArray, "prohibited": stringArray,
	})
	sourceVersions := closedOpenAPIObject([]string{"agentVersion", "homebrewVersion", "workbrewVersion"}, map[string]any{
		"agentVersion": map[string]any{"type": "string"}, "homebrewVersion": map[string]any{"type": "string"}, "workbrewVersion": nullableString(),
	})
	livenessEvaluation := closedOpenAPIObject([]string{"policyRevision", "evaluatedAt", "staleCutoff"}, map[string]any{
		"policyRevision": map[string]any{"type": "integer", "minimum": 1},
		"evaluatedAt":    map[string]any{"type": "string", "format": "date-time"},
		"staleCutoff":    map[string]any{"type": "string", "format": "date-time"},
	})
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	checkInWindow := closedOpenAPIObject([]string{"startsAt"}, map[string]any{
		"startsAt": dateTime,
		"policyPublications": map[string]any{"type": "array", "items": dateTime, "maxItems": ownerread.FleetCheckInHours,
			"description": "Latest global baseline publication per UTC hour. Omitted without policy read authority. Not evidence of device receipt."},
	})
	postureChange := closedOpenAPIObject([]string{"check", "state", "changedAt"}, map[string]any{
		"check":     map[string]any{"type": "string", "enum": []string{"verdict", "storage-encryption", "os-current", "agent-reporting", "homebrew-policy-conformance", "homebrew-current"}},
		"state":     map[string]any{"type": "string", "enum": []string{"compliant", "non-compliant", "stale", "unknown", "excepted", "not-applicable", "switched-off", "evaluation-error"}},
		"changedAt": dateTime,
	})
	deviceFactsSummary := closedOpenAPIObject([]string{"observationId", "collectedAt", "acceptedAt", "status", "osVersion", "osBuild", "modelIdentifier", "marketingName", "architecture", "serialNumber"}, map[string]any{
		"observationId": map[string]any{"type": "string", "format": "uuid"}, "collectedAt": map[string]any{"type": "string", "format": "date-time"}, "acceptedAt": map[string]any{"type": "string", "format": "date-time"},
		"status": map[string]any{"type": "string", "enum": []string{"current", "stale"}}, "osVersion": map[string]any{"type": "string", "maxLength": protocol.DeviceFactsV1OsVersionUtf8Bytes, "description": "Empty only for a Linux device that reported no version."}, "osBuild": map[string]any{"type": "string", "maxLength": protocol.DeviceFactsV1OsBuildUtf8Bytes, "description": "Empty for Linux, which has no build."},
		"distributionId":  map[string]any{"type": []any{"string", "null"}, "description": "Linux only."},
		"modelIdentifier": map[string]any{"oneOf": []map[string]any{{"type": "string", "minLength": 1, "maxLength": protocol.DeviceFactsV1ModelIdentifierUtf8Bytes}, {"type": "null"}}}, "marketingName": map[string]any{"oneOf": []map[string]any{{"type": "string", "minLength": 1, "maxLength": protocol.DeviceFactsV1MarketingNameUtf8Bytes}, {"type": "null"}}},
		"architecture": map[string]any{"type": "string", "enum": []string{"arm64", "x86_64"}}, "serialNumber": map[string]any{"oneOf": []map[string]any{{"type": "string", "minLength": 1, "maxLength": protocol.DeviceFactsV1SerialNumberUtf8Bytes}, {"type": "null"}}},
	})
	runtimeSurfaceStatus := closedOpenAPIObject([]string{"state", "reportedAt", "updatedAt"}, map[string]any{
		"state":      map[string]any{"type": "string", "enum": []string{"startup-retrying", "surfaces-ready"}},
		"reportedAt": map[string]any{"type": "string", "format": "date-time"},
		"updatedAt":  map[string]any{"type": "string", "format": "date-time"},
	})
	addMDMTypedSchemas(document)
	ddmFacts := closedOpenAPIObject([]string{"enrolmentId", "deviceFacts"}, map[string]any{"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "deviceFacts": map[string]any{"$ref": "#/components/schemas/MDMTypedDeviceFacts"}})
	device := closedOpenAPIObject([]string{"id", "name", "placement", "platform", "authorityStatus", "liveness", "lastSeenAt", "createdAt", "revokedAt", "retiredAt", "retiredByOwnerUserId", "enrollmentApprovalSource", "approvingOwnerUserId", "sourceVersions", "endpointUpdateVariant", "facts", "ddmFacts", "runtimeSurfaceStatus"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string"}, "placement": nullableString(),
		"platform":        map[string]any{"type": "string", "enum": []string{"macos", "linux"}},
		"authorityStatus": map[string]any{"type": "string", "enum": []string{"active", "revoked"}},
		"liveness":        map[string]any{"type": []string{"string", "null"}, "enum": []any{"current", "stale", "never-seen", nil}},
		"lastSeenAt":      map[string]any{"type": "string", "format": "date-time"}, "createdAt": map[string]any{"type": "string", "format": "date-time"},
		"revokedAt": nullableString("date-time"), "retiredAt": nullableString("date-time"), "retiredByOwnerUserId": nullableString("uuid"),
		"enrollmentApprovalSource":  map[string]any{"type": "string", "enum": []string{"interactive", "preauthorized"}},
		"approvingOwnerUserId":      nullableString("uuid"),
		"approvingOwnerDisplayName": nullableString(),
		"deviceName":                nullableString(), "logicalName": nullableString(), "modelName": nullableString(),
		"assignedUser":   map[string]any{"type": "string", "description": "Live directory assignment, else the current custodian label. Requires fleet.metadata.read."},
		"assetTag":       map[string]any{"type": "string", "description": "Requires fleet.metadata.read."},
		"department":     map[string]any{"type": "string", "description": "Requires fleet.metadata.read."},
		"location":       map[string]any{"type": "string", "description": "Requires fleet.metadata.read."},
		"sourceVersions": map[string]any{"oneOf": []map[string]any{sourceVersions, {"type": "null"}}}, "endpointUpdateVariant": endpointUpdateVariantOpenAPI(), "updateRing": map[string]any{"type": "string", "enum": []string{"canary", "early", "broad"}},
		"facts":    map[string]any{"oneOf": []map[string]any{deviceFactsSummary, {"type": "null"}}},
		"ddmFacts": map[string]any{"oneOf": []map[string]any{ddmFacts, {"type": "null"}}},
		"mdmEnrolment": map[string]any{"oneOf": []map[string]any{closedOpenAPIObject([]string{"status", "supervised"}, map[string]any{
			"status":      map[string]any{"enum": []string{"enrolled", "inactive", "ambiguous"}},
			"supervised":  map[string]any{"type": []string{"boolean", "null"}},
			"enrolmentId": map[string]any{"type": "string", "format": "uuid"},
			"inactivity":  mdmInactivityOpenAPI(),
		}), {"type": "null"}}},
		"livenessEvaluation":   livenessEvaluation,
		"runtimeSurfaceStatus": map[string]any{"oneOf": []map[string]any{runtimeSurfaceStatus, {"type": "null"}}},
		"checkInHours": map[string]any{"type": "string", "pattern": "^[.+]+$", "minLength": ownerread.FleetCheckInHours, "maxLength": ownerread.FleetCheckInHours,
			"description": "UTC hours from the page window, oldest first. + means observed agent activity; . means unknown, not offline. Browser fleet list only."},
		"postureChanges": map[string]any{"type": "array", "items": postureChange, "description": "Recorded starts of current verdict and selected rule states within the window. Browser fleet list only."},
		"disk": closedOpenAPIObject([]string{"freeBytes", "collectedAt"}, map[string]any{
			"freeBytes":   map[string]any{"type": "integer", "minimum": 0, "maximum": protocol.DeviceFactsV1MaximumByteQuantity},
			"collectedAt": dateTime,
		}),
		"scopedPolicyPublications": map[string]any{"type": "array", "items": dateTime, "maxItems": ownerread.FleetCheckInHours,
			"description": "Latest direct or pinned group publication for this row per UTC hour. Requires policy read authority. Not evidence of delivery."},
	})
	deviceDetail := maps.Clone(device)
	detailProperties := maps.Clone(device["properties"].(map[string]any))
	detailProperties["scriptReadiness"] = scriptReadinessOpenAPI()
	detailProperties["linuxFormulaExecutor"] = map[string]any{"type": "boolean", "description": "Linux device detail only. A live authenticated agent session supports contained formula operations. Creation checks again."}
	deviceDetail["properties"] = detailProperties
	inventoryItem := closedOpenAPIObject([]string{"kind", "tap", "token", "installedVersions", "currentVersion", "outdated"}, map[string]any{
		"kind": map[string]any{"type": "string", "enum": []string{"formula", "cask"}}, "tap": nullableString(), "token": map[string]any{"type": "string"},
		"installedVersions": stringArray, "currentVersion": nullableString(), "outdated": map[string]any{"type": "boolean"},
	})
	catalogueAvailability := closedOpenAPIObject([]string{"platform", "architecture", "status", "bottleTag"}, map[string]any{
		"platform": map[string]any{"type": "string", "enum": []string{"macos", "linux"}}, "architecture": map[string]any{"type": "string", "enum": []string{"arm64", "x86_64"}},
		"status": map[string]any{"type": "string", "enum": []string{"bottle", "no-bottle", "hard-refused"}}, "bottleTag": nullableString(),
	})
	catalogueMetadata := closedOpenAPIObject([]string{"kind", "identity", "displayName", "description", "homepage", "availableVersion", "availability"}, map[string]any{
		"kind": map[string]any{"type": "string", "enum": []string{"formula", "cask"}}, "identity": map[string]any{"type": "string"}, "displayName": map[string]any{"type": "string"},
		"description": nullableString(), "homepage": nullableString(), "availableVersion": nullableString(), "availability": catalogueAvailability,
	})
	policy := closedOpenAPIObject([]string{"id", "revision", "activatedAt", "activatedByOwnerUserId", "formulae", "casks", "administratorContact", "forbiddenLicences", "forbiddenPackages", "allowedTaps", "tapTrustTerms"}, map[string]any{
		"id": nullableString("uuid"), "revision": map[string]any{"type": "integer"}, "activatedAt": nullableString("date-time"),
		"activatedByOwnerUserId": nullableString("uuid"), "formulae": policySection, "casks": policySection,
		"administratorContact": map[string]any{"oneOf": []map[string]any{{"type": "null"}, closedOpenAPIObject([]string{"email"}, map[string]any{"email": map[string]any{"type": "string"}})}},
		"forbiddenLicences":    stringArray, "allowedTaps": stringArray,
		"tapTrustTerms": map[string]any{"type": "array", "description": "Explicit tap remotes authored in this policy revision.", "items": closedOpenAPIObject([]string{"identity", "remote"}, map[string]any{"identity": map[string]any{"type": "string"}, "remote": map[string]any{"type": "string"}})},
		"forbiddenPackages": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{
			"kind": map[string]any{"type": "string", "enum": []string{"formula", "cask"}}, "identity": map[string]any{"type": "string"},
		})},
		"upgradeSafety": upgradeSafetyIntentOpenAPI(),
	})
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["OwnerSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["OwnerCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	ownerSchemas := map[string]any{
		"WaveTwoDevice":                          deviceDetail,
		"WaveTwoDevicePage":                      closedOpenAPIObject([]string{"items", "nextCursor", "livenessEvaluation"}, map[string]any{"items": map[string]any{"type": "array", "items": device}, "nextCursor": nullableString(), "livenessEvaluation": livenessEvaluation, "checkInWindow": checkInWindow, "readOnlyFields": deviceReadOnlyFieldsSchema("tags", "updateRing")}),
		"WaveTwoInventoryCatalogueMetadataEntry": catalogueMetadata,
		"WaveTwoInventoryPage": closedOpenAPIObject([]string{"deviceId", "collectedAt", "acceptedAt", "catalogueMetadata", "catalogueMetadataComplete", "items", "itemsComplete", "nextCursor"}, map[string]any{
			"deviceId": map[string]any{"type": "string", "format": "uuid"}, "collectedAt": map[string]any{"type": "string", "format": "date-time"},
			"acceptedAt": map[string]any{"type": "string", "format": "date-time"}, "catalogueMetadata": map[string]any{"type": "array", "items": ref("WaveTwoInventoryCatalogueMetadataEntry")}, "catalogueMetadataComplete": map[string]any{"type": "boolean"}, "items": map[string]any{"type": "array", "items": inventoryItem}, "itemsComplete": map[string]any{"type": "boolean"}, "nextCursor": nullableString(),
		}),
		"WaveTwoPolicyResponse": closedOpenAPIObject([]string{"policy"}, map[string]any{"policy": policy}),
		"WaveTwoCompliance": closedOpenAPIObject([]string{"deviceId", "status", "firstViolationAt", "lastViolationAt", "latestExecutionId", "latestOutcome"}, map[string]any{
			"deviceId":          map[string]any{"type": "string", "format": "uuid"},
			"status":            map[string]any{"type": "string", "enum": []string{"not-evaluated", "compliant", "non-compliant"}},
			"firstViolationAt":  nullableString("date-time"),
			"lastViolationAt":   nullableString("date-time"),
			"latestExecutionId": nullableString("uuid"),
			"latestViolation": closedOpenAPIObject([]string{"executionId", "outcome"}, map[string]any{
				"executionId": map[string]any{"type": "string", "format": "uuid"},
				"outcome":     map[string]any{"type": "string", "enum": []string{"containment-breach", "containment-unknown"}},
			}),
			"latestOutcome": map[string]any{"type": []string{"string", "null"}, "enum": []any{
				nil, "policy-unavailable-or-corrupt", "target-denied", "prediction-unavailable-or-ambiguous",
				"predicted-member-denied", "pre-state-changed", "executed-contained",
				"executed-with-admitted-divergence", "execution-failed-contained",
				"containment-breach", "containment-unknown",
			}},
		}),
		"WaveTwoPolicyActivationRequest": closedOpenAPIObject([]string{"expectedRevision", "formulae", "casks"}, map[string]any{
			"expectedRevision": map[string]any{"type": "integer"}, "formulae": policySection, "casks": policySection,
		}),
		"WaveTwoPolicyActivationResponse": closedOpenAPIObject([]string{"status", "receipt"}, map[string]any{
			"status": map[string]any{"type": "string", "enum": []string{"activated", "replayed"}},
			"receipt": closedOpenAPIObject([]string{"policyId", "revision", "activatedAt", "activatedByOwnerUserId"}, map[string]any{
				"policyId": map[string]any{"type": "string", "format": "uuid"}, "revision": map[string]any{"type": "integer"},
				"activatedAt": map[string]any{"type": "string", "format": "date-time"}, "activatedByOwnerUserId": map[string]any{"type": "string", "format": "uuid"},
			}),
		}),
	}
	for name, schema := range ownerSchemas {
		schemas[name] = schema
	}

	commonParameters := func(originRequired bool) []map[string]any {
		return []map[string]any{
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			{"name": "Origin", "in": "header", "required": originRequired, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "When present, must exactly equal the configured canonical origin"},
		}
	}
	secure := func(value map[string]any, originRequired bool) {
		value["security"] = []map[string]any{{"OwnerSessionCookie": []string{}, "OwnerCSRFCookie": []string{}}}
		value["parameters"] = commonParameters(originRequired)
		value["description"] = value["description"].(string) + ". Requires paired session/CSRF cookies and matching CSRF header; Content-Encoding is absent."
	}
	cursor := map[string]any{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string"}}
	deviceID := map[string]any{"name": "deviceId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	setSuccess := func(value map[string]any, schema map[string]any) {
		response := value["responses"].(map[string]any)["200"].(map[string]any)
		response["content"] = map[string]any{"application/json": map[string]any{"schema": schema}}
		response["headers"] = map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}
	}

	devices := operation("/api/v1/devices", "get")
	secure(devices, false)
	devices["parameters"] = append(devices["parameters"].([]map[string]any),
		map[string]any{"name": "view", "in": "query", "required": false, "description": "Browser JSON only. The compliance view batches newest-first devices without check-in history. Requires sort=createdAt and direction=desc. Only cursor and policyDeviation=true may accompany these controls. Follow nextCursor even on a short page.", "schema": map[string]any{"type": "string", "enum": []string{"compliance"}}},
		map[string]any{"name": "search", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "status", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"active", "revoked"}}},
		map[string]any{"name": "liveness", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"current", "stale", "never-seen"}}},
		map[string]any{"name": "placement", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "platform", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"macos", "linux"}}},
		map[string]any{"name": "ring", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"canary", "early", "broad"}}},
		map[string]any{"name": "agentReleaseMismatch", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"true"}}},
		map[string]any{"name": "policyDeviation", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"true"}}},
		map[string]any{"name": "retired", "in": "query", "required": false, "description": "Browser sessions use true to list only retired devices or false to omit retired devices. An omitted filter includes both. Read-scoped API tokens accept true or omission.", "schema": map[string]any{"type": "string", "enum": []string{"true", "false"}}},
		map[string]any{"name": "license", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "licenseUnknown", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"true"}}},
		map[string]any{"name": "vulnerabilityKind", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"formula"}}},
		map[string]any{"name": "vulnerabilityIdentity", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "vulnerabilityAdvisoryId", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "osVersion", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "supervised", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"true", "false"}}},
		map[string]any{"name": "enrolmentType", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"device", "user-enrollment-device"}}},
		map[string]any{"name": "user", "in": "query", "required": false, "description": "Assigned user or custodian label. Requires fleet.metadata.read.", "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "group", "in": "query", "required": false, "description": "Device group id. Requires device-groups.read.", "schema": map[string]any{"type": "string", "format": "uuid"}},
		map[string]any{"name": "tag", "in": "query", "required": false, "description": "A free-form device tag, matched whole and without regard to case. Requires fleet.metadata.read.", "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "warrantyEndsWithinDays", "in": "query", "required": false, "description": "Devices whose warranty ends from today through this many days ahead, in UTC. 0 means today. Requires fleet.metadata.read.", "schema": map[string]any{"type": "integer", "minimum": 0}},
		map[string]any{"name": "leaseEndsWithinDays", "in": "query", "required": false, "description": "Devices whose lease ends from today through this many days ahead, in UTC. 0 means today. Requires fleet.metadata.read.", "schema": map[string]any{"type": "integer", "minimum": 0}},
		map[string]any{"name": "sort", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"name", "placement", "createdAt", "lastSeenAt", "platform", "osVersion", "compliance"}}},
		map[string]any{"name": "direction", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"asc", "desc"}}},
		cursor,
	)
	setSuccess(devices, ref("WaveTwoDevicePage"))
	addOpenAPIErrorSchemas(devices, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})

	detail := operation("/api/v1/devices/{deviceId}", "get")
	secure(detail, false)
	detail["parameters"] = append(detail["parameters"].([]map[string]any), deviceID)
	setSuccess(detail, ref("WaveTwoDevice"))
	addOpenAPIErrorSchemas(detail, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})

	inventory := operation("/api/v1/devices/{deviceId}/inventory/homebrew", "get")
	secure(inventory, false)
	inventory["parameters"] = append(inventory["parameters"].([]map[string]any),
		deviceID,
		map[string]any{"name": "search", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "kind", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"formula", "cask"}}},
		map[string]any{"name": "outdated", "in": "query", "required": false, "schema": map[string]any{"type": "boolean"}},
		map[string]any{"name": "sort", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"identity", "kind", "currentVersion", "outdated"}}},
		map[string]any{"name": "direction", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"asc", "desc"}}},
		cursor,
	)
	setSuccess(inventory, ref("WaveTwoInventoryPage"))
	addOpenAPIErrorSchemas(inventory, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})

	compliance := operation("/api/v1/devices/{deviceId}/compliance/homebrew", "get")
	secure(compliance, false)
	compliance["parameters"] = append(compliance["parameters"].([]map[string]any), deviceID)
	setSuccess(compliance, ref("WaveTwoCompliance"))
	addOpenAPIErrorSchemas(compliance, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})

	currentPolicy := operation("/api/v1/policy", "get")
	secure(currentPolicy, false)
	setSuccess(currentPolicy, ref("WaveTwoPolicyResponse"))
	addOpenAPIErrorSchemas(currentPolicy, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})

	activation := operation("/api/v1/policy/activate", "post")
	secure(activation, true)
	activation["parameters"] = append(activation["parameters"].([]map[string]any),
		map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"}},
	)
	activation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref("WaveTwoPolicyActivationRequest")}}}
	setSuccess(activation, ref("WaveTwoPolicyActivationResponse"))
	addOpenAPIErrorSchemas(activation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
}

func openAPIComponents(document map[string]any) (map[string]any, map[string]any) {
	components, ok := document["components"].(map[string]any)
	if !ok {
		components = map[string]any{}
		document["components"] = components
	}
	securitySchemes, ok := components["securitySchemes"].(map[string]any)
	if !ok {
		securitySchemes = map[string]any{}
		components["securitySchemes"] = securitySchemes
	}
	schemas, ok := components["schemas"].(map[string]any)
	if !ok {
		schemas = map[string]any{}
		components["schemas"] = schemas
	}
	return securitySchemes, schemas
}

func closedOpenAPIObject(required []string, properties map[string]any) map[string]any {
	return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
}

// statusCodeFromOpenAPIKey turns an OpenAPI response key into its numeric
// status so a generated description reads like the seeded ones. A non-numeric
// key such as "default" has no status text and yields 0, which is harmless.
func statusCodeFromOpenAPIKey(status string) int {
	code, err := strconv.Atoi(status)
	if err != nil {
		return 0
	}
	return code
}

func addOpenAPIErrorSchemas(operation map[string]any, codes map[string]string) {
	responses := operation["responses"].(map[string]any)
	for status, code := range codes {
		// Asking for a status the operation builder never seeded is a
		// declaration, not a mistake: waveSixBrowserOperation emits no 404 and
		// three maintenance-window operations legitimately return one. This
		// used to type-assert nil and panic mid-write, which tore the
		// connection and served the whole public document as a 502.
		response, declared := responses[status].(map[string]any)
		if !declared {
			response = map[string]any{"description": http.StatusText(statusCodeFromOpenAPIKey(status))}
			responses[status] = response
		}
		response["headers"] = map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}
		response["content"] = map[string]any{"application/json": map[string]any{"schema": ownerErrorBodyOpenAPI(code)}}
	}
}

// ownerErrorBodyOpenAPI describes the body writeFailure sends for every owner
// route: the public code, its fixed cause sentence, whether a retry can help and
// the request identity, plus the name of the rejected input when a schema
// rejection carries one. It is closed so a field the writer adds must be
// declared here.
func ownerErrorBodyOpenAPI(code string) map[string]any {
	return closedOpenAPIObject(
		[]string{"error", "cause", "retryable", "requestId"}, map[string]any{
			"error":     map[string]any{"const": code},
			"cause":     map[string]any{"type": "string", "minLength": 1},
			"retryable": map[string]any{"type": "boolean"},
			"requestId": map[string]any{"type": "string", "minLength": 1},
			"parameter": map[string]any{"type": "string", "minLength": 1},
		},
	)
}

// editorSaveRefusalCauses are the closed causes a supervision or raw-key
// refusal carries; they are the only causes that name a payload type.
var (
	editorSupervisionRefusalCauses = []string{"requires-supervision", "requires-known-supervision"}
	editorKeyRefusalCauses         = []string{"unavailable-on-platform", "removed-at-os", "unknown-key"}
)

// addEditorSaveRefusalOpenAPI replaces the 400 of an editor save route (the
// generated-profile editors validate the profile they build against the same
// raw-key tables as the upload route) with three closed shapes, so a member is
// published only beside the causes that produce it:
//
//   - the ordinary owner error body, which may not carry a payload type or a
//     replacement and may not claim one of the typed causes;
//   - a supervision refusal, which names the refused key (or payload) and the
//     payload type that carries it;
//   - a raw-key refusal, which also names the declaration that replaces the key
//     when, and only when, it was removed at an OS version.
func addEditorSaveRefusalOpenAPI(operation map[string]any) {
	typedCauses := append(append([]string{}, editorSupervisionRefusalCauses...), editorKeyRefusalCauses...)
	ordinary := ownerErrorBodyOpenAPI("invalid-request")
	ordinary["not"] = map[string]any{"properties": map[string]any{"cause": map[string]any{"enum": typedCauses}}, "required": []string{"cause"}}
	typed := func(causes []string, replacement bool) map[string]any {
		properties := map[string]any{
			"error":       map[string]any{"const": "invalid-request"},
			"cause":       map[string]any{"enum": causes},
			"parameter":   map[string]any{"type": "string", "minLength": 1, "description": "The refused key, or the payload type when the whole payload is refused."},
			"payloadType": map[string]any{"type": "string", "minLength": 1, "description": "The configuration profile payload type that carries the refused key."},
			"retryable":   map[string]any{"type": "boolean"},
			"requestId":   map[string]any{"type": "string", "minLength": 1},
		}
		if replacement {
			properties["replacement"] = map[string]any{"type": "string", "minLength": 1, "description": "Present only for a removed-at-os refusal when the generated Apple metadata names the declaration type that replaces the key or payload."}
		}
		schema := closedOpenAPIObject([]string{"error", "cause", "parameter", "payloadType", "retryable", "requestId"}, properties)
		if replacement {
			schema["dependentSchemas"] = map[string]any{"replacement": map[string]any{"properties": map[string]any{"cause": map[string]any{"const": "removed-at-os"}}}}
		}
		return schema
	}
	operation["responses"].(map[string]any)["400"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
		ordinary,
		typed(editorSupervisionRefusalCauses, false),
		typed(editorKeyRefusalCauses, true),
	}}}}
}

func addAgentEnrollmentCommitmentOpenAPI(document map[string]any, paths map[string]any) {
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuid := map[string]any{"type": "string", "format": "uuid"}
	base64url := map[string]any{"type": "string"}
	integer := map[string]any{"type": "integer"}
	nullableInteger := map[string]any{"type": []string{"integer", "null"}}
	nullableString := func(format ...string) map[string]any {
		value := map[string]any{"type": []string{"string", "null"}}
		if len(format) == 1 {
			value["format"] = format[0]
		}
		return value
	}
	initiation := closedOpenAPIObject(
		[]string{"messageType", "protocolVersion", "proposedDeviceName", "proposedPlacement", "publicKey", "endpointUpdateVariant"},
		map[string]any{
			"messageType": map[string]any{"const": "interactive-claim-initiation"}, "protocolVersion": map[string]any{"const": 2},
			"proposedDeviceName": map[string]any{"type": "string"}, "proposedPlacement": nullableString(), "publicKey": base64url,
			"endpointUpdateVariant": endpointUpdateVariantOpenAPI(),
		},
	)
	platformPrefixProposal := closedOpenAPIObject(
		[]string{"platform", "homebrewPrefix"},
		map[string]any{
			"platform":       map[string]any{"const": "macos"},
			"homebrewPrefix": map[string]any{"const": "/opt/homebrew"},
		},
	)
	challenge := closedOpenAPIObject(
		[]string{"messageType", "protocolVersion", "instanceId", "proofKind", "challenge", "challengeId", "deviceId", "keyId", "deviceAuthorityVersion", "expectedPolicyKeyEpoch", "platform", "homebrewPrefix", "method", "registeredRoute", "issuedAt", "expiresAt", "bodyDigest"},
		map[string]any{
			"messageType":     map[string]any{"const": "enrollment-commitment-challenge"},
			"protocolVersion": map[string]any{"const": 1}, "instanceId": uuid,
			"proofKind": map[string]any{"const": "enrollment-commitment"}, "challenge": base64url,
			"challengeId": uuid, "deviceId": uuid, "keyId": uuid,
			"deviceAuthorityVersion": integer, "expectedPolicyKeyEpoch": nullableInteger,
			"platform": map[string]any{"const": "macos"}, "homebrewPrefix": map[string]any{"const": "/opt/homebrew"},
			"method": map[string]any{"const": "POST"}, "registeredRoute": map[string]any{"const": "/agent/v1/enrollment/complete"},
			"issuedAt": integer, "expiresAt": integer, "bodyDigest": base64url,
		},
	)
	submission := closedOpenAPIObject(
		[]string{"messageType", "protocolVersion", "challenge", "challengeId", "deviceId", "keyId", "deviceAuthorityVersion", "expectedPolicyKeyEpoch", "platform", "homebrewPrefix", "bodyDigest", "signature"},
		map[string]any{
			"messageType":     map[string]any{"const": "enrollment-commitment-submission"},
			"protocolVersion": map[string]any{"const": 1}, "challenge": base64url,
			"challengeId": uuid, "deviceId": uuid, "keyId": uuid,
			"deviceAuthorityVersion": integer, "expectedPolicyKeyEpoch": nullableInteger,
			"platform": map[string]any{"const": "macos"}, "homebrewPrefix": map[string]any{"const": "/opt/homebrew"},
			"bodyDigest": base64url, "signature": base64url,
		},
	)
	receipt := closedOpenAPIObject(
		[]string{"instanceId", "claimId", "deviceId", "keyId", "sessionId", "deviceName", "placement", "deviceAuthorityVersion", "expectedPolicyKeyEpoch", "enrolledAt", "sessionIdleExpiresAt", "sessionAbsoluteExpiresAt"},
		map[string]any{
			"instanceId": uuid, "claimId": uuid, "deviceId": uuid, "keyId": uuid, "sessionId": uuid,
			"deviceName": map[string]any{"type": "string"}, "placement": nullableString(),
			"deviceAuthorityVersion": integer, "expectedPolicyKeyEpoch": nullableInteger,
			"enrolledAt":               map[string]any{"type": "string", "format": "date-time"},
			"sessionIdleExpiresAt":     map[string]any{"type": "string", "format": "date-time"},
			"sessionAbsoluteExpiresAt": map[string]any{"type": "string", "format": "date-time"},
		},
	)
	session := closedOpenAPIObject(
		[]string{"messageType", "protocolVersion", "authorizationScheme", "sessionToken", "issuedAt", "idleExpiresAt", "expiresAt"},
		map[string]any{
			"messageType": map[string]any{"const": "device-session"}, "protocolVersion": map[string]any{"const": 2},
			"authorizationScheme": map[string]any{"const": "Bearer"}, "sessionToken": base64url,
			"issuedAt": integer, "idleExpiresAt": integer, "expiresAt": integer,
		},
	)
	schemas["DeviceEnrollmentClaimInitiationV2"] = initiation
	schemas["EnrollmentPlatformPrefixProposalV1"] = platformPrefixProposal
	schemas["EnrollmentCommitmentChallengeV1"] = challenge
	schemas["EnrollmentCommitmentSubmissionV1"] = submission
	schemas["EnrollmentReceiptV2"] = receipt

	claimCreation := paths["/agent/v1/enrollment/claims"].(map[string]any)["post"].(map[string]any)
	claimCreation["parameters"] = []map[string]any{{"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"}}}
	claimCreation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref("DeviceEnrollmentClaimInitiationV2")}}}

	claimHeaders := []map[string]any{
		{"name": "BrewMDM-Claim-Id", "in": "header", "required": true, "schema": uuid},
		{"name": "Authorization", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Exact singleton BrewMDM-Claim credential"},
		{"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"}},
	}
	schemas["EnrollmentReaderSelectionV1"] = closedOpenAPIObject([]string{"schemaId", "instanceId", "claimId", "deviceId", "keyId", "enrolmentId", "authenticationGeneration", "occurrenceId", "expiresAt"}, map[string]any{
		"schemaId": map[string]any{"const": enrollmentcommitment.DeviceEnrollmentReaderSelectionV1SchemaID}, "instanceId": uuid, "claimId": uuid, "deviceId": uuid, "keyId": uuid, "enrolmentId": uuid, "authenticationGeneration": uuid, "occurrenceId": uuid, "expiresAt": integer,
	})
	schemas["EnrollmentReaderPairProposalV1"] = closedOpenAPIObject([]string{"schemaId", "instanceId", "claimId", "deviceId", "keyId", "enrolmentId", "authenticationGeneration", "platform", "homebrewPrefix"}, map[string]any{
		"schemaId": map[string]any{"const": enrollmentcommitment.DeviceEnrollmentReaderPairProposalV1SchemaID}, "instanceId": uuid, "claimId": uuid, "deviceId": uuid, "keyId": uuid, "enrolmentId": uuid, "authenticationGeneration": uuid, "platform": map[string]any{"const": "macos"}, "homebrewPrefix": map[string]any{"const": "/opt/homebrew"},
	})
	selection := paths[readerSelectionPath].(map[string]any)["post"].(map[string]any)
	selection["parameters"] = claimHeaders
	selection["description"] = "Only 204 permits starting ordinary enrolment. A stale or withdrawn selection is refused. Absent on device-only origins."
	selection["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{}, map[string]any{})}}}
	selection["responses"].(map[string]any)["200"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": ref("EnrollmentReaderSelectionV1")}}
	challengeOperation := paths["/agent/v1/enrollment/challenges"].(map[string]any)["post"].(map[string]any)
	challengeOperation["parameters"] = claimHeaders
	challengeOperation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{ref("EnrollmentPlatformPrefixProposalV1"), ref("EnrollmentReaderPairProposalV1")}}}}}
	challengeOperation["responses"].(map[string]any)["200"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": ref("EnrollmentCommitmentChallengeV1")}}

	completion := paths["/agent/v1/enrollment/complete"].(map[string]any)["post"].(map[string]any)
	completion["description"] = "Verify a device-authentication-v2 preapproval proof when Idempotency-Key is absent, or complete enrollment with enrollment-commitment-v1 when it is present."
	completion["parameters"] = append(claimHeaders,
		map[string]any{"name": "Idempotency-Key", "in": "header", "required": false, "schema": map[string]any{"type": "string"}},
	)
	completion["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{
		{"$ref": "#/components/schemas/EnrollmentCommitmentSubmissionV1"},
		{"type": "object", "description": "Device-authentication-v2 proof-submission for preapproval"},
	}}}}}
	issued := closedOpenAPIObject(
		[]string{"credentialState", "receipt", "session"},
		map[string]any{"credentialState": map[string]any{"const": "issued"}, "receipt": ref("EnrollmentReceiptV2"), "session": session},
	)
	replayed := closedOpenAPIObject(
		[]string{"credentialState", "receipt"},
		map[string]any{"credentialState": map[string]any{"const": "not-reissued"}, "receipt": ref("EnrollmentReceiptV2")},
	)
	completion["responses"].(map[string]any)["200"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{issued, replayed}}}}
}

func endpointUpdateVariantOpenAPI() map[string]any {
	return map[string]any{"type": "string", "enum": []string{"test", "production"}}
}

func addAgentRotationOpenAPI(paths map[string]any) {
	header := func(name string, format ...string) map[string]any {
		schema := map[string]any{"type": "string"}
		if len(format) == 1 {
			schema["format"] = format[0]
		}
		return map[string]any{"name": name, "in": "header", "required": true, "schema": schema}
	}
	jsonBody := func(schema map[string]any) map[string]any {
		return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	closedObject := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	proofSubmission := closedObject(
		[]string{"proofKind", "challengeId", "signature"},
		map[string]any{
			"proofKind":   map[string]any{"type": "string"},
			"challengeId": map[string]any{"type": "string", "format": "uuid"},
			"signature":   map[string]any{"type": "string"},
		},
	)
	proofChallenge := closedObject(
		[]string{"messageType", "protocolVersion", "proofKind", "challenge", "challengeId", "operationId", "deviceId", "currentKeyId", "newKeyId", "expectedAuthorityVersion", "expectedGeneration", "proposedKeyFingerprint", "method", "registeredRoute", "issuedAt", "expiresAt", "bodyDigest"},
		map[string]any{
			"messageType": map[string]any{"const": "proof-challenge"}, "protocolVersion": map[string]any{"const": 1},
			"proofKind": map[string]any{"type": "string"}, "challenge": map[string]any{"type": "string"},
			"challengeId": map[string]any{"type": "string", "format": "uuid"}, "operationId": map[string]any{"type": "string", "format": "uuid"},
			"deviceId": map[string]any{"type": "string", "format": "uuid"}, "currentKeyId": map[string]any{"type": "string", "format": "uuid"},
			"newKeyId": map[string]any{"type": "string", "format": "uuid"}, "expectedAuthorityVersion": map[string]any{"type": "integer"},
			"expectedGeneration": map[string]any{"type": "integer"}, "proposedKeyFingerprint": map[string]any{"type": "string"},
			"method": map[string]any{"const": "POST"}, "registeredRoute": map[string]any{"const": "/agent/v1/device-key-rotation/complete"},
			"issuedAt": map[string]any{"type": "integer"}, "expiresAt": map[string]any{"type": "integer"}, "bodyDigest": map[string]any{"type": "string"},
		},
	)
	receipt := closedObject(
		[]string{"schemaVersion", "deviceId", "oldKeyId", "newKeyId", "generation", "authorityVersion", "committedAt", "publicState"},
		map[string]any{
			"schemaVersion": map[string]any{"const": 1}, "deviceId": map[string]any{"type": "string", "format": "uuid"},
			"oldKeyId": map[string]any{"type": "string", "format": "uuid"}, "newKeyId": map[string]any{"type": "string", "format": "uuid"},
			"generation": map[string]any{"type": "integer"}, "authorityVersion": map[string]any{"type": "integer"},
			"committedAt": map[string]any{"type": "integer"}, "publicState": map[string]any{"const": "active"},
		},
	)
	session := closedObject(
		[]string{"messageType", "protocolVersion", "authorizationScheme", "sessionToken", "issuedAt", "idleExpiresAt", "expiresAt"},
		map[string]any{
			"messageType": map[string]any{"const": "device-session"}, "protocolVersion": map[string]any{"const": 1},
			"authorizationScheme": map[string]any{"const": "Bearer"}, "sessionToken": map[string]any{"type": "string"},
			"issuedAt": map[string]any{"type": "integer"}, "idleExpiresAt": map[string]any{"type": "integer"}, "expiresAt": map[string]any{"type": "integer"},
		},
	)

	challengeOperation := paths["/agent/v1/device-key-rotation/challenges"].(map[string]any)["post"].(map[string]any)
	challengeOperation["parameters"] = []map[string]any{header("Authorization")}
	challengeOperation["requestBody"] = jsonBody(closedObject(
		[]string{"messageType", "protocolVersion", "proposedPublicKey"},
		map[string]any{"messageType": map[string]any{"const": "device-key-rotation-initiation"}, "protocolVersion": map[string]any{"const": 1}, "proposedPublicKey": map[string]any{"type": "string"}},
	))
	challengeOperation["responses"].(map[string]any)["200"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": closedObject(
		[]string{"messageType", "protocolVersion", "authorizeProof", "possessionProof"},
		map[string]any{"messageType": map[string]any{"const": "device-key-rotation-challenges"}, "protocolVersion": map[string]any{"const": 1}, "authorizeProof": proofChallenge, "possessionProof": proofChallenge},
	)}}

	completionOperation := paths["/agent/v1/device-key-rotation/complete"].(map[string]any)["post"].(map[string]any)
	completionOperation["parameters"] = []map[string]any{header("Authorization"), header("Idempotency-Key"), header("BrewMDM-Lifecycle-Operation-Id", "uuid")}
	completionOperation["requestBody"] = jsonBody(closedObject(
		[]string{"messageType", "protocolVersion", "authorizeProof", "possessionProof"},
		map[string]any{"messageType": map[string]any{"const": "device-key-rotation-completion"}, "protocolVersion": map[string]any{"const": 1}, "authorizeProof": proofSubmission, "possessionProof": proofSubmission},
	))
	baseProperties := map[string]any{"messageType": map[string]any{"const": "device-key-rotation-result"}, "protocolVersion": map[string]any{"const": 1}, "receipt": receipt}
	issuedProperties := make(map[string]any, len(baseProperties)+2)
	for key, value := range baseProperties {
		issuedProperties[key] = value
	}
	issuedProperties["credentialState"] = map[string]any{"const": "issued"}
	issuedProperties["session"] = session
	replayProperties := make(map[string]any, len(baseProperties)+1)
	for key, value := range baseProperties {
		replayProperties[key] = value
	}
	replayProperties["credentialState"] = map[string]any{"const": "not-reissued"}
	completionOperation["responses"].(map[string]any)["200"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{
		closedObject([]string{"messageType", "protocolVersion", "credentialState", "receipt", "session"}, issuedProperties),
		closedObject([]string{"messageType", "protocolVersion", "credentialState", "receipt"}, replayProperties),
	}}}}
}
