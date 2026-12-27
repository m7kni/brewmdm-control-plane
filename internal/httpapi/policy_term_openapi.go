package httpapi

import (
	"github.com/m7kni/brewmdm-protocol/go/licenceevidence"
	"github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

func upgradeSafetyIntentOpenAPI() map[string]any {
	text := map[string]any{"type": "string"}
	minute := map[string]any{"type": "integer", "minimum": 0}
	quiet := closedOpenAPIObject([]string{"startMinute", "endMinute", "timeZone"}, map[string]any{
		"startMinute": minute, "endMinute": minute, "timeZone": text,
	})
	packageRef := closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{
		"kind": map[string]any{"type": "string", "enum": []string{"formula", "cask"}}, "identity": text,
	})
	process := closedOpenAPIObject([]string{"kind", "value"}, map[string]any{
		"kind": map[string]any{"const": "bundle-identifier"}, "value": text,
	})
	rule := closedOpenAPIObject([]string{"package", "targetVersion", "blockingBehavior", "blockingProcesses", "deadlineOffsetSeconds"}, map[string]any{
		"package": packageRef, "targetVersion": text,
		"blockingBehavior":  map[string]any{"type": "string", "enum": []string{"defer", "notify-then-proceed", "proceed"}},
		"blockingProcesses": map[string]any{"type": "array", "items": process},
		"deadlineOffsetSeconds": map[string]any{"type": []string{"integer", "null"}, "minimum": 0,
			"maximum": upgradesafety.MaximumUpgradeDeadlineHorizonSeconds, "description": "Relative to the first eligible device read with a non-null offset. An assigned deadline never moves while the package remains required."},
	})
	return closedOpenAPIObject([]string{"quietHours", "packages"}, map[string]any{
		"quietHours": quiet, "packages": map[string]any{"type": "array", "items": rule, "description": "Only packages required by this policy. An empty set clears the rules."},
	})
}

func addPolicyTermOpenAPI(document map[string]any, config *PolicyTermRoutesConfig) {
	if config == nil {
		return
	}
	components := document["components"].(map[string]any)
	schemas := components["schemas"].(map[string]any)
	security := components["securitySchemes"].(map[string]any)
	security["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	paths := make(map[string]any)
	stringSchema := map[string]any{"type": "string"}
	stringArray := map[string]any{"type": "array", "items": stringSchema}
	packageRef := closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{"kind": map[string]any{"type": "string", "enum": []string{"formula", "cask"}}, "identity": stringSchema})
	section := closedOpenAPIObject([]string{"admission", "allowed", "required", "prohibited"}, map[string]any{"admission": map[string]any{"type": "string", "enum": []string{"open", "allowlist"}}, "allowed": stringArray, "required": stringArray, "prohibited": stringArray})
	schemas["PolicyTermsActivationV1"] = closedOpenAPIObject([]string{"expectedRevision", "formulae", "casks", "forbiddenLicences", "forbiddenPackages", "allowedTaps"}, map[string]any{
		"expectedRevision": map[string]any{"type": "integer", "minimum": 0}, "formulae": section, "casks": section,
		"forbiddenLicences": stringArray, "forbiddenPackages": map[string]any{"type": "array", "items": packageRef}, "allowedTaps": stringArray,
		"tapTrustTerms": map[string]any{
			"type": "array", "description": "Explicit policy remotes for allowed third-party taps, ordered by unique identity. Omission preserves still-admitted policy remotes. An explicit empty list clears them. This is not evidence of device trust.",
			"items": closedOpenAPIObject([]string{"identity", "remote"}, map[string]any{"identity": stringSchema, "remote": stringSchema}),
		},
		"categories": map[string]any{"$ref": "#/components/schemas/PackageTaxonomyPolicyTermsV1"},
	})
	schemas["PolicyUpgradeSafetyActivationV1"] = closedOpenAPIObject([]string{"expectedRevision", "upgradeSafety"}, map[string]any{
		"expectedRevision": map[string]any{"type": "integer", "minimum": 1},
		"upgradeSafety":    upgradeSafetyIntentOpenAPI(),
	})
	finding := closedOpenAPIObject([]string{"deviceId", "kind", "identity", "tap", "licenceExpression", "finding", "outcome", "observationId", "collectedAt", "changeObservationId"}, map[string]any{
		"deviceId": stringSchema, "kind": stringSchema, "identity": stringSchema, "tap": map[string]any{"type": []string{"string", "null"}}, "licenceExpression": map[string]any{"type": []string{"string", "null"}},
		"finding": map[string]any{"type": "string", "enum": []string{"forbidden-package", "forbidden-licence", "licence-coverage-gap", "tap-not-allowed"}}, "outcome": map[string]any{"type": "string", "enum": []string{"forbidden", "unknown"}},
		"observationId": stringSchema, "collectedAt": map[string]any{"type": "string", "format": "date-time"}, "changeObservationId": stringSchema,
	})
	candidateFinding := closedOpenAPIObject([]string{"package", "outcome", "reason"}, map[string]any{"package": packageRef, "outcome": map[string]any{"type": "string", "enum": []string{"forbidden", "unknown"}}, "reason": stringSchema})
	candidateResult := closedOpenAPIObject([]string{"blocked", "directViolations", "closureViolations", "coverageGaps"}, map[string]any{"blocked": map[string]any{"type": "boolean"}, "directViolations": map[string]any{"type": "array", "items": candidateFinding}, "closureViolations": map[string]any{"type": "array", "items": candidateFinding}, "coverageGaps": map[string]any{"type": "array", "items": candidateFinding}})
	candidateReport := closedOpenAPIObject([]string{"deviceId", "observationId", "collectedAt", "candidate", "closureComplete", "result"}, map[string]any{"deviceId": stringSchema, "observationId": stringSchema, "collectedAt": map[string]any{"type": "string", "format": "date-time"}, "candidate": packageRef, "closureComplete": map[string]any{"type": "boolean"}, "result": candidateResult})
	schemas["PolicyConformancePageV1"] = closedOpenAPIObject([]string{"items", "candidateEvidence", "assessedDeviceIds", "truncated"}, map[string]any{"items": map[string]any{"type": "array", "items": finding}, "candidateEvidence": map[string]any{"type": "array", "items": candidateReport}, "assessedDeviceIds": stringArray, "truncated": map[string]any{"type": "boolean"}})
	schemas["PolicyConformanceRemediationV1"] = closedOpenAPIObject([]string{"kind", "identity", "endpointIds"}, map[string]any{"kind": stringSchema, "identity": stringSchema, "endpointIds": stringArray})

	// The schema identifier names the wire contract. A generator must be able
	// to read the entire document without fetching another repository.
	evidencePackage := closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{
		"kind":     map[string]any{"type": "string", "enum": []licenceevidence.PackageKindV1{licenceevidence.PackageKindV1Formula, licenceevidence.PackageKindV1Cask}},
		"identity": map[string]any{"type": "string", "maxLength": licenceevidence.InstallCandidateLicenceV1PackageIdentityUTF8Bytes},
	})
	entry := closedOpenAPIObject([]string{"package", "direct", "closureDepth", "licenceExpression"}, map[string]any{
		"package": evidencePackage, "direct": map[string]any{"type": "boolean"},
		"closureDepth":      map[string]any{"type": "integer", "minimum": 0, "maximum": licenceevidence.InstallCandidateLicenceV1MaximumReportedClosureDepth},
		"licenceExpression": map[string]any{"type": []string{"string", "null"}, "minLength": 1, "x-maxUtf8Bytes": licenceevidence.InstallCandidateLicenceV1LicenceExpressionUTF8Bytes},
	})
	schemas["InstallCandidateLicenceEvidenceV1"] = closedOpenAPIObject([]string{"schemaId", "protocolVersion", "observationId", "collectedAt", "candidate", "closureComplete", "packages"}, map[string]any{
		"schemaId": map[string]any{"const": licenceevidence.SchemaIDV1}, "protocolVersion": map[string]any{"const": 1},
		"observationId": map[string]any{"type": "string", "format": "uuid"}, "collectedAt": map[string]any{"type": "string", "format": "date-time"},
		"candidate": evidencePackage, "closureComplete": map[string]any{"type": "boolean"},
		"packages": map[string]any{"type": "array", "minItems": 1, "maxItems": licenceevidence.InstallCandidateLicenceV1PackageEvidenceEntries, "items": entry,
			"description": "List each package once. Only the candidate is direct, at depth zero. Dependencies have positive depth."},
	})
	document["paths"].(map[string]any)["/api/v1/agent/install-candidate-licence-evidence"] = map[string]any{"post": map[string]any{
		"summary": "Ingest verbatim install-candidate licence evidence", "security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/InstallCandidateLicenceEvidenceV1"}}}},
		"responses":   map[string]any{"200": map[string]any{"description": "Evidence retained"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Conflict"}, "413": map[string]any{"description": "Payload Too Large"}, "503": map[string]any{"description": "Service Unavailable"}},
	}}
	activation := waveSixBrowserOperation("Author, sign, and activate additive policy terms or upgrade safety", map[string]any{"oneOf": []map[string]any{
		{"$ref": "#/components/schemas/PolicyTermsActivationV1"}, {"$ref": "#/components/schemas/PolicyUpgradeSafetyActivationV1"},
	}}, nil, "200")
	activation["description"] = "The upgrade-safety form requires recent proof on the same Owner or Admin browser session. It keeps all other policy terms unchanged. A refused tap remote answers 400: parameter gives its position in the list that was sent, such as tapTrustTerms.2.remote, and cause gives the reason."
	paths["/api/v1/policy/terms/activate"] = map[string]any{"post": activation}
	ceiling := closedOpenAPIObject([]string{"package", "maximumVersion"}, map[string]any{"package": packageRef, "maximumVersion": stringSchema})
	count := map[string]any{"type": "integer", "minimum": 0}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	schemas["PolicyVersionCeilingsActivationV1"] = closedOpenAPIObject([]string{"expectedRevision", "versionCeilings"}, map[string]any{"expectedRevision": count, "versionCeilings": map[string]any{"type": "array", "items": ceiling}})
	newestAvailable := closedOpenAPIObject([]string{"state", "version", "revisionOmitted", "hasIncomparableReports"}, map[string]any{
		"state":                  map[string]any{"type": "string", "enum": []string{"observed", "incomparable", "unavailable"}},
		"version":                map[string]any{"type": []string{"string", "null"}, "description": "Highest comparable report when observed, otherwise null"},
		"revisionOmitted":        map[string]any{"type": "boolean"},
		"hasIncomparableReports": map[string]any{"type": "boolean", "description": "At least one available-version report could not be ranked. Always true for incomparable and false for unavailable."},
	})
	newestAvailable["oneOf"] = []any{
		map[string]any{"properties": map[string]any{
			"state":   map[string]any{"const": "observed"},
			"version": stringSchema,
		}},
		map[string]any{"properties": map[string]any{
			"state":                  map[string]any{"const": "incomparable"},
			"version":                map[string]any{"type": "null"},
			"revisionOmitted":        map[string]any{"const": false},
			"hasIncomparableReports": map[string]any{"const": true},
		}},
		map[string]any{"properties": map[string]any{
			"state":                  map[string]any{"const": "unavailable"},
			"version":                map[string]any{"type": "null"},
			"revisionOmitted":        map[string]any{"const": false},
			"hasIncomparableReports": map[string]any{"const": false},
		}},
	}
	heldItem := closedOpenAPIObject([]string{"package", "maximumVersion", "scope", "devices", "installed", "newestAvailable"}, map[string]any{
		"package": packageRef, "maximumVersion": stringSchema,
		"scope": closedOpenAPIObject([]string{"kind", "id", "name", "policyRevision"}, map[string]any{"kind": map[string]any{"type": "string", "enum": []string{"fleet", "group", "device"}}, "id": nullableString, "name": nullableString, "policyRevision": count}),
		"devices": closedOpenAPIObject([]string{"covered", "advertisedSupport", "installed", "heldBack", "unproven", "aboveCeiling", "installAboveCeiling", "installUnproven"}, map[string]any{
			"covered": count, "advertisedSupport": map[string]any{"type": "integer", "minimum": 0, "description": "Devices with a live session advertising version-ceiling support, not verified enforcement"},
			"installed": count, "heldBack": count, "unproven": count, "aboveCeiling": count,
			"installAboveCeiling": map[string]any{"type": "integer", "minimum": 0, "description": "Devices with an uninstalled catalogue formula whose reported version is above the ceiling"},
			"installUnproven":     map[string]any{"type": "integer", "minimum": 0, "description": "Devices with an uninstalled catalogue formula whose version is absent or cannot be proved within the ceiling"},
		}),
		"installed":       map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"version", "relation", "devices"}, map[string]any{"version": stringSchema, "relation": map[string]any{"type": "string", "enum": []string{"within", "above", "incomparable"}}, "devices": count})},
		"newestAvailable": newestAvailable,
	})
	schemas["PolicyVersionCeilingsPageV1"] = closedOpenAPIObject([]string{"revision", "ceilings", "items", "truncated"}, map[string]any{"revision": count, "ceilings": map[string]any{"type": "array", "items": ceiling}, "items": map[string]any{"type": "array", "items": heldItem}, "truncated": map[string]any{"type": "boolean"}})
	paths["/api/v1/policy/version-ceilings"] = map[string]any{"get": waveSixBrowserOperation("List version ceilings with the installed spread and newest available version", nil, map[string]any{"$ref": "#/components/schemas/PolicyVersionCeilingsPageV1"}, "200")}
	paths["/api/v1/policy/version-ceilings/activate"] = map[string]any{"post": waveSixBrowserOperation("Replace the fleet version ceilings, sign and activate the policy", map[string]any{"$ref": "#/components/schemas/PolicyVersionCeilingsActivationV1"}, nil, "200")}
	paths["/api/v1/conformance"] = map[string]any{"get": waveSixBrowserOperation("List observation-backed licence and tap conformance findings", nil, map[string]any{"$ref": "#/components/schemas/PolicyConformancePageV1"}, "200")}
	paths["/api/v1/conformance/remediate"] = map[string]any{"post": waveSixBrowserOperation("Explicitly create an ordinary uninstall operation for an observed forbidden package", map[string]any{"$ref": "#/components/schemas/PolicyConformanceRemediationV1"}, nil, "201")}
	addBrowserSessionPaths(document, paths)
}
