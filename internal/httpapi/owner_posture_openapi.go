package httpapi

import (
	"maps"
	"slices"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// addPostureReadSchemas documents evidence and revisions shared by the report
// and device reads, even when only one route is mounted.
func addPostureReadSchemas(schemas map[string]any) {
	timestamp := map[string]any{"type": "string", "format": "date-time", "pattern": "Z$"}
	uuidString := map[string]any{"type": "string", "format": "uuid"}
	schemas["PostureEvidence"] = closedOpenAPIObject([]string{"source", "observedAt", "ageSeconds", "observed"}, map[string]any{
		"source":     map[string]any{"type": "string", "enum": []string{posture.SourceSecurityInfo, posture.SourceDDMStatus, posture.SourceOSObservation, posture.SourceAgentCheckIn, posture.SourceAgentPolicyApplication, posture.SourceAdvisoryFindings, posture.SourceHomebrewInventory, "mdm-device-information", "agent-device-facts", "agent-custom-attribute", posture.SourceInstalledApplications}},
		"observedAt": timestamp, "ageSeconds": map[string]any{"type": "integer", "minimum": 0},
		"expiresAt": map[string]any{"type": "string", "format": "date-time", "description": "Evidence freshness boundary, when time-bounded. Live-reference evidence is invalidated by changes to that reference instead."},
		"osVersion": map[string]any{"type": "string", "description": "The observed version compared by a configured os-current check, when readable."},
		"restrictedApp": closedOpenAPIObject([]string{"bundleId"}, map[string]any{
			"bundleId": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"},
		}),
		"observed": map[string]any{"oneOf": []any{map[string]any{"type": "boolean"}, map[string]any{"type": "null"}}, "description": "The reported value; null when the report could not be read as the fact's type. For agent-check-in, whether the agent's last activity (observedAt) is within the liveness bound; for agent-policy-application, whether the agent applied its effective Homebrew policy revision; for advisory-findings, whether no open critical finding is older than the administrator's grace period, null when the refresh could not check every package; for homebrew-inventory, whether the reported Homebrew version is no older than the minimum release, null when it names no exact release."},
	})
	schemas["PostureAppliedPolicy"] = closedOpenAPIObject([]string{"id", "name", "revision"}, map[string]any{"id": uuidString, "name": map[string]any{"type": "string"}, "revision": map[string]any{"type": "integer", "minimum": 1}})
}

func declarationFocusKeySchema() map[string]any {
	return map[string]any{"type": "string", "pattern": `^[0-9a-f]{64}$`, "description": "Equality marker for one device-reported declaration observation. Not a credential or lookup parameter."}
}

// addPostureOpenAPI documents the device posture reads and administrative exceptions.
func addPostureOpenAPI(document map[string]any, limits adminapi.PostureLimits) {
	// The embedded limits are validated at start-up, so a load failure here can
	// only leave the bounds out of the document, never invent them.
	if limits.FactMaxAge == 0 {
		limits, _ = adminapi.PostureLimitsV1()
	}
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	timestamp := map[string]any{"type": "string", "format": "date-time", "pattern": "Z$"}
	uuidString := map[string]any{"type": "string", "format": "uuid"}
	str := map[string]any{"type": "string"}
	identifier := map[string]any{"type": "string", "pattern": `^[a-z][a-z0-9-]{0,62}$`}
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []any{schema, map[string]any{"type": "null"}}}
	}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	array := func(items map[string]any) map[string]any { return map[string]any{"type": "array", "items": items} }
	states := []string{string(posture.StateCompliant), string(posture.StateNonCompliant), string(posture.StateStale), string(posture.StateUnknown), string(posture.StateEvaluationError)}
	ruleStates := []string{string(posture.RuleCompliant), string(posture.RuleNonCompliant), string(posture.RuleStale), string(posture.RuleUnknown), string(posture.RuleExcepted), string(posture.RuleNotApplicable), string(posture.RuleUnsupported), string(posture.RuleSwitchedOff), string(posture.RuleEvaluationError)}
	reasons := []string{
		string(posture.ReasonSatisfied), string(posture.ReasonValueMismatch), string(posture.ReasonGracePeriod), string(posture.ReasonFactStale), string(posture.ReasonFactMissing), string(posture.ReasonFactInvalid),
		string(posture.ReasonFactNotCollected), string(posture.ReasonSourceConflict), string(posture.ReasonExcepted), string(posture.ReasonDeviceOffline), string(posture.ReasonNeverSeen), string(posture.ReasonNotApplicable),
		string(posture.ReasonSwitchedOff), string(posture.ReasonReferenceMissing), string(posture.ReasonEvaluationFailed),
	}
	schemas["PostureRule"] = closedOpenAPIObject([]string{"id", "fact", "expect", "collected", "switchedOff"}, map[string]any{
		"name": str,
		"id":   identifier, "fact": identifier, "expect": map[string]any{"type": "string", "enum": []string{string(posture.ExpectTrue)}},
		"authoredOnly": map[string]any{"const": true, "description": "Available only in assigned check policies, not a platform default or switch."},
		"collected":    map[string]any{"type": "boolean", "description": "False when BrewMDM has no collector for this rule. Unsupported checks do not count towards the device verdict."},
		"switchedOff":  map[string]any{"type": "boolean", "description": "True when the rule is switched off across the whole policy: by an Owner, or because it ships switched off and no Owner or Admin has switched it on. Only homebrew-current ships off: it is judged against the minimum Homebrew release an Owner or Admin sets (compliance.minimumHomebrewVersion), and none ships set. A switched-off rule is not assessed on any device and never counts as compliant evidence."},
	})
	schemas["PosturePolicy"] = closedOpenAPIObject([]string{"id", "platform", "version", "rules"}, map[string]any{
		"id": identifier, "platform": str, "version": map[string]any{"type": "integer", "minimum": 1}, "rules": array(ref("PostureRule")),
	})
	addPostureReadSchemas(schemas)
	minimumOS := map[string]any{"type": "string", "maxLength": limits.CheckPolicyOSVersionMaxChars, "pattern": `^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$`, "description": "Inclusive minimum OS version for os-current. Omit both versions to use the catalogue and platform update delay."}
	maximumOS := maps.Clone(minimumOS)
	maximumOS["description"] = "Inclusive maximum OS version. Requires a minimum and cannot be below it."
	schemas["PostureExceptionReference"] = closedOpenAPIObject([]string{"id", "expiresAt", "scope", "groupId"}, map[string]any{
		"id": uuidString, "expiresAt": timestamp,
		"scope":   map[string]any{"type": "string", "enum": []string{posture.ScopeDevice, posture.ScopeCohort}, "description": "device: an exception granted on this device. cohort: an exception granted on a static device group, applied while the group's current revision is still the one pinned at grant, to a member of that revision (directly, or through the device channel's verified correlation to an active agent endpoint member that is correlated to no other channel)."},
		"groupId": map[string]any{"oneOf": []any{uuidString, map[string]any{"type": "null"}}, "description": "The cohort's device group; null for a device exception."},
	})
	schemas["PostureRuleResult"] = closedOpenAPIObject([]string{"ruleId", "fact", "expected", "state", "reason", "evidence", "exception", "sources"}, map[string]any{
		"sources": map[string]any{"type": "array", "items": map[string]any{"type": "integer", "minimum": 0}, "description": "Indexes into the response's checkPolicies: the check policies that require this rule for the device, each once. Empty with an empty appliedPolicies means the platform default requires the rule."},
		"ruleId":  identifier, "fact": identifier, "expected": map[string]any{"type": "string", "enum": []string{string(posture.ExpectTrue)}},
		"state":    map[string]any{"type": "string", "enum": ruleStates, "description": "excepted: an active administrative exception sets the rule aside; it never claims the control is in place, and evidence still shows what was observed. not-applicable: Apple's schema does not offer the rule's report for the device's enrolment (User Enrollment limits), so the rule says nothing about the device; it is neither a pass nor a gap. unsupported: BrewMDM does not collect the fact at all; the check is not assessed, unlike an unknown result for a supported rule. switched-off: the rule is switched off for the whole policy, by an Owner or because it ships off; it is not assessed and is never compliant evidence. evaluation-error: the device's inputs could not be read, so the rule was not evaluated; it is never a pass and no exception is applied."},
		"reason":   map[string]any{"type": "string", "enum": reasons},
		"evidence": array(ref("PostureEvidence")), "exception": nullable(ref("PostureExceptionReference")),
		"minimumOSVersion": minimumOS, "maximumOSVersion": maximumOS,
		"catalogueMinimumOSVersion": map[string]any{"type": "string", "description": "The additional minimum required by an overlapping catalogue-based os-current check, when available."},
		"graceEndsAt":               map[string]any{"type": "string", "format": "date-time", "pattern": "Z$", "description": "Deadline for fresh failing evidence still within its configured grace period. The rule stays unknown with reason grace-period until then."},
	})
	schemas["PostureVerdict"] = closedOpenAPIObject([]string{"state", "reason", "policyId", "policyVersion", "evaluatedAt", "lastSeenAt", "rules", "appliedPolicies"}, map[string]any{
		"appliedPolicies": map[string]any{"type": "array", "items": map[string]any{"type": "integer", "minimum": 0}, "description": "Indexes into the response's checkPolicies (name and revision once per response): the check policies this verdict was evaluated under. Empty means the platform's default checks. rules lists only the checks those policies require, each once."},
		"state":           map[string]any{"type": "string", "enum": states, "description": "A local posture read. It is not an access decision and nothing acts on it. Offline beyond offlineNonCompliantSeconds is non-compliant; otherwise any failed rule outside its configured grace period is non-compliant, then any rule that could not be evaluated is evaluation-error, then any stale rule is stale, then any unknown rule is unknown. evaluation-error is never compliant and never decisive: it says only that no verdict could be formed."},
		"reason":          map[string]any{"type": "string", "enum": reasons, "description": "The reason of the rule (or the device) that decided state. A compliant device with any excepted rule carries excepted, never satisfied: it is compliant only because an Owner or Admin set a rule aside. A compliant device with no excepted rule but any switched-off rule carries switched-off. A device with no assessed rule (every rule switched off, unsupported or not applicable) is unknown, with reason switched-off when any rule is switched off, otherwise fact-not-collected when any rule is unsupported, else not-applicable. reference-missing: the rule's fact is judged against a reference (OS currency: the latest catalogue release for the device's hardware less the update delay; homebrew-policy-conformance: an effective Homebrew policy; homebrew-current: the minimum Homebrew release an Owner or Admin sets) that is not available. evaluation-failed: the device's own inputs could not be read."},
		"policyId":        identifier, "policyVersion": map[string]any{"type": "integer", "minimum": 1}, "evaluatedAt": timestamp, "lastSeenAt": nullable(timestamp), "rules": array(ref("PostureRuleResult")),
	})
	remediationStatuses := []string{
		posture.RemediationStatusPending,
		posture.RemediationStatusRetrying,
		posture.RemediationStatusExhausted,
		posture.RemediationStatusAnswered,
		posture.RemediationStatusExpired,
	}
	remediationStatusSchema := map[string]any{
		"type":        "string",
		"enum":        remediationStatuses,
		"description": "Highest-priority open compliance-check remediation status on this Mac. Omitted when no remediation episode is open.",
	}
	scriptLimits, _ := adminapi.ManagedScriptLimitsV1()
	retryCapMax := scriptLimits.RetryCountMaximum
	schemas["PostureRemediationScript"] = closedOpenAPIObject([]string{"scriptId", "scriptRevision", "approvalAssignmentId", "retryCap"}, map[string]any{
		"scriptId":             uuidString,
		"scriptRevision":       map[string]any{"type": "integer", "minimum": 1, "description": "Pinned latest approved script revision."},
		"approvalAssignmentId": map[string]any{"type": "string", "format": "uuid", "description": "Exact live managed script assignment that approves scriptRevision."},
		"retryCap":             map[string]any{"type": "integer", "minimum": 0, "maximum": retryCapMax, "description": "Bounded retries after a definitively failed script run (0 runs once with no retry)."},
	})
	schemas["PostureRemediationSummary"] = closedOpenAPIObject([]string{"openEpisodes", "exhaustedEpisodes"}, map[string]any{
		"openEpisodes":      map[string]any{"type": "integer", "minimum": 0, "description": "Open failure remediation episodes for this policy revision within the reader's device scope."},
		"exhaustedEpisodes": map[string]any{"type": "integer", "minimum": 0, "description": "Open failure remediation episodes in scope whose latest attempt failed at the retry cap."},
	})
	schemas["PostureRemediationEpisode"] = closedOpenAPIObject([]string{"episodeId", "policyId", "policyName", "policyRevision", "scriptId", "scriptRevision", "attempts", "retryCap", "status", "startedAt", "lastAttemptAt"}, map[string]any{
		"episodeId":      uuidString,
		"policyId":       uuidString,
		"policyName":     str,
		"policyRevision": map[string]any{"type": "integer", "minimum": 1},
		"scriptId":       uuidString,
		"scriptRevision": map[string]any{"type": "integer", "minimum": 1},
		"attempts":       map[string]any{"type": "integer", "minimum": 1, "maximum": retryCapMax + 1, "description": "Attempts queued so far in this failure episode (at most retryCap + 1)."},
		"retryCap":       map[string]any{"type": "integer", "minimum": 0, "maximum": retryCapMax},
		"status":         map[string]any{"type": "string", "enum": remediationStatuses, "description": "Derived from the latest attempt and recorded script result against retryCap."},
		"startedAt":      timestamp,
		"lastAttemptAt":  timestamp,
		"lastOutcome":    str,
		"lastExitCode":   map[string]any{"type": "integer"},
	})
	schemas["PostureDevice"] = closedOpenAPIObject([]string{"enrolmentId", "deviceId", "platform", "modelFamily", "osVersion", "verdict"}, map[string]any{
		"enrolmentId": map[string]any{"oneOf": []any{uuidString, map[string]any{"const": ""}}, "description": "Empty for an agent-only device."}, "deviceId": map[string]any{"oneOf": []any{uuidString, map[string]any{"type": "null"}}, "description": "The active agent endpoint, either agent-only or joined to this enrolment by an unambiguous trusted correlation."},
		"deviceName": nullable(str), "logicalName": nullable(str), "modelName": nullable(str), "serialNumber": nullable(str),
		"platform": str, "modelFamily": nullable(str), "osVersion": nullable(str), "verdict": ref("PostureVerdict"),
		"remediationStatus": remediationStatusSchema,
	})
	// The fleet read's own forms: what the rest of its response already says is
	// left out of each device, to stay within the response bound.
	without := func(name string, change map[string]any, drop ...string) map[string]any {
		properties := maps.Clone(schemas[name].(map[string]any)["properties"].(map[string]any))
		for _, key := range drop {
			delete(properties, key)
		}
		maps.Copy(properties, change)
		return closedOpenAPIObject(slices.Sorted(maps.Keys(properties)), properties)
	}
	schemas["PostureFleetEvidence"] = without("PostureEvidence", map[string]any{
		"observedAt": map[string]any{"type": "string", "format": "date-time", "pattern": "Z$", "description": "In whole seconds. The evidence's age is the response's asOf less this, never below zero."},
	}, "ageSeconds", "expiresAt", "osVersion", "restrictedApp")
	schemas["PostureFleetRuleResult"] = without("PostureRuleResult", map[string]any{
		"ruleId":    map[string]any{"type": "string", "pattern": identifier["pattern"], "description": "The rule, in the response's policies under the verdict's policyId, which gives its fact and what it expects."},
		"evidence":  array(ref("PostureFleetEvidence")),
		"exception": map[string]any{"type": "integer", "minimum": 0, "description": "Index into the response's exceptions: the exception this rule honoured. Present only when state is excepted."},
	}, "fact", "expected", "sources", "minimumOSVersion", "maximumOSVersion", "catalogueMinimumOSVersion", "graceEndsAt")
	schemas["PostureFleetRuleResult"].(map[string]any)["required"] = []string{"ruleId", "state", "reason", "evidence"}
	schemas["PostureFleetVerdict"] = without("PostureVerdict", map[string]any{"rules": array(ref("PostureFleetRuleResult"))}, "policyVersion", "evaluatedAt")
	schemas["PostureFleetDevice"] = without("PostureDevice", map[string]any{"verdict": ref("PostureFleetVerdict"), "enrolmentId": uuidString})
	schemas["PostureFleetDevice"].(map[string]any)["required"] = []string{"enrolmentId", "deviceId", "platform", "modelFamily", "osVersion", "verdict"}
	counts := map[string]any{"type": "integer", "minimum": 0}
	schemas["PostureCounts"] = closedOpenAPIObject([]string{"compliant", "nonCompliant", "stale", "unknown", "evaluationError"}, map[string]any{"compliant": counts, "nonCompliant": counts, "stale": counts, "unknown": counts, "evaluationError": counts})
	bounds := map[string]any{
		"factMaxAgeSeconds":          map[string]any{"type": "integer", "minimum": int64(limits.FactMaxAgeMinimum / time.Second), "maximum": int64(limits.FactMaxAgeMaximum / time.Second), "description": "How old a report may be before its rule is stale: the compliance.evidenceMaximumAgeSeconds runtime setting as applied to this response."},
		"offlineNonCompliantSeconds": map[string]any{"type": "integer", "minimum": int64(limits.OfflineNonCompliantMinimum / time.Second), "maximum": int64(limits.OfflineNonCompliantMaximum / time.Second), "description": "How long a device may go unseen before it is non-compliant: the compliance.offlineDeadlineSeconds runtime setting as applied to this response. Never below factMaxAgeSeconds."},
		"exceptionMaximumSeconds":    map[string]any{"const": int64(limits.ExceptionMaximum / time.Second)},
	}
	withBounds := func(properties map[string]any) map[string]any {
		for key, value := range bounds {
			properties[key] = value
		}
		return properties
	}
	schemas["PostureIOSUpdateDelay"] = closedOpenAPIObject([]string{"delayDays", "changedBy", "changedAt", "maximumDays"}, map[string]any{
		"delayDays":   map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 0, "maximum": limits.IOSUpdateDelayMaximumDays}, map[string]any{"type": "null"}}, "description": "Whole days a release must have been posted before an iOS or iPadOS device is expected to run it. Null while no delay is set: iOS os-current then has no reference and is unknown (reference-missing); no delay is assumed."},
		"changedBy":   map[string]any{"oneOf": []any{uuidString, map[string]any{"type": "null"}}, "description": "The Owner or Admin who last set the delay; null until one does."},
		"changedAt":   nullable(timestamp),
		"maximumDays": map[string]any{"const": limits.IOSUpdateDelayMaximumDays, "description": "The limits file bound on delayDays."},
	})
	schemas["PostureMacOSUpdateDelay"] = closedOpenAPIObject([]string{"delayDays", "changedBy", "changedAt", "maximumDays"}, map[string]any{
		"delayDays":   map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 0, "maximum": limits.MacOSUpdateDelayMaximumDays}, map[string]any{"type": "null"}}, "description": "Whole days a release must have been posted before a Mac is expected to run it. Null while no delay is set: macOS os-current then has no reference and is unknown (reference-missing); no delay is assumed."},
		"changedBy":   map[string]any{"oneOf": []any{uuidString, map[string]any{"type": "null"}}, "description": "The Owner or Admin who last set the delay; null until one does."},
		"changedAt":   nullable(timestamp),
		"maximumDays": map[string]any{"const": limits.MacOSUpdateDelayMaximumDays, "description": "The limits file bound on delayDays."},
	})
	schemas["PostureCohortException"] = closedOpenAPIObject([]string{"id", "groupId", "groupName", "groupRevision", "groupChanged", "policyId", "ruleId", "grantedBy", "grantedAt", "expiresAt", "revokedBy", "revokedAt", "state"}, map[string]any{
		"id": uuidString, "groupId": uuidString, "groupName": map[string]any{"type": "string", "description": "The pinned revision's immutable name snapshot, retained after group deletion."},
		"groupRevision": map[string]any{"type": "integer", "minimum": 1, "description": "The group revision current at grant; the exception covers only that revision's members."},
		"groupChanged":  map[string]any{"type": "boolean", "description": "True once the group has a later revision or a dynamic rule. The exception then applies to no device; an Owner or Admin re-grants it to continue."},
		"policyId":      identifier, "ruleId": identifier, "grantedBy": uuidString, "grantedAt": timestamp, "expiresAt": timestamp,
		"revokedBy": map[string]any{"oneOf": []any{uuidString, map[string]any{"type": "null"}}}, "revokedAt": nullable(timestamp),
		"state": map[string]any{"type": "string", "enum": []string{"active", "expired", "revoked"}},
	})
	addFleetHistoryOpenAPI(schemas)
	schemas["PostureFleet"] = closedOpenAPIObject([]string{"schemaVersion", "asOf", "complete", "nextCursor", "counts", "policies", "checkPolicies", "iosUpdateDelay", "macosUpdateDelay", "devices", "exceptions", "cohortExceptions", "factMaxAgeSeconds", "offlineNonCompliantSeconds", "exceptionMaximumSeconds"}, withBounds(map[string]any{
		"cohortExceptions": map[string]any{"type": "array", "items": ref("PostureCohortException"), "description": "Every cohort exception ever granted, newest first, bounded by the posture limits' exception history."},
		"dailyHistory":     map[string]any{"$ref": "#/components/schemas/FleetTrendHistoryV1", "description": "Daily UTC posture verdict counts. Omitted when history is unavailable."},
		"iosUpdateDelay":   ref("PostureIOSUpdateDelay"),
		"macosUpdateDelay": ref("PostureMacOSUpdateDelay"),
		"schemaVersion":    map[string]any{"const": 1}, "asOf": timestamp,
		"complete":   map[string]any{"type": "boolean", "description": "True on the last page, when nextCursor is null."},
		"nextCursor": nullable(map[string]any{"type": "string", "format": "uuid", "description": "The last enrolment listed. Send it as cursor to read the next page; null when no device is left."}),
		"counts":     map[string]any{"oneOf": []any{ref("PostureCounts"), map[string]any{"type": "null"}}, "description": "Every matching device by verdict, on this page or not. Only the first page counts; it is null on a page read with a cursor."}, "policies": array(ref("PosturePolicy")), "devices": array(ref("PostureFleetDevice")),
		"exceptions":    map[string]any{"type": "array", "items": ref("PostureExceptionReference"), "description": "The exceptions the listed devices' rules honoured, each once; a rule result's exception is an index into it."},
		"checkPolicies": map[string]any{"type": "array", "items": ref("PostureAppliedPolicy"), "description": "The check policies (name and revision) the listed devices were evaluated under, each once; a verdict's appliedPolicies are indexes into it."},
	}))
	schemas["PostureException"] = closedOpenAPIObject([]string{"id", "policyId", "ruleId", "grantedBy", "grantedAt", "expiresAt", "revokedBy", "revokedAt", "state"}, map[string]any{
		"id": uuidString, "policyId": identifier, "ruleId": identifier, "grantedBy": uuidString, "grantedAt": timestamp, "expiresAt": timestamp,
		"revokedBy": map[string]any{"oneOf": []any{uuidString, map[string]any{"type": "null"}}}, "revokedAt": nullable(timestamp),
		"state": map[string]any{"type": "string", "enum": []string{"active", "expired", "revoked"}},
	})
	installed := string(protocol.CommandLineToolsStateV4Installed)
	commandLineTools := closedOpenAPIObject([]string{"state", "version", "collectedAt"}, map[string]any{
		"state": map[string]any{"type": "string", "enum": []string{installed, string(protocol.CommandLineToolsStateV4NotInstalled)}},
		"version": nullable(map[string]any{"type": "string", "pattern": `^[0-9]+(?:\.[0-9]+)*(?![\s\S])`, "maxLength": protocol.DeviceFactsV4CommandLineToolsVersionUtf8Bytes,
			"description": "Reported Apple package receipt version, not a version requirement or currency assessment."}),
		"collectedAt": timestamp,
	})
	commandLineTools["if"] = map[string]any{"properties": map[string]any{"state": map[string]any{"const": string(protocol.CommandLineToolsStateV4NotInstalled)}}}
	commandLineTools["then"] = map[string]any{"properties": map[string]any{"version": map[string]any{"type": "null"}}}
	commandLineTools["description"] = "Report-only inventory from this Mac's current agent device-facts v4 head, within factMaxAgeSeconds of asOf. Not installed requires an explicit report. Stale, missing and inconclusive observations are omitted. This does not participate in the verdict."
	schemas["PostureDeviceView"] = closedOpenAPIObject([]string{"schemaVersion", "asOf", "device", "policy", "exceptions", "checkPolicies", "factMaxAgeSeconds", "offlineNonCompliantSeconds", "exceptionMaximumSeconds"}, withBounds(map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "asOf": timestamp, "device": ref("PostureDevice"), "policy": ref("PosturePolicy"),
		"checkPolicies":    map[string]any{"type": "array", "items": ref("PostureAppliedPolicy"), "description": "The check policies the device was evaluated under; its appliedPolicies and every rule's sources are indexes into it."},
		"exceptions":       map[string]any{"type": "array", "items": ref("PostureException"), "description": "Every exception granted on this device under its policy, newest first, bounded by the posture limits."},
		"commandLineTools": commandLineTools,
		"remediations":     map[string]any{"type": "array", "items": ref("PostureRemediationEpisode"), "description": "Open compliance-check script remediation episodes on this Mac. Omitted when none are open."},
		"invalidDeclaration": closedOpenAPIObject([]string{"class", "identifier", "observedAt", "focusKey"}, map[string]any{
			"class":      map[string]any{"type": "string", "enum": []string{"activation", "configuration", "asset", "management"}},
			"identifier": map[string]any{"type": "string", "minLength": 1, "maxLength": statusfacts.DeclarationEvidenceIdentifierChars},
			"observedAt": timestamp,
			"focusKey":   declarationFocusKeySchema(),
		}),
	}))
	schemas["PostureGrantRequest"] = closedOpenAPIObject([]string{"ruleId", "expiresAt"}, map[string]any{
		"ruleId":    identifier,
		"expiresAt": map[string]any{"type": "string", "pattern": `^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$`, "description": "UTC, whole seconds. Must be in the future and at most exceptionMaximumSeconds from now."},
	})
	schemas["PostureCohortPreview"] = closedOpenAPIObject([]string{"schemaVersion", "groupId", "groupRevision", "memberCount"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "groupId": uuidString,
		"groupRevision": map[string]any{"type": "integer", "minimum": 1},
		"memberCount":   map[string]any{"type": "integer", "minimum": 0, "description": "Distinct MDM enrolments covered by the cohort membership relation, deduplicating direct and verified-agent membership; not a raw group row count."},
	})
	schemas["PostureCohortGrantRequest"] = closedOpenAPIObject([]string{"groupId", "groupRevision", "policyId", "ruleId", "expiresAt"}, map[string]any{
		"groupId": uuidString, "groupRevision": map[string]any{"type": "integer", "minimum": 1, "description": "Expected revision from the preview, compared under the group lock; a mismatch is a closed 409."}, "policyId": identifier, "ruleId": identifier,
		"expiresAt": map[string]any{"type": "string", "pattern": `^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$`, "description": "UTC, whole seconds. Must be in the future and at most exceptionMaximumSeconds from now."},
	})
	schemas["PostureCohortExceptionResponse"] = closedOpenAPIObject([]string{"schemaVersion", "exception"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "exception": ref("PostureCohortException")})
	schemas["PostureRevokeRequest"] = closedOpenAPIObject(nil, map[string]any{})
	delete(schemas["PostureRevokeRequest"].(map[string]any), "required")
	schemas["PostureExceptionResponse"] = closedOpenAPIObject([]string{"schemaVersion", "exception"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "exception": ref("PostureException")})
	schemas["PostureRuleSwitchRequest"] = closedOpenAPIObject([]string{"switchedOff"}, map[string]any{"switchedOff": map[string]any{"type": "boolean", "description": "true switches the rule off for every device the policy covers; false switches it back on."}})
	schemas["PostureRuleSwitch"] = closedOpenAPIObject([]string{"policyId", "ruleId", "switchedOff", "changedBy", "changedAt"}, map[string]any{
		"policyId": identifier, "ruleId": identifier, "switchedOff": map[string]any{"type": "boolean"}, "changedBy": uuidString, "changedAt": timestamp,
	})
	schemas["PostureIOSUpdateDelayRequest"] = closedOpenAPIObject([]string{"delayDays"}, map[string]any{"delayDays": map[string]any{"type": "integer", "minimum": 0, "maximum": limits.IOSUpdateDelayMaximumDays, "description": "Whole days, 0 through maximumDays."}})
	schemas["PostureIOSUpdateDelayResponse"] = closedOpenAPIObject([]string{"schemaVersion", "iosUpdateDelay"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "iosUpdateDelay": ref("PostureIOSUpdateDelay")})
	schemas["PostureMacOSUpdateDelayRequest"] = closedOpenAPIObject([]string{"delayDays"}, map[string]any{"delayDays": map[string]any{"type": "integer", "minimum": 0, "maximum": limits.MacOSUpdateDelayMaximumDays, "description": "Whole days, 0 through maximumDays."}})
	schemas["PostureMacOSUpdateDelayResponse"] = closedOpenAPIObject([]string{"schemaVersion", "macosUpdateDelay"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "macosUpdateDelay": ref("PostureMacOSUpdateDelay")})
	schemas["PostureRuleSwitchResponse"] = closedOpenAPIObject([]string{"schemaVersion", "switch"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "switch": ref("PostureRuleSwitch")})

	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": str, "description": "Must match the paired CSRF cookie; required on GET too."}
	fetchSite := map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}
	fetchMode := map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}
	origin := map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Exact configured canonical HTTPS console origin."}
	contentType := map[string]any{"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"}}
	enrolmentPath := map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": uuidString}
	exceptionPath := map[string]any{"name": "exceptionId", "in": "path", "required": true, "schema": uuidString}
	policyPath := map[string]any{"name": "policyId", "in": "path", "required": true, "schema": identifier}
	rulePath := map[string]any{"name": "ruleId", "in": "path", "required": true, "schema": identifier}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	operation := func(summary, description string, parameters []map[string]any, request, response string, extra map[string]string) map[string]any {
		op := map[string]any{"summary": summary, "description": description + " No response is cached.", "security": security, "parameters": parameters,
			"responses": map[string]any{"200": map[string]any{"description": "OK", "content": map[string]any{"application/json": map[string]any{"schema": ref(response)}}, "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}}}}
		if request != "" {
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref(request)}}}
		}
		codes := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"}
		for status, code := range extra {
			codes[status] = code
		}
		addOpenAPIErrorSchemas(op, codes)
		return op
	}
	read := []map[string]any{csrf, fetchSite, fetchMode}
	write := func(extra ...map[string]any) []map[string]any {
		return append(append([]map[string]any{}, extra...), csrf, origin, fetchSite, fetchMode, contentType)
	}
	paths[postureDevicesPath] = map[string]any{
		"get": operation("Read the posture of every MDM device", "Lists devices in enrolment id order, one page at a time; follow nextCursor to the end. The first page counts all matching devices. Without filters it also carries the daily history. Repeat deviceId and enrolmentId to select their union, up to fleetDevices IDs in total. Keep the same filters when following a cursor. A page whose body would pass the response limit lists fewer devices than limit. Evaluates every enabled device-channel enrolment whose platform (macOS, or iOS for iPhone and iPad) has a posture policy against that policy, from typed SecurityInfo inventory and declarative status facts, at one database time. Each device carries what the rest of the response does not: a verdict's evaluation time is asOf and its policy version, and each rule's fact and expectation, are in policies. The device read carries all of it, with the check policies that require each rule. Read-only; requires fleet.read. No body, Content-Type or Idempotency-Key.", append(append([]map[string]any{}, read...),
			map[string]any{"name": "deviceId", "in": "query", "required": false, "schema": map[string]any{"type": "array", "items": uuidString, "maxItems": limits.FleetDevices}, "description": "Active agent endpoints with verified, unambiguous enrolment links."},
			map[string]any{"name": "enrolmentId", "in": "query", "required": false, "schema": map[string]any{"type": "array", "items": uuidString, "maxItems": limits.FleetDevices}, "description": "Device enrolments to include."},
			map[string]any{"name": "cursor", "in": "query", "required": false, "schema": uuidString, "description": "The nextCursor of the page before. Omit it for the first page."},
			map[string]any{"name": "limit", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": limits.FleetDevices, "default": limits.FleetDevices}, "description": "Devices on a page at most."}), "", "PostureFleet", nil),
	}
	paths[postureDevicePath] = map[string]any{
		"get": operation("Read one device's posture and exceptions", "Evaluates one device enrolment or active agent endpoint and lists any enrolment exception history. An agent with a trusted correlation receives the enrolment verdict. Read-only; requires fleet.read. A device with no posture policy is a 404.", append([]map[string]any{enrolmentPath}, read...), "", "PostureDeviceView", map[string]string{"404": "not-found"}),
	}
	paths[postureExceptionsPath] = map[string]any{
		"post": operation("Grant a posture exception", "Sets one rule aside on one device until expiresAt. Requires a fresh native Owner or Admin session holding identity.manage. Audited as posture.exception.granted with no free text and no fact value. A rule that already has an active exception is a 409; an Idempotency-Key is refused. Nothing is sent to the device.", write(enrolmentPath), "PostureGrantRequest", "PostureExceptionResponse", map[string]string{"404": "not-found", "409": "invalid-state"}),
	}
	paths[postureRevokePath] = map[string]any{
		"post": operation("Revoke a posture exception", "Ends an active exception early. Requires a fresh native Owner or Admin session holding identity.manage. Audited as posture.exception.revoked. Revocation is one-way: an expired or already revoked exception is a 409; an Idempotency-Key is refused.", write(enrolmentPath, exceptionPath), "PostureRevokeRequest", "PostureExceptionResponse", map[string]string{"404": "not-found", "409": "invalid-state"}),
	}
	paths[postureCohortPreviewPath] = map[string]any{
		"get": operation("Preview cohort exception coverage", "Reads the static group's current revision and the distinct MDM enrolments covered by the same membership relation as cohort exceptions, in one snapshot. Requires fleet.read. No body, query, Content-Type or Idempotency-Key. Grant must carry this groupRevision; a concurrent revision change is refused with 409.", append([]map[string]any{{"name": "groupId", "in": "path", "required": true, "schema": uuidString}}, read...), "", "PostureCohortPreview", map[string]string{"404": "not-found", "409": "invalid-state"}),
	}
	paths[postureCohortExceptionsPath] = map[string]any{
		"post": operation("Grant a cohort posture exception", "Sets one rule of one policy aside, until expiresAt, for every device that is a member of one static device group's current revision, which the grant pins: directly, or through its device channel's verified correlation to an active agent endpoint member that is correlated to no other channel. The exception stops applying once the group has a later revision or a dynamic rule. A dynamic group, one with no revision, or a groupRevision that no longer matches under the group lock is a closed 409. Requires a fresh native Owner or Admin session holding identity.manage. Audited as posture.exception.granted with scope cohort and the group as subject, with no free text and no fact value. A rule that already has an active exception for the group under the policy is a 409; an unknown group is a 404; an Idempotency-Key is refused. Nothing is sent to any device.", write(), "PostureCohortGrantRequest", "PostureCohortExceptionResponse", map[string]string{"404": "not-found", "409": "invalid-state"}),
	}
	paths[postureCohortRevokePath] = map[string]any{
		"post": operation("Revoke a cohort posture exception", "Ends an active cohort exception early. Requires a fresh native Owner or Admin session holding identity.manage. Audited as posture.exception.revoked with scope cohort. Revocation is one-way: an expired or already revoked exception is a 409; an Idempotency-Key is refused.", write(exceptionPath), "PostureRevokeRequest", "PostureCohortExceptionResponse", map[string]string{"404": "not-found", "409": "invalid-state"}),
	}
	paths[postureIOSDelayPath] = map[string]any{
		"post": operation("Set the iOS and iPadOS update delay", "Sets the number of whole days (0 through maximumDays, a limits file bound) a release must have been posted before iOS and iPadOS devices are expected to run it; the iOS os-current posture rule is judged against the newest catalogue release for the device's hardware posted at least that long ago. Requires a fresh fleet-wide session holding operations.create. Audited as posture.ios-update-delay.set with no delay value. Setting the value already held is a 409; an out-of-range value is a 400; an Idempotency-Key is refused. Nothing is sent to any device. The current value is read with the fleet posture read.", write(), "PostureIOSUpdateDelayRequest", "PostureIOSUpdateDelayResponse", map[string]string{"409": "invalid-state"}),
	}
	paths[postureMacOSDelayPath] = map[string]any{
		"post": operation("Set the macOS update delay", "Sets the number of whole days (0 through maximumDays, a limits file bound) a release must have been posted before Macs are expected to run it; the macOS os-current posture rule is judged against the newest catalogue release for the Mac's software-update device identifier posted at least that long ago. Deferrals set on the device by a profile or declaration are not read. Requires a fresh fleet-wide session holding operations.create. Audited as posture.macos-update-delay.set with no delay value. Setting the value already held is a 409; an out-of-range value is a 400; an Idempotency-Key is refused. Nothing is sent to any device. The current value is read with the fleet posture read.", write(), "PostureMacOSUpdateDelayRequest", "PostureMacOSUpdateDelayResponse", map[string]string{"409": "invalid-state"}),
	}
	paths[postureSwitchPath] = map[string]any{
		"post": operation("Switch a posture rule off or on", "Switches one rule off (or back on) across the whole policy: every device the policy covers shows the rule as switched off, and it never counts as compliant evidence. Requires a fresh native Owner or Admin session holding identity.manage. Audited as posture.rule.switched-off or posture.rule.switched-on with only the policy and rule. A rule that ships off (homebrew-current) is off until switched on here. Switching a rule to the position it already holds is a 409; an Idempotency-Key is refused. An unknown policy or rule is a 404. Nothing is sent to any device.", write(policyPath, rulePath), "PostureRuleSwitchRequest", "PostureRuleSwitchResponse", map[string]string{"404": "not-found", "409": "invalid-state"}),
	}
	checkIdentifier := identifier
	checkPolicyPath := map[string]any{"name": "policyId", "in": "path", "required": true, "schema": uuidString}
	platformEnum := map[string]any{"type": "string", "enum": []string{"macos", "ios"}}
	revisionNumber := map[string]any{"type": "integer", "minimum": 1}
	checkIDs := map[string]any{"type": "array", "items": checkIdentifier, "maxItems": limits.CheckPolicyChecks, "description": "Built-in checks only. At least one built-in check or a customCheck is required.", "uniqueItems": true}
	groupIDs := map[string]any{"type": "array", "items": uuidString, "maxItems": limits.CheckPolicyGroups, "uniqueItems": true}
	bundleIDs := map[string]any{"type": "array", "items": map[string]any{"type": "string", "pattern": `^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$`, "maxLength": limits.CheckPolicyBundleIDMaxChars}, "minItems": 1, "maxItems": limits.CheckPolicyRestrictedBundleIDs, "uniqueItems": true, "description": "Exact bundle identifiers. Required only with the iOS and iPadOS restricted-apps check. Uses acknowledged inventory; a fresh match fails immediately, and missing, stale or incomplete evidence cannot prove absence."}
	checkName := map[string]any{"type": "string", "minLength": 1, "maxLength": limits.CheckPolicyNameMaxChars}
	schemas["PostureInventoryPredicate"] = closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
		"fact": map[string]any{"type": "string", "description": "storage_free_gb, storage_capacity_gb, or custom_attribute.<published definition UUID>"}, "op": str, "value": str,
	})
	schemas["PostureInventoryCheckInput"] = closedOpenAPIObject([]string{"name", "predicate"}, map[string]any{"name": checkName, "predicate": ref("PostureInventoryPredicate")})
	schemas["PostureInventoryCheck"] = closedOpenAPIObject([]string{"id", "name", "predicate"}, map[string]any{"id": checkIdentifier, "name": checkName, "predicate": ref("PostureInventoryPredicate")})
	graceDays := map[string]any{"type": "integer", "minimum": 0, "maximum": limits.CheckPolicyGraceMaximumDays, "default": 0, "description": "Whole days from first failing evidence. Zero means immediate evaluation. Where policies overlap, the shortest grace for each shared check wins."}
	notifyDuringGrace := map[string]any{"type": "boolean", "default": false, "description": "With positive macOS grace, opt in to a display-only notice on the first accepted failure for an eligible assigned Mac. This is not a verified person-only channel."}
	schemas["PostureCheckEntry"] = closedOpenAPIObject([]string{"id", "fact", "collected"}, map[string]any{"id": checkIdentifier, "fact": checkIdentifier, "collected": map[string]any{"type": "boolean"}})
	schemas["PostureCheckPlatform"] = closedOpenAPIObject([]string{"platform", "checks"}, map[string]any{"platform": platformEnum, "checks": array(ref("PostureCheckEntry"))})
	schemas["PostureCheckPolicyGroup"] = closedOpenAPIObject([]string{"id", "memberCount"}, map[string]any{"id": uuidString, "memberCount": nullable(map[string]any{"type": "integer", "minimum": 0})})
	checkPolicyFields := map[string]any{
		"id": uuidString, "name": str, "platform": platformEnum, "revision": revisionNumber, "ruleIds": array(checkIdentifier),
		"groups": array(ref("PostureCheckPolicyGroup")), "retired": map[string]any{"type": "boolean"}, "createdAt": timestamp, "updatedAt": timestamp, "graceDays": graceDays, "notifyUserDuringGrace": notifyDuringGrace,
		"minimumOSVersion": minimumOS, "maximumOSVersion": maximumOS, "customCheck": ref("PostureInventoryCheck"), "restrictedBundleIds": bundleIDs,
		"remediationScript": ref("PostureRemediationScript"), "remediationSummary": ref("PostureRemediationSummary"),
	}
	checkPolicyRequired := []string{"id", "name", "platform", "revision", "ruleIds", "groups", "retired", "createdAt", "updatedAt", "graceDays", "notifyUserDuringGrace"}
	schemas["PostureCheckPolicy"] = closedOpenAPIObject(checkPolicyRequired, checkPolicyFields)
	schemas["PostureCheckPolicyRevision"] = closedOpenAPIObject([]string{"revision", "name", "ruleIds", "groupIds", "platformPolicyVersion", "retired", "changedBy", "changedAt", "graceDays", "notifyUserDuringGrace"}, map[string]any{
		"revision": revisionNumber, "name": str, "ruleIds": array(checkIdentifier), "groupIds": array(uuidString), "platformPolicyVersion": revisionNumber,
		"retired": map[string]any{"type": "boolean"}, "changedBy": uuidString, "changedAt": timestamp, "graceDays": graceDays, "notifyUserDuringGrace": notifyDuringGrace,
		"minimumOSVersion": minimumOS, "maximumOSVersion": maximumOS, "customCheck": ref("PostureInventoryCheck"), "restrictedBundleIds": bundleIDs,
		"remediationScript": ref("PostureRemediationScript"),
	})
	detailFields := map[string]any{"history": array(ref("PostureCheckPolicyRevision"))}
	for key, value := range checkPolicyFields {
		detailFields[key] = value
	}
	schemas["PostureCheckPolicyDetail"] = closedOpenAPIObject(append(append([]string{}, checkPolicyRequired...), "history"), detailFields)
	schemas["PostureCheckPolicyLimits"] = closedOpenAPIObject([]string{"nameMaxChars", "maxChecks", "maxGroups", "maxPolicies", "osVersionMaxChars", "maxGraceDays", "maxRestrictedBundleIds", "bundleIdMaxChars"}, map[string]any{
		"maxRestrictedBundleIds": map[string]any{"const": limits.CheckPolicyRestrictedBundleIDs},
		"bundleIdMaxChars":       map[string]any{"const": limits.CheckPolicyBundleIDMaxChars},
		"maxGraceDays":           map[string]any{"const": limits.CheckPolicyGraceMaximumDays},
		"osVersionMaxChars":      map[string]any{"const": limits.CheckPolicyOSVersionMaxChars},
		"nameMaxChars":           map[string]any{"const": limits.CheckPolicyNameMaxChars}, "maxChecks": map[string]any{"const": limits.CheckPolicyChecks},
		"maxGroups": map[string]any{"const": limits.CheckPolicyGroups}, "maxPolicies": map[string]any{"const": limits.CheckPolicies, "description": "Live check policies at most; a creation past it is a 409."},
	})
	schemas["PostureCheckPolicyList"] = closedOpenAPIObject([]string{"schemaVersion", "platforms", "policies", "limits"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "platforms": array(ref("PostureCheckPlatform")), "policies": array(ref("PostureCheckPolicy")), "limits": ref("PostureCheckPolicyLimits")})
	schemas["PostureCheckPolicyDetailResponse"] = closedOpenAPIObject([]string{"schemaVersion", "policy"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "policy": ref("PostureCheckPolicyDetail")})
	schemas["PostureCheckPolicyResponse"] = closedOpenAPIObject([]string{"schemaVersion", "policy"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "policy": ref("PostureCheckPolicy")})
	schemas["PostureCheckPolicyCreateRequest"] = closedOpenAPIObject([]string{"name", "platform", "ruleIds", "groupIds"}, map[string]any{"name": checkName, "platform": platformEnum, "ruleIds": checkIDs, "groupIds": groupIDs, "minimumOSVersion": minimumOS, "maximumOSVersion": maximumOS, "graceDays": graceDays, "notifyUserDuringGrace": notifyDuringGrace, "customCheck": ref("PostureInventoryCheckInput"), "restrictedBundleIds": bundleIDs, "remediationScript": ref("PostureRemediationScript")})
	schemas["PostureCheckPolicyReviseRequest"] = closedOpenAPIObject([]string{"expectedRevision", "name", "ruleIds", "groupIds"}, map[string]any{"expectedRevision": revisionNumber, "name": checkName, "ruleIds": checkIDs, "groupIds": groupIDs, "minimumOSVersion": minimumOS, "maximumOSVersion": maximumOS, "graceDays": graceDays, "notifyUserDuringGrace": notifyDuringGrace, "customCheck": ref("PostureInventoryCheckInput"), "restrictedBundleIds": bundleIDs, "remediationScript": ref("PostureRemediationScript")})
	schemas["PostureCheckPolicyRetireRequest"] = closedOpenAPIObject([]string{"expectedRevision"}, map[string]any{"expectedRevision": revisionNumber})
	paths[postureCheckPoliciesPath] = map[string]any{
		"get":  operation("List compliance check policies", "Lists every check policy (live first) with its platform, current revision, required checks and assigned static groups, and the existing checks each platform offers. A device in no assigned group keeps the platform's default checks; a device in several is held to the union of their checks, each once. Read-only; requires fleet.read and group read. No body, query, Content-Type or Idempotency-Key.", read, "", "PostureCheckPolicyList", nil),
		"post": operation("Create a compliance check policy", "Names a policy for one platform, picks built-in checks of that platform, lists the bundle identifiers for the restricted-apps check and optionally adds one named inventory predicate, then assigns the policy to static groups (possibly none yet). Leave ruleIds empty for a custom-only policy. The custom check runs only on devices assigned to the policy; it never runs code on a device. Optional OS version bounds require the os-current check. Overlapping versions are enforced together. Records revision 1. A dynamic group is a 409; reaching the live policy limit (limits.maxPolicies) is a 409; an unknown group is a 404; a name already used by a live policy of the platform is a 409; an unknown or other-platform check is a 400. Requires a fresh native Owner or Admin session holding identity.manage. An Idempotency-Key is refused. Nothing is sent to any device.", write(), "PostureCheckPolicyCreateRequest", "PostureCheckPolicyResponse", map[string]string{"404": "not-found", "409": "invalid-state"}),
	}
	paths[postureCheckPolicyPath] = map[string]any{
		"get": operation("Read one compliance check policy", "Reads one policy with its revision history, newest first. Each revision is immutable and records the checks, OS version bounds, groups and platform policy version it held. Requires fleet.read.", append([]map[string]any{checkPolicyPath}, read...), "", "PostureCheckPolicyDetailResponse", map[string]string{"404": "not-found"}),
	}
	paths[postureCheckRevisePath] = map[string]any{
		"post": operation("Revise a compliance check policy", "Replaces a policy's name, built-in checks, optional custom check, OS version bounds and groups as a new revision; the platform never changes. Omit customCheck to remove it. Changing the predicate creates a new rule identity; exceptions for the old comparison do not carry over. expectedRevision must equal the current revision, else 409. Devices see the new revision at their next evaluation. Requires a fresh native Owner or Admin session holding identity.manage.", write(checkPolicyPath), "PostureCheckPolicyReviseRequest", "PostureCheckPolicyResponse", map[string]string{"404": "not-found", "409": "invalid-state"}),
	}
	paths[postureCheckRetirePath] = map[string]any{
		"post": operation("Retire a compliance check policy", "Retires a policy as a final revision and removes its group assignments: its devices fall back to their other policies or the platform default. A retired policy cannot be revised. expectedRevision must equal the current revision, else 409. Requires a fresh native Owner or Admin session holding identity.manage.", write(checkPolicyPath), "PostureCheckPolicyRetireRequest", "PostureCheckPolicyResponse", map[string]string{"404": "not-found", "409": "invalid-state"}),
	}
}
