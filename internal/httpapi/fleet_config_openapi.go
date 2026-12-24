package httpapi

import (
	"fmt"
	"math"
	"strings"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
)

// AddFleetConfigOpenAPI is mounted only with the concrete read-only runtime.
// Validate authorities before changing the document; never publish fallback limits.
func AddFleetConfigOpenAPI(document map[string]any) error {
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return err
	}
	display, err := adminapi.LimitsV1()
	if err != nil {
		return err
	}
	maxRequirementBytes, err := adminapi.PPPCCodeRequirementUTF8BytesV1()
	if err != nil {
		return err
	}
	adeBounds, err := adeprofile.LimitsV1()
	if err != nil {
		return err
	}
	cohortLimits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return err
	}
	ruleDepth, rulePredicates := groups.RuleLimits()
	paths := document["paths"].(map[string]any)
	schemes, schemas := openAPIComponents(document)
	schemes["APITokenBearer"] = map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "BrewMDM API token"} // #nosec G101 -- a published scheme label, not a credential.
	ref := func(name string) map[string]any {
		return map[string]any{"$ref": "#/components/schemas/FleetConfig" + name}
	}
	str := func(maximum int) map[string]any { return map[string]any{"type": "string", "maxLength": maximum} }
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	arr := func(items any, minimum, maximum int) map[string]any {
		return map[string]any{"type": "array", "minItems": minimum, "maxItems": maximum, "items": items}
	}
	object := func(required []string, props map[string]any) map[string]any {
		return closedOpenAPIObject(required, props)
	}
	key := map[string]any{"type": "string", "minLength": 1, "maxLength": limits.ResourceKeyASCIIBytes, "pattern": "^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"}
	digest := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "minLength": 64, "maxLength": 64}
	revision := map[string]any{"type": "integer", "minimum": 1, "maximum": int64(math.MaxInt64)}
	instance := map[string]any{"type": "string", "format": "uuid", "minLength": 36, "maxLength": 36, "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", "not": map[string]any{"const": "00000000-0000-0000-0000-000000000000"}}
	sourceRevision := map[string]any{"type": "string", "pattern": fmt.Sprintf("^[0-9a-f]{%d}$", limits.SourceRevisionHexBytes), "minLength": limits.SourceRevisionHexBytes, "maxLength": limits.SourceRevisionHexBytes}
	name := map[string]any{"type": "string", "minLength": 1, "maxLength": display.DeviceGroupNameUTF8Bytes, "description": "Non-empty NFC UTF-8; display-authority byte bound; display controls forbidden"}
	resourceKinds := fleetconfig.ResourceKinds()
	kind := enum(resourceKinds...)
	kinds := arr(kind, 1, len(resourceKinds))
	kinds["uniqueItems"] = true
	// Each shortest JSON key plus separator occupies four bytes. The whole root
	// byte ceiling is authoritative; this is only its conservative array bound.
	keys := arr(key, 1, int(limits.RootBytes)/len(`"a",`)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	keys["uniqueItems"] = true
	complete := object([]string{"mode"}, map[string]any{"mode": enum("complete")})
	partial := object([]string{"mode"}, map[string]any{"mode": enum("partial"), "kinds": kinds, "keys": keys})
	partial["anyOf"] = []any{map[string]any{"required": []string{"kinds"}}, map[string]any{"required": []string{"keys"}}}
	schemas["FleetConfigScope"] = map[string]any{"oneOf": []any{complete, partial}}
	var pathPrefixes []string
	var prefixBytes uint64
	for _, kind := range resourceKinds {
		directory := fleetconfig.ResourceDirectory(kind)
		pathPrefixes = append(pathPrefixes, directory+"/")
		prefixBytes = max(prefixBytes, uint64(len(directory)+len("/")))
	}
	path := map[string]any{"type": "string", "maxLength": prefixBytes + limits.FilenameSlugASCIIBytes, "pattern": "^(" + strings.Join(pathPrefixes, "|") + ")[a-z0-9][a-z0-9._-]*\\.json$", "description": fmt.Sprintf("Relative path; directory must match kind; basename at most %d ASCII bytes; no symlinks", limits.FilenameSlugASCIIBytes)}
	file := object([]string{"path", "contentBase64"}, map[string]any{"path": path, "contentBase64": map[string]any{"type": "string", "contentEncoding": "base64", "maxLength": limits.FileBase64Bytes(), "description": fmt.Sprintf("RFC 4648 standard padded base64; decoded resource at most %d bytes", limits.ResourceBytes)}})
	rootFile := object([]string{"path", "contentBase64"}, map[string]any{"path": enum("fleet.json"), "contentBase64": map[string]any{"type": "string", "contentEncoding": "base64", "maxLength": limits.FileBase64Bytes()}})
	schemas["FleetConfigFile"] = file
	schemas["FleetConfigRootFile"] = rootFile
	schemas["FleetConfigExportRequest"] = object([]string{"sourceRevision", "scope"}, map[string]any{"sourceRevision": sourceRevision, "scope": ref("Scope"), "reportOmissions": map[string]any{"type": "boolean", "description": "List members that cannot be named by serial number in omittedMembers. Without this option the export refuses an incomplete group."}})
	schemas["FleetConfigExportResponse"] = object([]string{"apiVersion", "bundleDigest", "root", "files"}, map[string]any{"apiVersion": enum("config.brewmdm.io/v2"), "bundleDigest": digest, "root": ref("RootFile"), "files": arr(ref("File"), 0, int(limits.ResourceFiles))}) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	schemas["FleetConfigPlanRequest"] = object([]string{"root", "files"}, map[string]any{"root": ref("RootFile"), "files": arr(ref("File"), 0, int(limits.ResourceFiles))})                                                                                                      // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	resourceRef := object([]string{"path", "sha256"}, map[string]any{"path": path, "sha256": digest})
	adoptRefs := arr(object([]string{"key", "from"}, map[string]any{"key": key, "from": key}), 1, int(limits.ResourceFiles)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	adoptRefs["description"] = "Existing groups and assignments this bundle binds to its keys. from is the derived imported-<kind>-<id> key of one no apply has bound. For one installation only; do not keep it in Git."
	schemas["FleetConfigFleet"] = object([]string{"apiVersion", "kind", "instance", "sourceRevision", "scope", "resources"}, map[string]any{"apiVersion": enum("config.brewmdm.io/v2"), "kind": enum("Fleet"), "instance": instance, "sourceRevision": sourceRevision, "scope": ref("Scope"), "resources": arr(resourceRef, 0, int(limits.ResourceFiles)), "adopt": adoptRefs}) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	entry := object([]string{"kind", "value"}, map[string]any{"kind": enum("brew", "cask", "tap"), "value": map[string]any{"type": "string", "minLength": 1, "maxLength": 3*limits.BrewfileComponentASCIIBytes + uint64(len("//")), "description": "Closed package/tap component grammar; no arguments, URLs or interpolation"}})
	target := object([]string{"kind", "key", "revision", "priority"}, map[string]any{"kind": enum("StaticGroup", "DynamicGroup"), "key": key, "revision": revision, "priority": map[string]any{"type": "integer", "minimum": math.MinInt32, "maximum": math.MaxInt32}})
	schemas["FleetConfigStructuredEntry"] = entry
	schemas["FleetConfigTarget"] = target
	predicate := object([]string{"fact", "op", "value"}, map[string]any{"fact": str(int(limits.GeneralStringUTF8Bytes)), "op": str(int(limits.GeneralStringUTF8Bytes)), "value": str(int(limits.GeneralStringUTF8Bytes)), "package": str(int(limits.GeneralStringUTF8Bytes))}) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	predicate["description"] = "Authoritative groups predicate vocabulary and fact/operator matrix; package present only for installed_package version operators"
	schemas["FleetConfigRule"] = map[string]any{"description": fmt.Sprintf("Root-inclusive depth at most %d; at most %d predicates before deduplication", ruleDepth, rulePredicates), "oneOf": []any{
		object([]string{"all"}, map[string]any{"all": arr(ref("Rule"), 1, rulePredicates)}), object([]string{"any"}, map[string]any{"any": arr(ref("Rule"), 1, rulePredicates)}), object([]string{"not"}, map[string]any{"not": ref("Rule")}), object([]string{"predicate"}, map[string]any{"predicate": predicate}),
	}}
	members := arr(instance, 0, int(limits.StaticGroupMembers)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	members["uniqueItems"] = true
	members["description"] = fmt.Sprintf("Active endpoints only. An export uses this for a group of agents, and serialNumbers for a group that has a device without an agent. All static groups in one configuration together hold at most %d members, in either form", limits.StaticMembershipsTotal())
	serial := map[string]any{"type": "string", "minLength": 1, "maxLength": 127, "pattern": "^[!-~]+$"}
	serials := arr(serial, 0, members["maxItems"].(int))
	serials["uniqueItems"] = true
	serials["description"] = "Serial numbers of the member devices, in any letter case. A repository uses these, not members. A serial that names no device enrolled here is reported as waiting, and that device joins with a later plan. Serial numbers identify hardware: keep them in a private repository."
	groupPriority := groupLayerPriorityOpenAPI(cohortLimits)
	groupPriority["description"] = "The group's layer priority, which a profile assignment needs. Only with serialNumbers. Omit it to leave the priority to the console."
	omissions := arr(object([]string{"kind", "id", "reason"}, map[string]any{"kind": enum("endpoint", "enrolment"), "id": instance, "reason": enum("no usable serial number", "left management", "now has an agent", "more than one serial number", "serial number names more than one device", "unconfirmed agent report")}), 1, members["maxItems"].(int))
	omissions["description"] = "Stored members excluded from serialNumbers, by local id. A group with omissions is read-only until they are resolved."
	staticGroup := object([]string{"name"}, map[string]any{"name": name, "description": str(int(display.DeviceGroupDescriptionUTF8Bytes)), "members": members, "serialNumbers": serials, "omittedMembers": omissions, "layerPriority": groupPriority}) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	staticGroup["oneOf"] = []any{map[string]any{"required": []string{"members"}, "not": map[string]any{"anyOf": []any{map[string]any{"required": []string{"layerPriority"}}, map[string]any{"required": []string{"omittedMembers"}}}}}, map[string]any{"required": []string{"serialNumbers"}}}
	specs := map[string]any{
		"StaticGroup":  staticGroup,
		"DynamicGroup": object([]string{"name", "rule"}, map[string]any{"name": name, "description": str(int(display.DeviceGroupDescriptionUTF8Bytes)), "rule": ref("Rule")}),                                                                                                                            // #nosec G115 -- limits authorities reject values at or above MaxInt64.
		"Brewfile":     object([]string{"name", "entries", "authoritative"}, map[string]any{"name": name, "entries": map[string]any{"type": "array", "maxItems": limits.BrewfileEntries, "items": ref("StructuredEntry")}, "authoritative": map[string]any{"type": "boolean"}, "target": ref("Target")}), // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	}
	specs["ProfileAssignment"] = object([]string{"groupKey", "payloadIdentifier", "revision", "contentDigest"}, map[string]any{
		"groupKey":          key,
		"payloadIdentifier": map[string]any{"type": "string", "minLength": 1, "maxLength": limits.GeneralStringUTF8Bytes},
		"revision":          map[string]any{"type": "integer", "minimum": 1, "maximum": math.MaxInt32},
		"contentDigest":     digest,
	})
	specs["ProfileAssignment"].(map[string]any)["description"] = "Pins one numbered library revision to a static group. groupKey names a group an earlier apply bound here, or a static group in the same bundle that names serialNumbers; contentDigest is the SHA-256 of the stored profile. A complete export leaves these out."
	addFleetSoftwareSpecs(specs, key, digest, str(int(limits.GeneralStringUTF8Bytes)))       // #nosec G115 -- limits authority bounds text.
	specs["ADEDefinition"] = fleetADEDefinitionSpec(str(int(limits.GeneralStringUTF8Bytes))) // #nosec G115 -- limits authority bounds text.
	settingText := str(int(limits.GeneralStringUTF8Bytes))                                   // #nosec G115 -- limits authority bounds text.
	settingList := arr(settingText, 0, int(limits.RootBytes))                                // #nosec G115 -- limits authority bounds the file.
	specs["Setting"] = object([]string{"setting", "value"}, map[string]any{
		"setting": settingText,
		"value":   map[string]any{"oneOf": []any{map[string]any{"type": "boolean"}, map[string]any{"type": "integer"}, settingText, settingList}},
	})
	specs["Setting"].(map[string]any)["description"] = "One console setting by its key, with the value the console would accept. Saved connections, credentials and the repository connection are refused."
	specs["PlatformDefault"] = object([]string{"platform", "definition"}, map[string]any{"platform": enum("macos", "ios", "ipados"), "definition": key})
	specs["PlatformDefault"].(map[string]any)["description"] = "The default ADE profile of a platform, named by the Git key of an ADE definition."
	addFleetMDMExportSpecs(specs, name, key, instance, str(int(limits.GeneralStringUTF8Bytes)), maxRequirementBytes, adeBounds.AssignmentDevices, groupLayerPriorityOpenAPI(cohortLimits)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	variants := []any{}
	for _, k := range resourceKinds {
		schemas["FleetConfig"+k+"Spec"] = specs[k]
		variants = append(variants, object([]string{"apiVersion", "kind", "key", "desiredState", "spec"}, map[string]any{"apiVersion": enum("config.brewmdm.io/v2"), "kind": enum(k), "key": key, "desiredState": enum("present"), "spec": ref(k + "Spec")}))
	}
	variants = append(variants, object([]string{"apiVersion", "kind", "key", "desiredState"}, map[string]any{"apiVersion": enum("config.brewmdm.io/v2"), "kind": enum("StaticGroup", "DynamicGroup", "Brewfile", "PackageAssignment", "AppStoreAssignment"), "key": key, "desiredState": enum("absent")}))
	schemas["FleetConfigResource"] = map[string]any{"oneOf": variants}
	nullableBytes := map[string]any{"type": []string{"string", "null"}, "contentEncoding": "base64", "maxLength": limits.FileBase64Bytes()}
	nullableRevision := map[string]any{"type": []string{"integer", "null"}, "minimum": 1, "maximum": int64(math.MaxInt64)}
	changedSerials := arr(serial, 1, members["maxItems"].(int))
	appRemoval := object([]string{"bundleIdentifier"}, map[string]any{"bundleIdentifier": str(int(limits.GeneralStringUTF8Bytes)), "serialNumbers": changedSerials, "unidentified": map[string]any{"type": "integer", "minimum": 1}}) // #nosec G115 -- limits authority bounds text.
	planMembers := object([]string{}, map[string]any{"appRemovals": map[string]any{"type": "array", "minItems": 1, "items": appRemoval}, "agentOnly": changedSerials, "joining": changedSerials, "leaving": changedSerials, "waiting": changedSerials, "ambiguous": changedSerials, "leavingUnidentified": map[string]any{"type": "integer", "minimum": 1}})
	planMembers["description"] = "Only on a static group that names serialNumbers, and on any entry that takes an app off a device. waiting names no device enrolled here. ambiguous does not name exactly one device. agentOnly lists serials reported by the agent only. leavingUnidentified counts members with no usable serial number. appRemovals lists the apps that this change takes off devices, after everything else in the plan: from devices that leave the group, or from the devices of an App Store assignment that ends. An app that was sent as an install command goes only if the assignment is set to remove it. An app that was sent as a declaration goes when its last assignment does. It leaves out apps that a dynamic group may remove later because its rule uses this group. The plan digest covers these."
	planEntry := object([]string{"path", "kind", "key", "action", "before", "after", "observedRevision"}, map[string]any{"path": path, "kind": kind, "key": key, "action": enum("create", "update", "adopt", "delete", "noop", "unmanaged"), "before": nullableBytes, "after": nullableBytes, "observedRevision": nullableRevision, "removedEntries": arr(ref("StructuredEntry"), 1, int(limits.BrewfileEntries)), "members": planMembers}) // #nosec G115 -- limits authority bounds BrewfileEntries.
	planNotes := arr(enum(fleetconfig.NoteLaterMembership, fleetconfig.NoteLaterAppRemovals, fleetconfig.NoteRequirementAddedAgain), 1, 2)
	planNotes["uniqueItems"] = true
	planNotes["description"] = "What before and after do not show. later-membership means BrewMDM evaluates the changed group rule after you apply the plan. later-app-removals: this changes the rule of a dynamic group that has an App Store app assigned. The rule is evaluated after the apply, so the plan cannot list the apps that devices which no longer match may lose. requirement-added-again: the package that this one needs first was retired and added again under the same installer identifier, and the change moves the requirement to the entry added again. The plan digest covers these."
	planEntry["properties"].(map[string]any)["notes"] = planNotes
	schemas["FleetConfigPlanEntry"] = planEntry
	schemas["FleetConfigPlan"] = object([]string{"apiVersion", "instance", "sourceRevision", "scope", "bundleDigest", "observedStateDigest", "generatedAt", "expiresAt", "entries", "planDigest"}, map[string]any{"apiVersion": enum("config.brewmdm.io/v2"), "instance": instance, "sourceRevision": sourceRevision, "scope": ref("Scope"), "bundleDigest": digest, "observedStateDigest": digest, "generatedAt": map[string]any{"type": "string", "format": "date-time"}, "expiresAt": map[string]any{"type": "string", "format": "date-time"}, "entries": arr(ref("PlanEntry"), 0, int(limits.MaximumPlanEntries())), "planDigest": digest}) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	errorSchema := object([]string{"error", "cause", "retryable", "requestId"}, map[string]any{"error": enum("invalid-request", "ambiguous-authentication", "unauthorized", "forbidden", "not-found", "instance-mismatch", "identity-kind-conflict", "export-round-trip-conflict", "unrepresentable-resource", "rate-limited", "unavailable"), "cause": str(int(limits.GeneralStringUTF8Bytes)), "retryable": map[string]any{"type": "boolean"}, "requestId": str(int(limits.GeneralStringUTF8Bytes))})                                                                                                                                         // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	errorSchema["properties"].(map[string]any)["adoptable"] = map[string]any{"type": "array", "minItems": 1, "maxItems": limits.ResourceFiles, "description": "Only on a refused plan from Git: existing groups whose names these keys also want, or existing assignments in the same place. Repeat the request with the chosen keys in adopt to bind them.", "items": object([]string{"key", "name"}, map[string]any{"key": key, "name": str(int(limits.GeneralStringUTF8Bytes))})}                                                                                                                                                            // #nosec G115 -- limits authority bounds text.
	schemas["FleetConfigError"] = errorSchema
	gitText := str(int(limits.GeneralStringUTF8Bytes)) // #nosec G115 -- limits authority bounds text.
	gitEnvironment := enum("preprod", "prod")
	gitSource := object([]string{"repository", "ref", "environment"}, map[string]any{"repository": gitText, "ref": gitText, "environment": gitEnvironment})
	gitSource["description"] = "Public GitHub owner/repository and ref. Compare base/groups.json and environments/{preprod,prod}/groups.json arrays of v2 DynamicGroup resources. Omission inherits; no writes."
	gitIntent := object([]string{"state", "path", "digest"}, map[string]any{"state": enum("present", "absent", "unmanaged"), "path": enum("", "base/groups.json", "environments/preprod/groups.json", "environments/prod/groups.json"), "digest": map[string]any{"oneOf": []any{digest, enum("")}}})
	gitGroup := object([]string{"key", "preprod", "prod", "action"}, map[string]any{"key": key, "preprod": gitIntent, "prod": gitIntent, "action": enum("unmanaged", "noop", "create", "update", "delete")})
	gitResult := object([]string{"repository", "ref", "environment", "commit", "observedAt", "bundleDigest", "observedStateDigest", "groups"}, map[string]any{"repository": gitText, "ref": gitText, "environment": gitEnvironment, "commit": sourceRevision, "observedAt": map[string]any{"type": "string", "format": "date-time"}, "bundleDigest": digest, "observedStateDigest": digest, "groups": arr(gitGroup, 0, 2*int(limits.ResourceFiles))}) // #nosec G115 -- union of two bounded layers.
	portableSource := object([]string{"repository", "ref", "environment", "layout"}, map[string]any{"repository": gitText, "ref": gitText, "environment": gitEnvironment, "layout": enum("portable")})
	portableSource["description"] = "Compare groups.json, static-groups.json, ade-definitions.json, profile-assignments.json, settings.json and platform-defaults.json under each of base, environments/preprod and environments/prod at one immutable revision. groups.json, ade-definitions.json and profile-assignments.json must exist in each. No writes."
	portablePaths := []string{""}
	for _, folder := range []string{"base", "environments/preprod", "environments/prod"} {
		for _, name := range []string{"groups.json", "static-groups.json", "ade-definitions.json", "profile-assignments.json", "settings.json", "platform-defaults.json"} {
			portablePaths = append(portablePaths, folder+"/"+name)
		}
	}
	portableIntent := object([]string{"state", "path", "digest"}, map[string]any{"state": enum("present", "absent", "unmanaged"), "path": enum(portablePaths...), "digest": map[string]any{"oneOf": []any{digest, enum("")}}})
	portableRow := object([]string{"kind", "key", "preprod", "prod", "action"}, map[string]any{"kind": enum("DynamicGroup", "StaticGroup", "ADEDefinition", "ProfileAssignment", "Setting", "PlatformDefault"), "key": key, "preprod": portableIntent, "prod": portableIntent, "action": enum("unmanaged", "noop", "create", "update", "delete"), "members": planMembers})
	portableResult := object([]string{"repository", "ref", "environment", "layout", "commit", "observedAt", "resources"}, map[string]any{"repository": gitText, "ref": gitText, "environment": gitEnvironment, "layout": enum("portable"), "commit": sourceRevision, "observedAt": map[string]any{"type": "string", "format": "date-time"}, "resources": arr(portableRow, 0, 2*int(limits.ResourceFiles))}) // #nosec G115 -- union of two bounded layers.
	adoptKeys := arr(key, 1, int(limits.ResourceFiles))                                                                                                                                                                                                                                                                                                                                                     // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	adoptKeys["uniqueItems"] = true
	adoptKeys["description"] = "Keys whose same-named existing group of the same kind, or existing assignment of the same profile, package or app to the same group, the plan binds. One already bound to a key is refused."
	gitPlanRequest := object([]string{"source"}, map[string]any{"source": enum("connection"), "adopt": adoptKeys})
	gitPlanRequest["description"] = "Plan this installation's device groups, ADE definitions, profile, package and App Store assignments, console settings and platform defaults from the repository, ref and environment saved in Settings. Reads groups.json and, where present, static-groups.json, ade-definitions.json, profile-assignments.json, settings.json, platform-defaults.json, package-assignments.json and app-store-assignments.json under base and both environments at one commit. No writes."
	gitDefinitions := arr(object([]string{"key", "state"}, map[string]any{"key": key, "state": enum("no-token", "waiting", "publishing", "failed", "default-waiting"), "cause": enum(adeprofile.Causes()...)}), 1, 2*int(limits.ResourceFiles)) // #nosec G115 -- limits authority bounds files.
	gitDefinitions["description"] = "ADE definitions this plan leaves out (no-token, waiting), or that Apple has not published (publishing, failed). Apple takes one profile change at a time, so a plan carries at most one. default-waiting is a platform default, by its key, whose definition is not published yet."
	addGitRefreshOpenAPI(document, gitDefinitions)
	for _, route := range gitProposalRoutes {
		route.addOpenAPI(paths, ref(route.kind+"Spec"), digest, sourceRevision)
	}
	gitDifferences := arr(object([]string{"kind", "key", "preprod", "prod"}, map[string]any{"kind": enum("StaticGroup", "DynamicGroup", "ADEDefinition", "ProfileAssignment", "Setting", "PlatformDefault", "PackageAssignment", "AppStoreAssignment"), "key": key, "preprod": nullableBytes, "prod": nullableBytes}), 0, 2*int(limits.ResourceFiles)) // #nosec G115 -- union of two bounded layers.
	gitDifferences["description"] = "Resources that differ between preprod and prod at this commit. null is a key that environment does not have. Not part of the plan."
	gitPlanResult := object([]string{"repository", "ref", "environment", "bundle", "plan", "environmentDifferences"}, map[string]any{"repository": gitText, "ref": gitText, "environment": gitEnvironment, "bundle": ref("PlanRequest"), "plan": ref("Plan"), "adeDefinitions": gitDefinitions, "environmentDifferences": gitDifferences, "assignmentEffects": fleetAssignmentEffects(key, int(limits.ResourceFiles))}) // #nosec G115 -- limits authority bounds files.
	gitPlanResult["description"] = "The bundle and plan members form a brewmdm-fleet plan file. The plan's sourceRevision is the commit read."
	exportText := map[string]any{"type": "string", "minLength": 1, "contentMediaType": "application/json", "description": "Unmodified JSON response from fleet-config/export (FleetConfigExportResponse). The two exports must record the same source revision."}
	exportPair := object([]string{"preprod", "prod"}, map[string]any{"preprod": exportText, "prod": exportText})
	exportPair["description"] = "Compare two exports from a checked-out Git revision. No Git access, live-state reads or writes to fleet configuration. The normal request byte limit covers the pair."
	exportState := enum("present", "absent", "not-listed")
	exportRow := object([]string{"kind", "key", "preprod", "prod", "comparison"}, map[string]any{"kind": enum("ADEProfile", "DynamicGroup", "StaticGroup", "MDMProfile", "MDMEditorProfile"), "key": key, "preprod": exportState, "prod": exportState, "comparison": enum("same", "different", "preprod-only", "prod-only")})
	exportComparison := object([]string{"sourceRevision", "comparedAt", "resources"}, map[string]any{"sourceRevision": sourceRevision, "comparedAt": map[string]any{"type": "string", "format": "date-time"}, "resources": arr(exportRow, 0, 2*int(limits.ResourceFiles))}) // #nosec G115 -- union of two bounded exports.
	schemas["FleetConfigPlanInput"] = map[string]any{"oneOf": []any{ref("PlanRequest"), gitSource, exportPair, portableSource, gitPlanRequest}}
	schemas["FleetConfigPlanResult"] = map[string]any{"oneOf": []any{ref("Plan"), gitResult, exportComparison, portableResult, gitPlanResult}}
	for _, operation := range []struct{ path, scope, request, response string }{{"export", "fleet-config:export", "ExportRequest", "ExportResponse"}, {"plan", "fleet-config:plan", "PlanInput", "PlanResult"}} {
		responses := map[string]any{}
		for _, status := range []string{"400", "401", "403", "404", "409", "422", "429", "503"} {
			response := map[string]any{"description": "Safe correlated fleet configuration refusal", "content": map[string]any{"application/json": map[string]any{"schema": ref("Error")}}}
			if status == "429" {
				response["headers"] = map[string]any{"Retry-After": map[string]any{"required": true, "schema": map[string]any{"type": "integer", "minimum": 1}}}
			}
			responses[status] = response
		}
		responses["200"] = map[string]any{"description": "Read-only content-addressed result", "headers": map[string]any{"Cache-Control": map[string]any{"schema": enum("no-store")}}, "content": map[string]any{"application/json": map[string]any{"schema": ref(operation.response)}}}
		paths["/api/v1/fleet-config/"+operation.path] = map[string]any{"post": map[string]any{
			"security":                       []map[string]any{{"APITokenBearer": []string{}}, {"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
			"x-brewmdm-required-token-scope": operation.scope, "x-brewmdm-browser-capability": operation.scope,
			"description": fmt.Sprintf("Owner or Admin general browser session or exact scoped bearer, never both. Content-Type must be exactly application/json; non-empty Content-Encoding and any Idempotency-Key are refused. Decoded root plus files at most %d bytes; request transport at most %d bytes. No apply or ownership is granted.", limits.BundleBytes, limits.TransportBytes),
			"parameters": append(agentOmitsBrowserHeaders(append(browserReadHeaderParameters(), browserOriginParameter())),
				map[string]any{"name": "X-CSRF-Token", "in": "header", "required": false, "x-required-with-browser-session": true, "description": "Must match the CSRF cookie for browser authentication. Omit for bearer authentication.", "schema": str(int(limits.GeneralStringUTF8Bytes))}, // #nosec G115 -- limits authorities reject values at or above MaxInt64.
				map[string]any{"name": "Authorization", "in": "header", "required": false, "description": "Exact case-sensitive Bearer syntax, a single header, no whitespace in the presentation", "schema": str(int(limits.GeneralStringUTF8Bytes))},                                         // #nosec G115 -- limits authorities reject values at or above MaxInt64.
			),
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref(operation.request)}}}, "responses": responses,
		}}
	}
	return nil
}
