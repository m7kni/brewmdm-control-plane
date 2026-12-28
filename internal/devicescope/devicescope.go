// Package devicescope decides how a device-group scoped role assignment
// (#2927) treats one matched console route. It reads no database and holds no
// state: the HTTP boundary asks it what a request must satisfy, and the SQL
// helpers access_rows, access_restricted, access_endpoint, access_enrolment
// and access_group hold the membership rule.
//
// A scoped person reaches device pages and actions for devices in scope, the
// device lists (marked as narrowed so their queries filter themselves), and
// group-scoped or bulk device actions whose named targets are all inside their
// assigned device groups. Every other governed route is a fleet-wide object
// and stays with unscoped roles.
package devicescope

import (
	"bytes"
	"context"
	"encoding/json"
	strictjson "encoding/json/v2"
	"math"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// TargetKind names the identifier a device or group route carries.
type TargetKind string

const (
	TargetNone          TargetKind = ""
	TargetEndpoint      TargetKind = "endpoint"
	TargetEnrolment     TargetKind = "enrolment"
	TargetGroup         TargetKind = "group"
	TargetGroupRevision TargetKind = "group-revision"
	// TargetDevice is an id that names either an agent device or an enrolment.
	TargetDevice TargetKind = "device"
)

// Target is one device, enrolment, group or group revision a route acts on.
type Target struct {
	Kind     TargetKind
	ID       uuid.UUID
	Revision uint64
}

// Outcome is what the boundary does with a request.
type Outcome uint8

const (
	// Pass serves the request unchanged.
	Pass Outcome = iota
	// Check serves the request only when its single device path target is in scope.
	Check
	// Hide answers exactly as for a device that does not exist.
	Hide
	// Refuse answers forbidden: the route is fleet-wide or targets outside scope.
	Refuse
	// Narrow serves a device list filtered to the scope (see WithNarrowed).
	Narrow
	// CheckGroup serves a group-scoped action only when its path group is in scope.
	CheckGroup
	// CheckBody serves a bulk or group-targeted action only when every target
	// named in the JSON request body is proved inside scope.
	CheckBody
)

// Route is one matched request: its route authority key ("METHOD /pattern"),
// whether a human role governs it (capability or structural authority), its
// path parameters, and its raw query string (for routes whose per-device view
// is selected by an exact query parameter).
type Route struct {
	Key      string
	Governed bool
	Param    func(name string) string
	RawQuery string
}

// Plan is what a request needs if its caller turns out to be scoped.
type Plan struct {
	Outcome Outcome
	Target  Target
}

// scopedLists routes check the caller's scope or static-definition access
// within the service transaction (see WithNarrowed).
var scopedLists = map[string]bool{
	"GET /api/v1/devices":                                                                        true,
	"GET /api/v1/mdm/enrolments":                                                                 true,
	"GET /api/v1/mdm/apps-catalogue/removals/{removalId}":                                        true,
	"GET /api/v1/device-groups":                                                                  true,
	"GET /api/v1/conformance":                                                                    true,
	"GET /api/v1/exports":                                                                        true,
	"POST /api/v1/exports":                                                                       true,
	"GET /api/v1/exports/{exportID}/{format}":                                                    true,
	"GET /api/v1/reports":                                                                        true,
	"GET /api/v1/reports/{type}":                                                                 true,
	"GET /api/v1/vulnerabilities":                                                                true,
	"GET /api/v1/vulnerabilities/changes":                                                        true,
	"GET /api/v1/vulnerabilities/packages":                                                       true,
	"GET /api/v1/mdm/builder/types":                                                              true,
	"GET /api/v1/mdm/builder/types/{family}/{schema}":                                            true,
	"GET /api/v1/mdm/builder/library":                                                            true,
	"GET /api/v1/scripts":                                                                        true,
	"POST /api/v1/mdm/builder/library/search":                                                    true,
	"GET /api/v1/mdm/builder/profiles/{profileId}/revisions":                                     true,
	"GET /api/v1/mdm/profile-targets/{profileId}":                                                true,
	"GET /api/v1/mdm/layer-assignments":                                                          true,
	"GET /api/v1/mdm/layer-assignments/{assignmentId}":                                           true,
	"GET /api/v1/mdm/layer-assignments/{assignmentId}/members":                                   true,
	"POST /api/v1/mdm/layer-assignments":                                                         true,
	"POST /api/v1/mdm/layer-assignments/group-preview":                                           true,
	"POST /api/v1/mdm/layer-assignments/mobile-preview":                                          true,
	"POST /api/v1/mdm/layer-assignments/{assignmentId}/revisions":                                true,
	"GET /api/v1/mdm/profile-editors/filevault/schema":                                           true,
	"GET /api/v1/mdm/profile-editors/filevault/{documentId}":                                     true,
	"PUT /api/v1/mdm/profile-editors/filevault/{documentId}/rotation-schedule":                   true,
	"GET /api/v1/mdm/profile-editors/pppc/schema":                                                true,
	"GET /api/v1/mdm/profile-editors/pppc/{documentId}":                                          true,
	"GET /api/v1/mdm/profile-editors/sysext/schema":                                              true,
	"GET /api/v1/mdm/package-catalogue":                                                          true,
	"GET /api/v1/mdm/profile-editors/sysext/{documentId}":                                        true,
	"GET /api/v1/mdm/profiles/revisions/{profileId}/mobileconfig":                                true,
	"GET /api/v1/mdm/profile-editors/pppc/{documentId}/revisions/{revisionId}/mobileconfig":      true,
	"GET /api/v1/mdm/profile-editors/filevault/{documentId}/revisions/{revisionId}/mobileconfig": true,
	"GET /api/v1/mdm/profile-editors/sysext/{documentId}/revisions/{revisionId}/mobileconfig":    true,
	"POST /api/v1/mdm/profiles/library/{profileId}/form-revisions":                               true,
	"GET /api/v1/operations":                                                                     true,
	"GET /api/v1/operation-campaigns":                                                            true,
	"GET /api/v1/operation-schedules":                                                            true,
	"GET /api/v1/ubuntu-security-updates":                                                        true,
}

// scopedStoredTargetRoutes resolve stored operations, campaigns, schedules,
// approved scripts and package catalogue work inside the service transaction.
// Reads expose only permitted results. Mutations require every affected device.
var scopedStoredTargetRoutes = map[string]bool{
	"GET /api/v1/scripts/{scriptId}":                                                true,
	"GET /api/v1/scripts/{scriptId}/runs":                                           true,
	"GET /api/v1/scripts/{scriptId}/scheduled-runs":                                 true,
	"POST /api/v1/scripts/{scriptId}/scheduled-runs/{requestId}/cancel":             true,
	"GET /api/v1/operations/{operationId}":                                          true,
	"POST /api/v1/operations/{operationId}/cancel":                                  true,
	"GET /api/v1/ubuntu-security-updates/{runId}":                                   true,
	"POST /api/v1/ubuntu-security-updates/{runId}/cancel":                           true,
	"GET /api/v1/operation-campaigns/{campaignId}":                                  true,
	"POST /api/v1/operation-campaigns/{campaignId}/cancel":                          true,
	"POST /api/v1/operation-campaigns/{campaignId}/promote":                         true,
	"POST /api/v1/operation-campaigns/{campaignId}/stop-remaining":                  true,
	"GET /api/v1/operation-schedules/{scheduleId}":                                  true,
	"POST /api/v1/operation-schedules/{scheduleId}/cancel":                          true,
	"POST /api/v1/operation-schedules/{scheduleId}/maintenance-override":            true,
	"GET /api/v1/mdm/package-catalogue/items/{itemId}":                              true,
	"GET /api/v1/mdm/package-catalogue/items/{itemId}/assignment-status":            true,
	"POST /api/v1/mdm/package-catalogue/items/{itemId}/delivery-retries":            true,
	"POST /api/v1/mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/retry": true,
	"GET /api/v1/mdm/package-catalogue/items/{itemId}/mac-requests":                 true,
	"GET /api/v1/mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/output": true,
}

// scopedGroupReads are read-only group summary routes keyed by {groupId}.
// Permitted groups pass; out-of-scope groups hide as not found (404) so
// hidden and missing groups are indistinguishable. Group definitions and
// management routes stay under fleet-wide management checks.
var scopedGroupReads = map[string]bool{
	"GET /api/v1/device-groups/{groupId}": true,
}

// scopedGroupRevisionReads read one pinned revision of a permitted group;
// access_group checks both group coverage and every recorded member against
// current membership.
var scopedGroupRevisionReads = map[string]bool{
	"GET /api/v1/device-groups/{groupId}/revisions/{revision}": true,
}

// eitherDeviceRoutes name a Mac by its agent device id, or an iPhone or iPad
// by its enrolment id, in the parameter given. A send names a group by the same
// parameter, which stays fleet-wide.
var eitherDeviceRoutes = map[string]string{
	"GET /api/v1/devices/{deviceId}/messages":              "deviceId",
	"POST /api/v1/device-messages/{targetKind}/{targetId}": "targetId",
}

// scopedGroupActions are group-scoped action routes keyed by {groupId} that
// do not alter group membership or dynamic rules (which stay fleet-wide so a
// scoped person cannot widen their own scope).
var scopedGroupActions = map[string]bool{
	"GET /api/v1/device-groups/{groupId}/diagnostics-levels":          true,
	"PUT /api/v1/device-groups/{groupId}/diagnostics-levels":          true,
	"DELETE /api/v1/device-groups/{groupId}/diagnostics-levels":       true,
	"GET /api/v1/mdm/device-groups/{groupId}/layer-priority":          true,
	"PUT /api/v1/mdm/device-groups/{groupId}/layer-priority":          true,
	"POST /api/v1/mdm/device-groups/{groupId}/layer-priority/restore": true,
	"PUT /api/v1/version-locks/group-locks/{groupId}":                 true,
}

type bodyTargetMode uint8

const (
	bodyTargetNone bodyTargetMode = iota
	bodyDeviceIDs
	bodyEndpointIDs
	bodyEndpointsOrGroupRevision
	bodyEnrolmentID
	bodyAppRemovalTarget
	bodyCustomAttributeTarget
)

// bodyTargetedActions are bulk and group-targeted device action routes whose
// targets are named in the JSON request body. Every target must be inside the
// caller's scope; otherwise the boundary refuses the whole request fail-closed.
var bodyTargetedActions = map[string]bodyTargetMode{
	"POST /api/v1/device-retirements":                           bodyDeviceIDs,
	"POST /api/v1/device-tags":                                  bodyDeviceIDs,
	"POST /api/v1/scripts/{scriptId}/runs":                      bodyDeviceIDs,
	"POST /api/v1/conformance/remediate":                        bodyEndpointIDs,
	"POST /api/v1/operations":                                   bodyEndpointsOrGroupRevision,
	"POST /api/v1/operation-campaigns":                          bodyEndpointsOrGroupRevision,
	"POST /api/v1/operation-schedules":                          bodyEndpointsOrGroupRevision,
	"POST /api/v1/tap-operations":                               bodyEndpointsOrGroupRevision,
	"POST /api/v1/commands":                                     bodyEndpointsOrGroupRevision,
	"POST /api/v1/mdm/inventory-queries":                        bodyEnrolmentID,
	"POST /api/v1/mdm/package-catalogue/items/{itemId}/install": bodyEnrolmentID,
	"POST /api/v1/mdm/profiles":                                 bodyEnrolmentID,
	"POST /api/v1/mdm/profile-editors/custom-preferences":       bodyEnrolmentID,
	"POST /api/v1/mdm/profile-editors/filevault":                bodyEnrolmentID,
	"POST /api/v1/mdm/profile-editors/pppc":                     bodyEnrolmentID,
	"POST /api/v1/mdm/profile-editors/sysext":                   bodyEnrolmentID,
	"POST /api/v1/mdm/apps-catalogue/removals":                  bodyAppRemovalTarget,
	"PUT /api/v1/custom-attributes/values":                      bodyCustomAttributeTarget,
}

// deviceParameters are the path parameters that name a device, in the order
// they are looked for.
var deviceParameters = []struct {
	name string
	kind TargetKind
}{
	{"deviceId", TargetEndpoint},
	{"deviceID", TargetEndpoint},
	{"enrolmentId", TargetEnrolment},
}

// PlanRoute is the decision that does not depend on the caller. Pass needs no
// lookup at all; any other plan needs the caller's scope.
func PlanRoute(route Route) Plan {
	if !route.Governed {
		return Plan{Outcome: Pass}
	}
	if scopedLists[route.Key] || scopedStoredTargetRoutes[route.Key] {
		if route.Key == "GET /api/v1/reports/{type}" && route.Param != nil && route.Param("type") == "patch-compliance" {
			return Plan{Outcome: Refuse}
		}
		return Plan{Outcome: Narrow}
	}
	// GET /api/v1/custom-attributes?deviceId=<uuid> reads one device's
	// observations (without script bodies); the unfiltered collection stays
	// fleet-wide. Check the full raw query just like the route handler so extra
	// or malformed parameters fail closed.
	if route.Key == "GET /api/v1/custom-attributes" {
		if raw, filtered := strings.CutPrefix(route.RawQuery, "deviceId="); filtered {
			id, ok := canonicalid.Parse(raw)
			if !ok {
				return Plan{Outcome: Hide}
			}
			return Plan{Outcome: Check, Target: Target{Kind: TargetEndpoint, ID: id}}
		}
		return Plan{Outcome: Refuse}
	}
	if scopedGroupReads[route.Key] {
		raw := ""
		if route.Param != nil {
			raw = route.Param("groupId")
		}
		id, ok := canonicalid.Parse(raw)
		if !ok {
			return Plan{Outcome: Hide}
		}
		return Plan{Outcome: Check, Target: Target{Kind: TargetGroup, ID: id}}
	}
	if scopedGroupRevisionReads[route.Key] {
		rawID, rawRev := "", ""
		if route.Param != nil {
			rawID = route.Param("groupId")
			rawRev = route.Param("revision")
		}
		id, idOK := canonicalid.Parse(rawID)
		rev, revOK := parsePositiveRevision(rawRev)
		if !idOK || !revOK {
			return Plan{Outcome: Hide}
		}
		return Plan{Outcome: Check, Target: Target{Kind: TargetGroupRevision, ID: id, Revision: rev}}
	}
	if scopedGroupActions[route.Key] {
		raw := ""
		if route.Param != nil {
			raw = route.Param("groupId")
		}
		id, ok := canonicalid.Parse(raw)
		if !ok {
			return Plan{Outcome: Refuse}
		}
		return Plan{Outcome: CheckGroup, Target: Target{Kind: TargetGroup, ID: id}}
	}
	if bodyTargetedActions[route.Key] != bodyTargetNone {
		return Plan{Outcome: CheckBody}
	}
	if parameter := eitherDeviceRoutes[route.Key]; parameter != "" {
		if route.Param == nil || parameter == "targetId" && route.Param("targetKind") != "device" {
			return Plan{Outcome: Refuse}
		}
		id, ok := canonicalid.Parse(route.Param(parameter))
		if !ok {
			return Plan{Outcome: Hide}
		}
		return Plan{Outcome: Check, Target: Target{Kind: TargetDevice, ID: id}}
	}
	_, pattern, _ := strings.Cut(route.Key, " ")
	for _, parameter := range deviceParameters {
		if !strings.Contains(pattern, "{"+parameter.name+"}") {
			continue
		}
		raw := ""
		if route.Param != nil {
			raw = route.Param(parameter.name)
		}
		id, ok := canonicalid.Parse(raw)
		if !ok {
			return Plan{Outcome: Hide}
		}
		return Plan{Outcome: Check, Target: Target{Kind: parameter.kind, ID: id}}
	}
	return Plan{Outcome: Refuse}
}

// ExtractBodyTargets extracts every target device, enrolment, group or group
// revision named in the JSON request body of a CheckBody route. It rejects
// duplicate JSON keys, case-variant target keys, empty lists, missing or
// ambiguous selectors, and malformed UUIDs so the caller fails closed.
func ExtractBodyTargets(routeKey string, body []byte) ([]Target, bool) {
	mode := bodyTargetedActions[routeKey]
	if mode == bodyTargetNone || len(body) == 0 {
		return nil, false
	}
	var fields map[string]json.RawMessage
	if strictjson.Unmarshal(body, &fields) != nil || fields == nil {
		return nil, false
	}
	switch mode {
	case bodyDeviceIDs:
		if hasCaseFoldCollision(fields, "deviceIds") {
			return nil, false
		}
		raw, ok := fields["deviceIds"]
		if !ok {
			return nil, false
		}
		return parseUUIDTargets(raw, TargetEndpoint)
	case bodyEndpointIDs:
		if hasCaseFoldCollision(fields, "endpointIds") {
			return nil, false
		}
		raw, ok := fields["endpointIds"]
		if !ok {
			return nil, false
		}
		return parseUUIDTargets(raw, TargetEndpoint)
	case bodyEndpointsOrGroupRevision:
		if hasCaseFoldCollision(fields, "targetEndpointIds", "targetGroup", "excludedGroupIds") {
			return nil, false
		}
		rawEndpoints, hasEndpoints := fields["targetEndpointIds"]
		rawGroup, hasGroup := fields["targetGroup"]
		if hasEndpoints == hasGroup {
			return nil, false
		}
		var targets []Target
		var ok bool
		if hasEndpoints {
			targets, ok = parseUUIDTargets(rawEndpoints, TargetEndpoint)
		} else {
			var target Target
			target, ok = parseGroupRevisionTarget(rawGroup)
			if ok {
				targets = []Target{target}
			}
		}
		if !ok {
			return nil, false
		}
		if rawExclusions, hasExclusions := fields["excludedGroupIds"]; hasExclusions {
			exclusions, ok := parseOptionalUUIDTargets(rawExclusions, TargetGroup)
			if !ok {
				return nil, false
			}
			targets = append(targets, exclusions...)
		}
		return targets, true
	case bodyEnrolmentID:
		if hasCaseFoldCollision(fields, "enrolmentId") {
			return nil, false
		}
		id, ok := parseUUIDField(fields, "enrolmentId")
		if !ok {
			return nil, false
		}
		return []Target{{Kind: TargetEnrolment, ID: id}}, true
	case bodyAppRemovalTarget:
		if hasCaseFoldCollision(fields, "targetKind", "targetId") {
			return nil, false
		}
		kindText, ok := parseStringField(fields, "targetKind")
		if !ok {
			return nil, false
		}
		id, ok := parseUUIDField(fields, "targetId")
		if !ok {
			return nil, false
		}
		switch kindText {
		case "enrolment":
			return []Target{{Kind: TargetEnrolment, ID: id}}, true
		case "group":
			return []Target{{Kind: TargetGroup, ID: id}}, true
		default:
			return nil, false
		}
	case bodyCustomAttributeTarget:
		if hasCaseFoldCollision(fields, "subjectKind", "deviceId") {
			return nil, false
		}
		kindText, ok := parseStringField(fields, "subjectKind")
		if !ok {
			return nil, false
		}
		id, ok := parseUUIDField(fields, "deviceId")
		if !ok {
			return nil, false
		}
		switch kindText {
		case "endpoint":
			return []Target{{Kind: TargetEndpoint, ID: id}}, true
		case "enrolment":
			return []Target{{Kind: TargetEnrolment, ID: id}}, true
		default:
			return nil, false
		}
	default:
		return nil, false
	}
}

func parsePositiveRevision(raw string) (uint64, bool) {
	if len(raw) == 0 || raw[0] < '1' || raw[0] > '9' {
		return 0, false
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || value == 0 || value > math.MaxInt64 {
		return 0, false
	}
	return value, true
}

func parseOptionalUUIDTargets(raw json.RawMessage, kind TargetKind) ([]Target, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	var values []string
	if strictjson.Unmarshal(trimmed, &values) != nil {
		return nil, false
	}
	targets := make([]Target, 0, len(values))
	seen := make(map[uuid.UUID]struct{}, len(values))
	for _, value := range values {
		id, ok := canonicalid.Parse(value)
		if !ok {
			return nil, false
		}
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		targets = append(targets, Target{Kind: kind, ID: id})
	}
	return targets, true
}

func hasCaseFoldCollision(fields map[string]json.RawMessage, exact ...string) bool {
	for key := range fields {
		for _, want := range exact {
			if key != want && strings.EqualFold(key, want) {
				return true
			}
		}
	}
	return false
}

func parseStringField(fields map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := fields[name]
	if !ok {
		return "", false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var value string
	if strictjson.Unmarshal(trimmed, &value) != nil {
		return "", false
	}
	return value, true
}

func parseUUIDField(fields map[string]json.RawMessage, name string) (uuid.UUID, bool) {
	value, ok := parseStringField(fields, name)
	if !ok {
		return uuid.Nil, false
	}
	return canonicalid.Parse(value)
}

func parseUUIDTargets(raw json.RawMessage, kind TargetKind) ([]Target, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	var values []string
	if strictjson.Unmarshal(trimmed, &values) != nil || len(values) == 0 {
		return nil, false
	}
	targets := make([]Target, 0, len(values))
	seen := make(map[uuid.UUID]struct{}, len(values))
	for _, value := range values {
		id, ok := canonicalid.Parse(value)
		if !ok {
			return nil, false
		}
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		targets = append(targets, Target{Kind: kind, ID: id})
	}
	return targets, len(targets) > 0
}

func parseGroupRevisionTarget(raw json.RawMessage) (Target, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Target{}, false
	}
	var fields map[string]json.RawMessage
	if strictjson.Unmarshal(trimmed, &fields) != nil || len(fields) != 2 {
		return Target{}, false
	}
	groupID, ok := parseUUIDField(fields, "groupId")
	if !ok {
		return Target{}, false
	}
	revRaw, ok := fields["revision"]
	if !ok {
		return Target{}, false
	}
	trimmedRev := bytes.TrimSpace(revRaw)
	if len(trimmedRev) == 0 || trimmedRev[0] < '1' || trimmedRev[0] > '9' {
		return Target{}, false
	}
	for _, b := range trimmedRev {
		if b < '0' || b > '9' {
			return Target{}, false
		}
	}
	var revision uint64
	if strictjson.Unmarshal(trimmedRev, &revision) != nil || revision == 0 || revision > math.MaxInt64 {
		return Target{}, false
	}
	return Target{Kind: TargetGroupRevision, ID: groupID, Revision: revision}, true
}

// Verdict is the caller's scope as read for one plan: whether the caller is
// scoped at all, whether every target in the plan is in scope, whether the
// refusal is a forbidden action on a visible target (403) rather than an
// invisible target (404), and — only when every target in a rejected batch is
// readable — the targets that failed the action check.
type Verdict struct {
	Restricted    bool
	Admitted      bool
	Forbidden     bool
	FailedTargets []Target
}

// Decide combines a plan with the caller's verdict. An unscoped caller always
// passes, so a scope can only ever narrow what a role already allows.
// CheckBody fails closed to Refuse unless evaluated via DecideTargets.
func Decide(plan Plan, verdict Verdict) Outcome {
	if !verdict.Restricted {
		return Pass
	}
	if verdict.Forbidden {
		return Refuse
	}
	switch plan.Outcome {
	case Check:
		if verdict.Admitted {
			return Pass
		}
		return Hide
	case CheckGroup:
		if verdict.Admitted {
			return Pass
		}
		return Refuse
	case CheckBody:
		return Refuse
	default:
		return plan.Outcome
	}
}

// DecideTargets combines extracted body targets with the caller's verdict.
// An unscoped caller always passes; a scoped caller passes only when at least
// one target was extracted and every target is proved inside scope.
func DecideTargets(targets []Target, verdict Verdict) Outcome {
	if !verdict.Restricted {
		return Pass
	}
	if !verdict.Forbidden && len(targets) > 0 && verdict.Admitted {
		return Pass
	}
	return Refuse
}

type narrowedKey struct{}

// WithNarrowed marks a request whose caller is scoped: a device list read
// under this context must filter to the caller's scope.
func WithNarrowed(ctx context.Context) context.Context {
	return context.WithValue(ctx, narrowedKey{}, true)
}

// Narrowed reports whether a device list must filter to the caller's scope.
// Only browser sessions are ever narrowed: a scoped person's API tokens are
// revoked when the scope is set, and the mint route is fleet-wide, so a
// bearer caller is never a scoped person.
func Narrowed(ctx context.Context) bool {
	narrowed, _ := ctx.Value(narrowedKey{}).(bool)
	return narrowed
}
