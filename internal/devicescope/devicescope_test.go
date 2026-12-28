package devicescope

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

const (
	device      = "6f9619ff-8b86-4d01-b42d-00c04fc964ff"
	otherDevice = "11111111-2222-4333-8444-555555555555"
	groupID     = "22222222-3333-4444-8555-666666666666"
)

func params(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

// Scoped readers can reach authorised targets and filtered collections,
// but cannot reach fleet-wide routes.
func TestScopedPersonReachesOnlyInScopeDevicesAndTheDeviceLists(t *testing.T) {
	id := uuid.MustParse(device)
	for _, test := range []struct {
		name     string
		route    Route
		admitted bool
		want     Outcome
	}{
		{"device read in scope", Route{Key: "GET /api/v1/devices/{deviceId}", Governed: true, Param: params(map[string]string{"deviceId": device})}, true, Pass},
		{"device read out of scope is hidden", Route{Key: "GET /api/v1/devices/{deviceId}", Governed: true, Param: params(map[string]string{"deviceId": device})}, false, Hide},
		{"device action out of scope is hidden", Route{Key: "PUT /api/v1/devices/{deviceId}/update-ring", Governed: true, Param: params(map[string]string{"deviceId": device})}, false, Hide},
		{"enrolment action in scope", Route{Key: "POST /api/v1/mdm/enrolments/{enrolmentId}/lost-mode", Governed: true, Param: params(map[string]string{"enrolmentId": device})}, true, Pass},
		{"enrolment action out of scope is hidden", Route{Key: "POST /api/v1/mdm/enrolments/{enrolmentId}/destructive-commands", Governed: true, Param: params(map[string]string{"enrolmentId": device})}, false, Hide},
		{"posture read keyed by enrolment", Route{Key: "GET /api/v1/posture/devices/{enrolmentId}", Governed: true, Param: params(map[string]string{"enrolmentId": device})}, false, Hide},
		{"malformed device id is hidden", Route{Key: "GET /api/v1/devices/{deviceId}", Governed: true, Param: params(map[string]string{"deviceId": "not-a-uuid"})}, true, Hide},
		{"upper-case device id is hidden", Route{Key: "GET /api/v1/devices/{deviceId}", Governed: true, Param: params(map[string]string{"deviceId": "6F9619FF-8B86-4D01-B42D-00C04FC964FF"})}, true, Hide},
		{"device list is narrowed", Route{Key: "GET /api/v1/devices", Governed: true}, false, Narrow},
		{"enrolment list is narrowed", Route{Key: "GET /api/v1/mdm/enrolments", Governed: true}, false, Narrow},
		{"group selector list is narrowed", Route{Key: "GET /api/v1/device-groups", Governed: true}, false, Narrow},
		{"conformance list is narrowed", Route{Key: "GET /api/v1/conformance", Governed: true}, false, Narrow},
		{"export list is narrowed", Route{Key: "GET /api/v1/exports", Governed: true}, false, Narrow},
		{"export create is narrowed", Route{Key: "POST /api/v1/exports", Governed: true}, false, Narrow},
		{"export download is narrowed", Route{Key: "GET /api/v1/exports/{exportID}/{format}", Governed: true, Param: params(map[string]string{"exportID": device, "format": "json"})}, false, Narrow},
		{"report metadata is narrowed", Route{Key: "GET /api/v1/reports", Governed: true}, false, Narrow},
		{"filterable report is narrowed", Route{Key: "GET /api/v1/reports/{type}", Governed: true, Param: params(map[string]string{"type": "compliance-posture"})}, false, Narrow},
		{"patch-compliance report stays fleet-wide", Route{Key: "GET /api/v1/reports/{type}", Governed: true, Param: params(map[string]string{"type": "patch-compliance"})}, true, Refuse},
		{"vulnerabilities overview is narrowed", Route{Key: "GET /api/v1/vulnerabilities", Governed: true}, false, Narrow},
		{"vulnerabilities changes is narrowed", Route{Key: "GET /api/v1/vulnerabilities/changes", Governed: true}, false, Narrow},
		{"vulnerabilities packages is narrowed", Route{Key: "GET /api/v1/vulnerabilities/packages", Governed: true}, false, Narrow},
		{"vulnerabilities trend stays fleet-wide", Route{Key: "GET /api/v1/vulnerabilities/trend", Governed: true}, true, Refuse},
		{"report schedules stay fleet-wide", Route{Key: "GET /api/v1/report-schedules", Governed: true}, true, Refuse},
		{"report recipients stay fleet-wide", Route{Key: "GET /api/v1/report-recipients", Governed: true}, true, Refuse},
		{"audit timeline stays fleet-wide", Route{Key: "GET /api/v1/audit-events/timeline", Governed: true}, true, Refuse},
		{"audit exports stay fleet-wide", Route{Key: "GET /api/v1/audit-events/exports", Governed: true}, true, Refuse},
		{"assignment sources stay fleet-wide", Route{Key: "GET /api/v1/access/users", Governed: true}, true, Refuse},
		{"custom role references stay fleet-wide", Route{Key: "GET /api/v1/access/custom-roles", Governed: true}, true, Refuse},
		{"directory mappings stay fleet-wide", Route{Key: "GET /api/v1/scim/status", Governed: true}, true, Refuse},
		{"assignment edits stay fleet-wide", Route{Key: "PUT /api/v1/access/users/{userId}/assignments", Governed: true}, true, Refuse},
		{"lifecycle edits stay fleet-wide", Route{Key: "POST /api/v1/access/users/{userId}/lifecycle", Governed: true}, true, Refuse},
		{"release gains stay fleet-wide", Route{Key: "GET /api/v1/access/release-gains", Governed: true}, true, Refuse},
		{"mapping preview stays fleet-wide", Route{Key: "POST /api/v1/scim/group-mappings/preview", Governed: true}, true, Refuse},
		{"mapping edits stay fleet-wide", Route{Key: "PUT /api/v1/scim/group-mappings/{externalGroupId}", Governed: true}, true, Refuse},
		{"oidc connection stays fleet-wide", Route{Key: "GET /api/v1/oidc/connection", Governed: true}, true, Refuse},
		{"approved script list is narrowed", Route{Key: "GET /api/v1/scripts", Governed: true}, false, Narrow},
		{"approved script detail is narrowed", Route{Key: "GET /api/v1/scripts/{scriptId}", Governed: true, Param: params(map[string]string{"scriptId": device})}, false, Narrow},
		{"approved script runs are narrowed", Route{Key: "GET /api/v1/scripts/{scriptId}/runs", Governed: true, Param: params(map[string]string{"scriptId": device})}, false, Narrow},
		{"approved script scheduled runs are narrowed", Route{Key: "GET /api/v1/scripts/{scriptId}/scheduled-runs", Governed: true, Param: params(map[string]string{"scriptId": device})}, false, Narrow},
		{"approved script scheduled run cancel is narrowed", Route{Key: "POST /api/v1/scripts/{scriptId}/scheduled-runs/{requestId}/cancel", Governed: true, Param: params(map[string]string{"scriptId": device, "requestId": device})}, false, Narrow},
		{"script authoring stays fleet-wide", Route{Key: "POST /api/v1/scripts", Governed: true}, true, Refuse},
		{"script assignment edit stays fleet-wide", Route{Key: "PUT /api/v1/scripts/{scriptId}/assignments", Governed: true, Param: params(map[string]string{"scriptId": device})}, true, Refuse},
		{"fleet-wide read is refused", Route{Key: "GET /api/v1/policy", Governed: true}, true, Refuse},
		{"unfiltered custom attributes collection is refused", Route{Key: "GET /api/v1/custom-attributes", Governed: true}, true, Refuse},
		{"custom attributes with unrelated query is refused", Route{Key: "GET /api/v1/custom-attributes", Governed: true, RawQuery: "other=" + device}, true, Refuse},
		{"filtered custom attributes in scope passes", Route{Key: "GET /api/v1/custom-attributes", Governed: true, RawQuery: "deviceId=" + device}, true, Pass},
		{"filtered custom attributes out of scope is hidden", Route{Key: "GET /api/v1/custom-attributes", Governed: true, RawQuery: "deviceId=" + device}, false, Hide},
		{"filtered custom attributes malformed device id is hidden", Route{Key: "GET /api/v1/custom-attributes", Governed: true, RawQuery: "deviceId=not-a-uuid"}, true, Hide},
		{"filtered custom attributes extra query param is hidden", Route{Key: "GET /api/v1/custom-attributes", Governed: true, RawQuery: "deviceId=" + device + "&extra=1"}, true, Hide},
		{"permitted group summary passes", Route{Key: "GET /api/v1/device-groups/{groupId}", Governed: true, Param: params(map[string]string{"groupId": device})}, true, Pass},
		{"out-of-scope group summary is hidden", Route{Key: "GET /api/v1/device-groups/{groupId}", Governed: true, Param: params(map[string]string{"groupId": device})}, false, Hide},
		{"permitted group revision passes", Route{Key: "GET /api/v1/device-groups/{groupId}/revisions/{revision}", Governed: true, Param: params(map[string]string{"groupId": device, "revision": "2"})}, true, Pass},
		{"out-of-scope group revision is hidden", Route{Key: "GET /api/v1/device-groups/{groupId}/revisions/{revision}", Governed: true, Param: params(map[string]string{"groupId": device, "revision": "2"})}, false, Hide},
		{"malformed group revision is hidden", Route{Key: "GET /api/v1/device-groups/{groupId}/revisions/{revision}", Governed: true, Param: params(map[string]string{"groupId": device, "revision": "0"})}, true, Hide},
		{"bulk retirement is refused", Route{Key: "POST /api/v1/device-retirements", Governed: true}, true, Refuse},
		{"ungoverned session route passes", Route{Key: "GET /api/v1/auth/session", Governed: false}, false, Pass},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan := PlanRoute(test.route)
			if got := Decide(plan, Verdict{Restricted: true, Admitted: test.admitted}); got != test.want {
				t.Fatalf("scoped outcome = %d, want %d (plan %+v)", got, test.want, plan)
			}
			if plan.Outcome == Check && plan.Target.ID != id {
				t.Fatalf("target = %v, want %v", plan.Target.ID, id)
			}
		})
	}
}

// A scope only narrows: an unscoped person passes every route, whatever the
// target lookup says.
func TestUnscopedPersonIsNeverNarrowed(t *testing.T) {
	for _, route := range []Route{
		{Key: "GET /api/v1/devices/{deviceId}", Governed: true, Param: params(map[string]string{"deviceId": device})},
		{Key: "GET /api/v1/devices/{deviceId}", Governed: true, Param: params(map[string]string{"deviceId": "bad"})},
		{Key: "GET /api/v1/policy", Governed: true},
		{Key: "POST /api/v1/device-retirements", Governed: true},
		{Key: "GET /api/v1/devices", Governed: true},
		{Key: "GET /api/v1/custom-attributes", Governed: true},
		{Key: "GET /api/v1/custom-attributes", Governed: true, RawQuery: "deviceId=" + device},
	} {
		if got := Decide(PlanRoute(route), Verdict{}); got != Pass {
			t.Errorf("%s: unscoped outcome = %d, want Pass", route.Key, got)
		}
	}
}

// Only routes a human role governs need a lookup, so the boundary costs
// nothing for device and public routes.
func TestOnlyGovernedRoutesNeedTheScope(t *testing.T) {
	if plan := PlanRoute(Route{Key: "POST /agent/v1/device-facts", Governed: false}); plan.Outcome != Pass {
		t.Errorf("device principal plan = %+v", plan)
	}
	plan := PlanRoute(Route{Key: "GET /api/v1/mdm/enrolments/{enrolmentId}", Governed: true, Param: params(map[string]string{"enrolmentId": device})})
	if plan.Outcome != Check || plan.Target.Kind != TargetEnrolment {
		t.Errorf("enrolment plan = %+v", plan)
	}
}

// A list is narrowed only under a context the boundary marked.
func TestNarrowedIsOnlyWhatTheBoundaryMarked(t *testing.T) {
	if Narrowed(context.Background()) {
		t.Fatal("an unmarked context is narrowed")
	}
	if !Narrowed(WithNarrowed(context.Background())) {
		t.Fatal("a marked context is not narrowed")
	}
}

// Group-scoped actions that do not alter membership or dynamic rules check
// {groupId} against the caller's assigned device groups and refuse otherwise;
// group reads and membership/rule mutations remain fleet-wide.
func TestScopedGroupActionsCheckPathGroupAndKeepMembershipFleetWide(t *testing.T) {
	id := uuid.MustParse(groupID)
	for _, routeKey := range []string{
		"GET /api/v1/device-groups/{groupId}/diagnostics-levels",
		"PUT /api/v1/device-groups/{groupId}/diagnostics-levels",
		"DELETE /api/v1/device-groups/{groupId}/diagnostics-levels",
		"GET /api/v1/mdm/device-groups/{groupId}/layer-priority",
		"PUT /api/v1/mdm/device-groups/{groupId}/layer-priority",
		"POST /api/v1/mdm/device-groups/{groupId}/layer-priority/restore",
		"PUT /api/v1/version-locks/group-locks/{groupId}",
	} {
		t.Run(routeKey, func(t *testing.T) {
			plan := PlanRoute(Route{Key: routeKey, Governed: true, Param: params(map[string]string{"groupId": groupID})})
			if plan.Outcome != CheckGroup || plan.Target != (Target{Kind: TargetGroup, ID: id}) {
				t.Fatalf("plan = %+v, want CheckGroup(%s)", plan, id)
			}
			if got := Decide(plan, Verdict{Restricted: true, Admitted: true}); got != Pass {
				t.Fatalf("in-scope outcome = %d, want Pass", got)
			}
			if got := Decide(plan, Verdict{Restricted: true, Admitted: false}); got != Refuse {
				t.Fatalf("out-of-scope outcome = %d, want Refuse", got)
			}
			bad := PlanRoute(Route{Key: routeKey, Governed: true, Param: params(map[string]string{"groupId": "not-a-uuid"})})
			if bad.Outcome != Refuse {
				t.Fatalf("malformed group plan = %+v, want Refuse", bad)
			}
		})
	}
	for _, fleetWide := range []string{
		"GET /api/v1/device-groups/{groupId}/rule",
		"POST /api/v1/device-groups",
		"POST /api/v1/device-groups/{groupId}/revisions",
		"PATCH /api/v1/device-groups/{groupId}",
		"DELETE /api/v1/device-groups/{groupId}",
		"PUT /api/v1/device-groups/{groupId}/members",
		"PUT /api/v1/device-groups/{groupId}/rules",
	} {
		plan := PlanRoute(Route{Key: fleetWide, Governed: true, Param: params(map[string]string{"groupId": groupID})})
		if plan.Outcome != Refuse {
			t.Errorf("%s: plan = %+v, want Refuse", fleetWide, plan)
		}
	}
}

// Body-targeted bulk and group actions extract every target strictly and fail
// closed on ambiguous, empty, malformed or duplicate-key payloads.
func TestExtractBodyTargetsAndDecideTargets(t *testing.T) {
	first := uuid.MustParse(device)
	second := uuid.MustParse(otherDevice)
	group := uuid.MustParse(groupID)

	for _, test := range []struct {
		name     string
		routeKey string
		body     string
		want     []Target
	}{
		{
			name:     "bulk retirements deduplicate repeated ids",
			routeKey: "POST /api/v1/device-retirements",
			body:     `{"deviceIds":["` + device + `","` + otherDevice + `","` + device + `"]}`,
			want:     []Target{{Kind: TargetEndpoint, ID: first}, {Kind: TargetEndpoint, ID: second}},
		},
		{
			name:     "device tags",
			routeKey: "POST /api/v1/device-tags",
			body:     `{"deviceIds":["` + device + `"],"add":["eng"],"remove":[]}`,
			want:     []Target{{Kind: TargetEndpoint, ID: first}},
		},
		{
			name:     "script run now",
			routeKey: "POST /api/v1/scripts/{scriptId}/runs",
			body:     `{"deviceIds":["` + device + `"]}`,
			want:     []Target{{Kind: TargetEndpoint, ID: first}},
		},
		{
			name:     "conformance remediate",
			routeKey: "POST /api/v1/conformance/remediate",
			body:     `{"kind":"formula","identity":"jq","endpointIds":["` + device + `","` + otherDevice + `"]}`,
			want:     []Target{{Kind: TargetEndpoint, ID: first}, {Kind: TargetEndpoint, ID: second}},
		},
		{
			name:     "operations endpoint list",
			routeKey: "POST /api/v1/operations",
			body:     `{"command":"brew_upgrade","targetEndpointIds":["` + device + `"]}`,
			want:     []Target{{Kind: TargetEndpoint, ID: first}},
		},
		{
			name:     "operations group revision",
			routeKey: "POST /api/v1/operations",
			body:     `{"command":"brew_upgrade","targetGroup":{"groupId":"` + groupID + `","revision":4}}`,
			want:     []Target{{Kind: TargetGroupRevision, ID: group, Revision: 4}},
		},
		{
			name:     "operations group revision with exclusions",
			routeKey: "POST /api/v1/operations",
			body:     `{"command":"brew_upgrade","targetGroup":{"groupId":"` + groupID + `","revision":4},"excludedGroupIds":["` + otherDevice + `"]}`,
			want:     []Target{{Kind: TargetGroupRevision, ID: group, Revision: 4}, {Kind: TargetGroup, ID: second}},
		},
		{
			name:     "operation campaigns group revision",
			routeKey: "POST /api/v1/operation-campaigns",
			body:     `{"targetGroup":{"groupId":"` + groupID + `","revision":2}}`,
			want:     []Target{{Kind: TargetGroupRevision, ID: group, Revision: 2}},
		},
		{
			name:     "operation schedules endpoint list",
			routeKey: "POST /api/v1/operation-schedules",
			body:     `{"targetEndpointIds":["` + second.String() + `"]}`,
			want:     []Target{{Kind: TargetEndpoint, ID: second}},
		},
		{
			name:     "tap operations group revision",
			routeKey: "POST /api/v1/tap-operations",
			body:     `{"targetGroup":{"groupId":"` + groupID + `","revision":1}}`,
			want:     []Target{{Kind: TargetGroupRevision, ID: group, Revision: 1}},
		},
		{
			name:     "commands endpoint list",
			routeKey: "POST /api/v1/commands",
			body:     `{"subcommand":"list","targetEndpointIds":["` + device + `"]}`,
			want:     []Target{{Kind: TargetEndpoint, ID: first}},
		},
		{
			name:     "mdm inventory query",
			routeKey: "POST /api/v1/mdm/inventory-queries",
			body:     `{"enrolmentId":"` + device + `","requestType":"DeviceInformation"}`,
			want:     []Target{{Kind: TargetEnrolment, ID: first}},
		},
		{
			name:     "package catalogue install",
			routeKey: "POST /api/v1/mdm/package-catalogue/items/{itemId}/install",
			body:     `{"enrolmentId":"` + device + `"}`,
			want:     []Target{{Kind: TargetEnrolment, ID: first}},
		},
		{
			name:     "managed app removal enrolment",
			routeKey: "POST /api/v1/mdm/apps-catalogue/removals",
			body:     `{"bundleIdentifier":"com.example.app","targetKind":"enrolment","targetId":"` + device + `"}`,
			want:     []Target{{Kind: TargetEnrolment, ID: first}},
		},
		{
			name:     "managed app removal group",
			routeKey: "POST /api/v1/mdm/apps-catalogue/removals",
			body:     `{"bundleIdentifier":"com.example.app","targetKind":"group","targetId":"` + groupID + `"}`,
			want:     []Target{{Kind: TargetGroup, ID: group}},
		},
		{
			name:     "custom attribute endpoint value",
			routeKey: "PUT /api/v1/custom-attributes/values",
			body:     `{"subjectKind":"endpoint","deviceId":"` + device + `","definitionId":"` + otherDevice + `","value":"a"}`,
			want:     []Target{{Kind: TargetEndpoint, ID: first}},
		},
		{
			name:     "custom attribute enrolment value",
			routeKey: "PUT /api/v1/custom-attributes/values",
			body:     `{"subjectKind":"enrolment","deviceId":"` + device + `","definitionId":"` + otherDevice + `","value":"a"}`,
			want:     []Target{{Kind: TargetEnrolment, ID: first}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if plan := PlanRoute(Route{Key: test.routeKey, Governed: true}); plan.Outcome != CheckBody {
				t.Fatalf("plan = %+v, want CheckBody", plan)
			}
			got, ok := ExtractBodyTargets(test.routeKey, []byte(test.body))
			if !ok {
				t.Fatalf("ExtractBodyTargets(%s) rejected valid body", test.routeKey)
			}
			if len(got) != len(test.want) {
				t.Fatalf("targets = %+v, want %+v", got, test.want)
			}
			for i := range got {
				if got[i] != test.want[i] {
					t.Fatalf("target[%d] = %+v, want %+v", i, got[i], test.want[i])
				}
			}
		})
	}

	for _, bad := range []struct {
		name     string
		routeKey string
		body     string
	}{
		{"unknown route", "POST /api/v1/policy", `{"deviceIds":["` + device + `"]}`},
		{"empty body", "POST /api/v1/device-retirements", ``},
		{"empty array", "POST /api/v1/device-retirements", `{"deviceIds":[]}`},
		{"nil uuid", "POST /api/v1/device-retirements", `{"deviceIds":["00000000-0000-0000-0000-000000000000"]}`},
		{"uppercase uuid", "POST /api/v1/device-retirements", `{"deviceIds":["6F9619FF-8B86-4D01-B42D-00C04FC964FF"]}`},
		{"duplicate key", "POST /api/v1/device-retirements", `{"deviceIds":["` + device + `"],"deviceIds":["` + otherDevice + `"]}`},
		{"case fold key collision", "POST /api/v1/device-retirements", `{"deviceIds":["` + device + `"],"DeviceIds":["` + otherDevice + `"]}`},
		{"both endpoint and group selectors", "POST /api/v1/operations", `{"targetEndpointIds":["` + device + `"],"targetGroup":{"groupId":"` + groupID + `","revision":1}}`},
		{"neither endpoint nor group selector", "POST /api/v1/operations", `{"command":"brew_upgrade"}`},
		{"zero group revision", "POST /api/v1/operations", `{"targetGroup":{"groupId":"` + groupID + `","revision":0}}`},
		{"float group revision", "POST /api/v1/operations", `{"targetGroup":{"groupId":"` + groupID + `","revision":1.0}}`},
		{"overflow group revision", "POST /api/v1/operations", `{"targetGroup":{"groupId":"` + groupID + `","revision":9223372036854775808}}`},
		{"extra field in group target", "POST /api/v1/operations", `{"targetGroup":{"groupId":"` + groupID + `","revision":1,"extra":true}}`},
		{"unknown removal target kind", "POST /api/v1/mdm/apps-catalogue/removals", `{"targetKind":"fleet","targetId":"` + groupID + `"}`},
		{"unknown custom attribute subject kind", "PUT /api/v1/custom-attributes/values", `{"subjectKind":"group","deviceId":"` + groupID + `"}`},
	} {
		t.Run("rejects "+bad.name, func(t *testing.T) {
			if targets, ok := ExtractBodyTargets(bad.routeKey, []byte(bad.body)); ok || len(targets) != 0 {
				t.Fatalf("ExtractBodyTargets(%s) = (%+v, %v), want rejection", bad.name, targets, ok)
			}
		})
	}

	one := []Target{{Kind: TargetEndpoint, ID: first}}
	if got := DecideTargets(one, Verdict{Restricted: true, Admitted: true}); got != Pass {
		t.Fatalf("DecideTargets admitted = %d, want Pass", got)
	}
	if got := DecideTargets(one, Verdict{Restricted: true, Admitted: false}); got != Refuse {
		t.Fatalf("DecideTargets denied = %d, want Refuse", got)
	}
	if got := DecideTargets(nil, Verdict{Restricted: true, Admitted: true}); got != Refuse {
		t.Fatalf("DecideTargets empty targets = %d, want Refuse", got)
	}
	if got := DecideTargets(nil, Verdict{Restricted: false, Admitted: false}); got != Pass {
		t.Fatalf("DecideTargets unscoped = %d, want Pass", got)
	}
}

// Stored operation, campaign and schedule read/mutation routes narrow into the
// service transaction so each service resolves the stored targets and enforces
// permitted reads and all-affected-devices mutations.
func TestStoredOperationCampaignAndScheduleRoutesNarrowToService(t *testing.T) {
	for _, routeKey := range []string{
		"GET /api/v1/operations",
		"GET /api/v1/operations/{operationId}",
		"POST /api/v1/operations/{operationId}/cancel",
		"GET /api/v1/operation-campaigns",
		"GET /api/v1/operation-campaigns/{campaignId}",
		"POST /api/v1/operation-campaigns/{campaignId}/cancel",
		"POST /api/v1/operation-campaigns/{campaignId}/promote",
		"POST /api/v1/operation-campaigns/{campaignId}/stop-remaining",
		"GET /api/v1/operation-schedules",
		"GET /api/v1/operation-schedules/{scheduleId}",
		"POST /api/v1/operation-schedules/{scheduleId}/cancel",
		"POST /api/v1/operation-schedules/{scheduleId}/maintenance-override",
	} {
		t.Run(routeKey, func(t *testing.T) {
			plan := PlanRoute(Route{Key: routeKey, Governed: true})
			if plan.Outcome != Narrow {
				t.Fatalf("PlanRoute(%s) = %+v, want Narrow", routeKey, plan)
			}
			if got := Decide(plan, Verdict{Restricted: true, Admitted: false}); got != Narrow {
				t.Fatalf("scoped Decide(%s) = %d, want Narrow", routeKey, got)
			}
			if got := Decide(plan, Verdict{Restricted: true, Forbidden: true}); got != Refuse {
				t.Fatalf("forbidden Decide(%s) = %d, want Refuse", routeKey, got)
			}
			if got := Decide(plan, Verdict{Restricted: false}); got != Pass {
				t.Fatalf("unscoped Decide(%s) = %d, want Pass", routeKey, got)
			}
		})
	}
}

func TestScopedPackageCatalogueRoutesNarrowAndFleetEditsRefuse(t *testing.T) {
	for _, routeKey := range []string{
		"GET /api/v1/mdm/package-catalogue",
		"GET /api/v1/mdm/package-catalogue/items/{itemId}",
		"GET /api/v1/mdm/package-catalogue/items/{itemId}/assignment-status",
		"POST /api/v1/mdm/package-catalogue/items/{itemId}/delivery-retries",
		"POST /api/v1/mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/retry",
		"GET /api/v1/mdm/package-catalogue/items/{itemId}/mac-requests",
		"GET /api/v1/mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/output",
	} {
		t.Run("narrow "+routeKey, func(t *testing.T) {
			plan := PlanRoute(Route{Key: routeKey, Governed: true})
			if plan.Outcome != Narrow {
				t.Fatalf("PlanRoute(%s) = %+v, want Narrow", routeKey, plan)
			}
			if got := Decide(plan, Verdict{Restricted: true, Admitted: false}); got != Narrow {
				t.Fatalf("scoped Decide(%s) = %d, want Narrow", routeKey, got)
			}
			if got := Decide(plan, Verdict{Restricted: true, Forbidden: true}); got != Refuse {
				t.Fatalf("forbidden Decide(%s) = %d, want Refuse", routeKey, got)
			}
			if got := Decide(plan, Verdict{Restricted: false}); got != Pass {
				t.Fatalf("unscoped Decide(%s) = %d, want Pass", routeKey, got)
			}
		})
	}
	for _, routeKey := range []string{
		"POST /api/v1/mdm/package-catalogue/items",
		"POST /api/v1/mdm/package-catalogue/items/{itemId}/assignments",
		"POST /api/v1/mdm/package-catalogue/items/{itemId}/assignments/{assignmentId}/withdrawal",
		"POST /api/v1/mdm/package-catalogue/items/{itemId}/self-service-offers",
		"POST /api/v1/mdm/package-catalogue/items/{itemId}/self-service-offers/{offerId}/withdrawal",
		"POST /api/v1/mdm/package-catalogue/items/{itemId}/rename",
		"POST /api/v1/mdm/package-catalogue/items/{itemId}/reconciliation",
		"GET /api/v1/mdm/package-catalogue/items/{itemId}/assignments",
	} {
		t.Run("fleet "+routeKey, func(t *testing.T) {
			plan := PlanRoute(Route{Key: routeKey, Governed: true})
			if plan.Outcome != Refuse {
				t.Fatalf("PlanRoute(%s) = %+v, want Refuse", routeKey, plan)
			}
		})
	}
}
