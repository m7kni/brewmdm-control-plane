package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

const (
	scopedDevice      = "1b4e28ba-2fa1-41d2-883f-0016d3cca427"
	otherScopedDevice = "3c6f39cb-3fb2-42e3-9940-1127e4ddb538"
	scopedGroup       = "4d704adc-40c3-43f4-aa51-2238f5eec649"
)

type deviceGroupScopeFake struct {
	restricted bool
	forbidden  bool
	readable   map[string]bool
	inScope    map[string]bool
	err        error
	calls      int
	ops        []auth.Operation
	targets    []devicescope.Target
}

func (fake *deviceGroupScopeFake) DeviceGroupScope(_ context.Context, token []byte, op auth.Operation, targets ...devicescope.Target) (devicescope.Verdict, error) {
	if len(token) == 0 {
		return devicescope.Verdict{}, errors.New("boundary passed no session token")
	}
	fake.calls++
	fake.ops = append(fake.ops, op)
	if len(targets) == 0 {
		fake.targets = append(fake.targets, devicescope.Target{})
	} else {
		fake.targets = append(fake.targets, targets...)
	}
	if fake.err != nil {
		return devicescope.Verdict{}, fake.err
	}
	admitted := len(targets) > 0
	var failed []devicescope.Target
	for _, target := range targets {
		if !fake.inScope[target.ID.String()] {
			admitted = false
			failed = append(failed, target)
		}
	}
	forbidden := fake.forbidden && !admitted
	if !admitted && len(targets) > 0 && fake.readable != nil {
		allReadable := true
		for _, target := range targets {
			if !fake.readable[target.ID.String()] {
				allReadable = false
				break
			}
		}
		forbidden = allReadable
	}
	var reported []devicescope.Target
	if forbidden {
		reported = failed
	}
	return devicescope.Verdict{Restricted: fake.restricted, Admitted: admitted, Forbidden: forbidden, FailedTargets: reported}, nil
}

// scopedTestRouter mounts both boundaries in the order NewRouter does, over
// handlers that answer 418 so a pass is unmistakable, and say whether the
// request reached them narrowed.
func scopedTestRouter(t *testing.T, resolver DeviceGroupScopeResolver) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	var registry routeAuthorityRegistry
	router.Use(routeAuthorityBoundary(router, &registry))
	router.Use(deviceGroupScopeBoundary(resolver))
	served := func(writer http.ResponseWriter, request *http.Request) {
		if devicescope.Narrowed(request.Context()) {
			writer.Header().Set("X-Fixture-Narrowed", "true")
		}
		var body []byte
		if request.Body != nil {
			body, _ = io.ReadAll(request.Body)
		}
		writer.WriteHeader(http.StatusTeapot)
		_, _ = writer.Write(body)
	}
	manifest := map[string]routeAuthority{
		"GET /api/v1/devices":                                      needs(authz.FleetRead),
		"GET /api/v1/devices/{deviceId}":                           needs(authz.FleetRead),
		"GET /api/v1/devices/{deviceId}/messages":                  needs(authz.OperationsRead),
		"POST /api/v1/device-messages/{targetKind}/{targetId}":     needs(authz.OperationsCreate),
		"PUT /api/v1/devices/{deviceId}/update-ring":               needs(authz.FleetRingManage),
		"GET /api/v1/mdm/enrolments":                               needs(authz.FleetRead),
		"POST /api/v1/mdm/enrolments/{enrolmentId}/lost-mode":      needs(authz.MDMLostModeManage),
		"POST /api/v1/devices/{deviceId}/revoke":                   administrative(),
		"GET /api/v1/policy":                                       needs(authz.PolicyRead),
		"GET /api/v1/device-groups":                                needs(authz.DeviceGroupsRead),
		"GET /api/v1/device-groups/{groupId}":                      needs(authz.DeviceGroupsRead),
		"GET /api/v1/device-groups/{groupId}/revisions/{revision}": needs(authz.DeviceGroupsRead),
		"GET /api/v1/device-groups/{groupId}/rule":                 needs(authz.DeviceGroupsRead),
		"DELETE /api/v1/device-groups/{groupId}":                   needs(authz.DeviceGroupsManage),
		"PUT /api/v1/device-groups/{groupId}/members":              needs(authz.DeviceGroupsManage),
		"PUT /api/v1/device-groups/{groupId}/diagnostics-levels":   needs(authz.DiagnosticsManage),
		"PUT /api/v1/mdm/device-groups/{groupId}/layer-priority":   needs(authz.OperationsCreate),
		"PUT /api/v1/version-locks/group-locks/{groupId}":          needs(authz.PolicyActivate),
		"POST /api/v1/device-retirements":                          needs(authz.DeviceRevoke),
		"POST /api/v1/operations":                                  needs(authz.OperationsCreate),
		"POST /api/v1/mdm/apps-catalogue/removals":                 needs(authz.DeviceDestructive),
		"PUT /api/v1/custom-attributes/values":                     needs(authz.CustomAttributesManage),
		"GET /api/v1/scope-fixture/session":                        anySession,
	}
	for key := range manifest {
		method, pattern, _ := strings.Cut(key, " ")
		router.Method(method, pattern, http.HandlerFunc(served))
	}
	compiled, err := compileRouteAuthority(router, manifest)
	if err != nil {
		t.Fatal(err)
	}
	registry = compiled
	return router
}

func scopedRequest(method, target string, withSession bool) *http.Request {
	request := httptest.NewRequest(method, target, nil)
	if withSession {
		metadataCookies(request)
	}
	return request
}

// A person whose role assignment is scoped to device groups sees and acts on
// devices in scope, gets not found for any other device, and is refused every
// fleet-wide object; the device lists are served narrowed, so their queries
// filter to the scope.
func TestDeviceGroupScopeHidesOutOfScopeDevicesAndRefusesFleetWideObjects(t *testing.T) {
	outside := uuid.NewString()
	for _, test := range []struct {
		name, method, target string
		want                 int
		lookup, narrowed     bool
	}{
		{"device in scope", http.MethodGet, "/api/v1/devices/" + scopedDevice, http.StatusTeapot, true, false},
		{"messages in scope", http.MethodGet, "/api/v1/devices/" + scopedDevice + "/messages", http.StatusTeapot, true, false},
		{"messages out of scope", http.MethodGet, "/api/v1/devices/" + outside + "/messages", http.StatusNotFound, true, false},
		{"send to a device in scope", http.MethodPost, "/api/v1/device-messages/device/" + scopedDevice, http.StatusTeapot, true, false},
		{"send to a device out of scope", http.MethodPost, "/api/v1/device-messages/device/" + outside, http.StatusNotFound, true, false},
		{"send to a group", http.MethodPost, "/api/v1/device-messages/group/" + scopedDevice, http.StatusForbidden, true, false},
		{"device out of scope", http.MethodGet, "/api/v1/devices/" + outside, http.StatusNotFound, true, false},
		{"device action out of scope", http.MethodPut, "/api/v1/devices/" + outside + "/update-ring", http.StatusNotFound, true, false},
		{"structural device action out of scope", http.MethodPost, "/api/v1/devices/" + outside + "/revoke", http.StatusNotFound, true, false},
		{"enrolment action in scope", http.MethodPost, "/api/v1/mdm/enrolments/" + scopedDevice + "/lost-mode", http.StatusTeapot, true, false},
		{"enrolment action out of scope", http.MethodPost, "/api/v1/mdm/enrolments/" + outside + "/lost-mode", http.StatusNotFound, true, false},
		{"malformed device id", http.MethodGet, "/api/v1/devices/not-a-device", http.StatusNotFound, true, false},
		{"fleet-wide read", http.MethodGet, "/api/v1/policy", http.StatusForbidden, true, false},
		{"bulk device action", http.MethodPost, "/api/v1/device-retirements", http.StatusForbidden, true, false},
		{"device list is narrowed", http.MethodGet, "/api/v1/devices", http.StatusTeapot, true, true},
		{"enrolment list is narrowed", http.MethodGet, "/api/v1/mdm/enrolments", http.StatusTeapot, true, true},
		{"session route", http.MethodGet, "/api/v1/scope-fixture/session", http.StatusTeapot, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := &deviceGroupScopeFake{restricted: true, inScope: map[string]bool{scopedDevice: true}}
			response := httptest.NewRecorder()
			scopedTestRouter(t, fake).ServeHTTP(response, scopedRequest(test.method, test.target, true))
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.want, response.Body)
			}
			if (len(fake.targets) == 1) != test.lookup {
				t.Fatalf("scope lookups = %d, want lookup %t", len(fake.targets), test.lookup)
			}
			if narrowed := response.Header().Get("X-Fixture-Narrowed") == "true"; narrowed != test.narrowed {
				t.Fatalf("narrowed = %t, want %t", narrowed, test.narrowed)
			}
		})
	}
}

// The lookup names the device the route acts on, by kind.
func TestDeviceGroupScopeLooksUpTheRoutedDevice(t *testing.T) {
	fake := &deviceGroupScopeFake{restricted: true}
	router := scopedTestRouter(t, fake)
	router.ServeHTTP(httptest.NewRecorder(), scopedRequest(http.MethodGet, "/api/v1/devices/"+scopedDevice, true))
	router.ServeHTTP(httptest.NewRecorder(), scopedRequest(http.MethodPost, "/api/v1/mdm/enrolments/"+scopedDevice+"/lost-mode", true))
	want := []devicescope.Target{{Kind: devicescope.TargetEndpoint, ID: uuid.MustParse(scopedDevice)}, {Kind: devicescope.TargetEnrolment, ID: uuid.MustParse(scopedDevice)}}
	if len(fake.targets) != 2 || fake.targets[0] != want[0] || fake.targets[1] != want[1] {
		t.Fatalf("targets = %+v, want %+v", fake.targets, want)
	}
}

// A scope only narrows: an unscoped person, a bearer credential and a request
// without a session reach the handler unchanged.
func TestDeviceGroupScopeLeavesUnscopedAndNonSessionRequestsAlone(t *testing.T) {
	outside := "/api/v1/devices/" + uuid.NewString()
	unscoped := &deviceGroupScopeFake{}
	for _, target := range []string{outside, "/api/v1/policy", "/api/v1/devices"} {
		response := httptest.NewRecorder()
		scopedTestRouter(t, unscoped).ServeHTTP(response, scopedRequest(http.MethodGet, target, true))
		if response.Code != http.StatusTeapot || response.Header().Get("X-Fixture-Narrowed") != "" {
			t.Fatalf("unscoped %s = %d narrowed=%q", target, response.Code, response.Header().Get("X-Fixture-Narrowed"))
		}
	}
	scoped := &deviceGroupScopeFake{restricted: true}
	bearer := scopedRequest(http.MethodGet, outside, false)
	bearer.Header.Set("Authorization", "Bearer fixture")
	for name, request := range map[string]*http.Request{"bearer": bearer, "no session": scopedRequest(http.MethodGet, outside, false)} {
		response := httptest.NewRecorder()
		scopedTestRouter(t, scoped).ServeHTTP(response, request)
		if response.Code != http.StatusTeapot {
			t.Fatalf("%s = %d", name, response.Code)
		}
	}
	if len(scoped.targets) != 0 {
		t.Fatalf("non-session requests looked up a scope: %+v", scoped.targets)
	}
	mixed := scopedRequest(http.MethodGet, outside, true)
	mixed.Header.Set("Authorization", "Bearer fixture")
	response := httptest.NewRecorder()
	scopedTestRouter(t, scoped).ServeHTTP(response, mixed)
	if response.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope device with mixed credentials = %d, want 404", response.Code)
	}
}

func TestDeviceGroupScopeAppliesToCookieSessionWithAuthorization(t *testing.T) {
	router := chi.NewRouter()
	var registry routeAuthorityRegistry
	scope := &deviceGroupScopeFake{restricted: true}
	router.Use(routeAuthorityBoundary(router, &registry))
	router.Use(deviceGroupScopeBoundary(scope))
	routes := ownerEnrollmentRoutes{sessions: metadataSessionStub{}}
	serve := func(w http.ResponseWriter, r *http.Request) {
		if _, ok := routes.authorizeRequest(w, r); ok {
			w.WriteHeader(http.StatusNoContent)
		}
	}
	const install = "/api/v1/mdm/package-catalogue/items/{itemId}/install"
	const user = "/api/v1/access/users/{userId}/lifecycle"
	router.Post(install, serve)
	router.Post(user, serve)
	compiled, err := compileRouteAuthority(router, map[string]routeAuthority{
		"POST " + install: needs(authz.OperationsCreate),
		"POST " + user:    needs(authz.AccessMutate),
	})
	if err != nil {
		t.Fatal(err)
	}
	registry = compiled
	for _, tc := range []struct{ method, target, body string }{
		{http.MethodPost, strings.Replace(install, "{itemId}", uuid.NewString(), 1), `{"enrolmentId":"` + scopedDevice + `"}`},
		{http.MethodPost, strings.Replace(user, "{userId}", uuid.NewString(), 1), `{"action":"disable"}`},
	} {
		for _, mixed := range []bool{false, true} {
			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
			metadataCookies(req)
			req.Header.Set("Content-Type", "application/json")
			if mixed {
				req.Header.Set("Authorization", "Bearer fixture")
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s mixed=%t: got %d, want 403", tc.method, mixed, rec.Code)
			}
		}
	}
}

// An unreadable scope fails closed.
func TestDeviceGroupScopeFailsClosedWhenTheScopeIsUnreadable(t *testing.T) {
	fake := &deviceGroupScopeFake{err: errors.New("scope store down")}
	response := httptest.NewRecorder()
	scopedTestRouter(t, fake).ServeHTTP(response, scopedRequest(http.MethodGet, "/api/v1/devices/"+scopedDevice, true))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", response.Code)
	}
}

// A scoped person may invoke a bulk device action when every named target is
// inside their scope, and is refused when any target lies outside it (#2927).
func TestDeviceGroupScopeAdmitsInScopeBulkDeviceRetirement(t *testing.T) {
	body := `{"deviceIds":["` + scopedDevice + `"]}`
	fake := &deviceGroupScopeFake{restricted: true, inScope: map[string]bool{scopedDevice: true}}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/device-retirements", strings.NewReader(body))
	metadataCookies(request)
	response := httptest.NewRecorder()
	scopedTestRouter(t, fake).ServeHTTP(response, request)
	if response.Code != http.StatusTeapot {
		t.Fatalf("in-scope bulk retirement status = %d, want 418: %s", response.Code, response.Body)
	}
	if response.Body.String() != body {
		t.Fatalf("downstream handler body = %q, want %q", response.Body.String(), body)
	}
}

// Group-scoped path actions and body-targeted bulk/group actions admit a scoped
// caller only when every target is inside scope, preserve the exact request
// body to the downstream handler, keep fleet-wide group routes refused, and
// leave unscoped callers untouched (#2927).
func TestDeviceGroupScopeBulkAndGroupActions(t *testing.T) {
	outsideDevice := uuid.NewString()
	outsideGroup := uuid.NewString()
	inScope := map[string]bool{
		scopedDevice:      true,
		otherScopedDevice: true,
		scopedGroup:       true,
	}

	for _, test := range []struct {
		name, method, target, body string
		want                       int
	}{
		{
			name:   "in-scope path group diagnostics action passes",
			method: http.MethodPut,
			target: "/api/v1/device-groups/" + scopedGroup + "/diagnostics-levels",
			want:   http.StatusTeapot,
		},
		{
			name:   "out-of-scope path group diagnostics action is refused",
			method: http.MethodPut,
			target: "/api/v1/device-groups/" + outsideGroup + "/diagnostics-levels",
			want:   http.StatusForbidden,
		},
		{
			name:   "in-scope path group layer priority passes",
			method: http.MethodPut,
			target: "/api/v1/mdm/device-groups/" + scopedGroup + "/layer-priority",
			want:   http.StatusTeapot,
		},
		{
			name:   "in-scope path group version lock passes",
			method: http.MethodPut,
			target: "/api/v1/version-locks/group-locks/" + scopedGroup,
			want:   http.StatusTeapot,
		},
		{
			name:   "permitted group summary passes",
			method: http.MethodGet,
			target: "/api/v1/device-groups/" + scopedGroup,
			want:   http.StatusTeapot,
		},
		{
			name:   "out-of-scope group summary hides as not found",
			method: http.MethodGet,
			target: "/api/v1/device-groups/" + outsideGroup,
			want:   http.StatusNotFound,
		},
		{
			name:   "permitted group revision passes",
			method: http.MethodGet,
			target: "/api/v1/device-groups/" + scopedGroup + "/revisions/2",
			want:   http.StatusTeapot,
		},
		{
			name:   "out-of-scope group revision hides as not found",
			method: http.MethodGet,
			target: "/api/v1/device-groups/" + outsideGroup + "/revisions/2",
			want:   http.StatusNotFound,
		},
		{
			name:   "group rule definition stays refused even for an assigned scope group",
			method: http.MethodGet,
			target: "/api/v1/device-groups/" + scopedGroup + "/rule",
			want:   http.StatusForbidden,
		},
		{
			name:   "group deletion stays refused even for an assigned scope group",
			method: http.MethodDelete,
			target: "/api/v1/device-groups/" + scopedGroup,
			want:   http.StatusForbidden,
		},
		{
			name:   "group membership edit stays refused even for an assigned scope group",
			method: http.MethodPut,
			target: "/api/v1/device-groups/" + scopedGroup + "/members",
			want:   http.StatusForbidden,
		},
		{
			name:   "bulk retirement with two in-scope devices passes",
			method: http.MethodPost,
			target: "/api/v1/device-retirements",
			body:   `{"deviceIds":["` + scopedDevice + `","` + otherScopedDevice + `"]}`,
			want:   http.StatusTeapot,
		},
		{
			name:   "bulk retirement mixing one out-of-scope device is refused",
			method: http.MethodPost,
			target: "/api/v1/device-retirements",
			body:   `{"deviceIds":["` + scopedDevice + `","` + outsideDevice + `"]}`,
			want:   http.StatusForbidden,
		},
		{
			name:   "bulk retirement with duplicate JSON keys is refused",
			method: http.MethodPost,
			target: "/api/v1/device-retirements",
			body:   `{"deviceIds":["` + outsideDevice + `"],"deviceIds":["` + scopedDevice + `"]}`,
			want:   http.StatusForbidden,
		},
		{
			name:   "bulk retirement with empty list is refused",
			method: http.MethodPost,
			target: "/api/v1/device-retirements",
			body:   `{"deviceIds":[]}`,
			want:   http.StatusForbidden,
		},
		{
			name:   "operations targeting in-scope group revision passes",
			method: http.MethodPost,
			target: "/api/v1/operations",
			body:   `{"command":"brew_upgrade","targetGroup":{"groupId":"` + scopedGroup + `","revision":2}}`,
			want:   http.StatusTeapot,
		},
		{
			name:   "operations targeting out-of-scope group revision is refused",
			method: http.MethodPost,
			target: "/api/v1/operations",
			body:   `{"command":"brew_upgrade","targetGroup":{"groupId":"` + outsideGroup + `","revision":1}}`,
			want:   http.StatusForbidden,
		},
		{
			name:   "managed app removal targeting in-scope group passes",
			method: http.MethodPost,
			target: "/api/v1/mdm/apps-catalogue/removals",
			body:   `{"bundleIdentifier":"com.example.app","targetKind":"group","targetId":"` + scopedGroup + `"}`,
			want:   http.StatusTeapot,
		},
		{
			name:   "managed app removal targeting out-of-scope group is refused",
			method: http.MethodPost,
			target: "/api/v1/mdm/apps-catalogue/removals",
			body:   `{"bundleIdentifier":"com.example.app","targetKind":"group","targetId":"` + outsideGroup + `"}`,
			want:   http.StatusForbidden,
		},
		{
			name:   "custom attribute value on in-scope endpoint passes",
			method: http.MethodPut,
			target: "/api/v1/custom-attributes/values",
			body:   `{"subjectKind":"endpoint","deviceId":"` + scopedDevice + `","definitionId":"` + otherScopedDevice + `","value":"ok"}`,
			want:   http.StatusTeapot,
		},
		{
			name:   "custom attribute value on out-of-scope endpoint is refused",
			method: http.MethodPut,
			target: "/api/v1/custom-attributes/values",
			body:   `{"subjectKind":"endpoint","deviceId":"` + outsideDevice + `","definitionId":"` + otherScopedDevice + `","value":"ok"}`,
			want:   http.StatusForbidden,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := &deviceGroupScopeFake{restricted: true, inScope: inScope}
			request := httptest.NewRequest(test.method, test.target, strings.NewReader(test.body))
			metadataCookies(request)
			response := httptest.NewRecorder()
			scopedTestRouter(t, fake).ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.want, response.Body)
			}
			if test.want == http.StatusTeapot && response.Body.String() != test.body {
				t.Fatalf("handler body = %q, want %q", response.Body.String(), test.body)
			}
		})
	}

	// An unscoped caller passes CheckBody routes untouched with one restriction
	// check and without buffering or inspecting the body.
	unscoped := &deviceGroupScopeFake{}
	unscopedBody := `not-json-for-handler-to-reject`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/device-retirements", strings.NewReader(unscopedBody))
	metadataCookies(request)
	response := httptest.NewRecorder()
	scopedTestRouter(t, unscoped).ServeHTTP(response, request)
	if response.Code != http.StatusTeapot || response.Body.String() != unscopedBody || unscoped.calls != 1 {
		t.Fatalf("unscoped bulk = status %d body %q calls %d, want 418 verbatim with 1 lookup", response.Code, response.Body.String(), unscoped.calls)
	}
}

func TestDeviceGroupScopeBoundaryPassesOperationAndDistinguishesForbiddenFromHidden(t *testing.T) {
	outside := uuid.NewString()
	// When the target is readable by another assignment (e.g. fleet-wide
	// Auditor + Lab Operator) but uncovered for the mutation, Forbidden=true
	// returns 403 rather than hiding the known device as 404.
	forbiddenFake := &deviceGroupScopeFake{restricted: true, forbidden: true}
	resp := httptest.NewRecorder()
	scopedTestRouter(t, forbiddenFake).ServeHTTP(resp, scopedRequest(http.MethodPut, "/api/v1/devices/"+outside+"/update-ring", true))
	if resp.Code != http.StatusForbidden {
		t.Fatalf("readable-but-forbidden device action status = %d, want 403: %s", resp.Code, resp.Body)
	}
	if len(forbiddenFake.ops) != 1 || forbiddenFake.ops[0].Key != "PUT /api/v1/devices/{deviceId}/update-ring" || len(forbiddenFake.ops[0].AnyOf) != 1 {
		t.Fatalf("operation passed to resolver = %+v, want compiled route operation", forbiddenFake.ops)
	}

	// When the target is unreadable, Forbidden=false hides it as 404.
	hiddenFake := &deviceGroupScopeFake{restricted: true, forbidden: false}
	respHidden := httptest.NewRecorder()
	scopedTestRouter(t, hiddenFake).ServeHTTP(respHidden, scopedRequest(http.MethodPut, "/api/v1/devices/"+outside+"/update-ring", true))
	if respHidden.Code != http.StatusNotFound {
		t.Fatalf("unreadable device action status = %d, want 404: %s", respHidden.Code, respHidden.Body)
	}
}

// Moving a device out of scope refreshes list/group reads and atomically
// refuses a mixed batch. Failed targets are named ONLY when every target in
// the batch is readable; otherwise hidden and missing targets return the exact
// same redacted refusal (#86 AC2/AC3).
func TestDeviceGroupScopeMoveAndBatchFailureRedaction(t *testing.T) {
	outside := uuid.NewString()
	missing := uuid.NewString()
	fake := &deviceGroupScopeFake{
		restricted: true,
		inScope:    map[string]bool{scopedDevice: true, otherScopedDevice: true, scopedGroup: true},
		readable:   map[string]bool{scopedDevice: true, otherScopedDevice: true},
	}
	router := scopedTestRouter(t, fake)

	// Group selector list is narrowed for scoped callers.
	groupList := httptest.NewRecorder()
	router.ServeHTTP(groupList, scopedRequest(http.MethodGet, "/api/v1/device-groups", true))
	if groupList.Code != http.StatusTeapot || groupList.Header().Get("X-Fixture-Narrowed") != "true" {
		t.Fatalf("group list = %d narrowed=%q, want 418 narrowed", groupList.Code, groupList.Header().Get("X-Fixture-Narrowed"))
	}

	// Both devices in scope: batch write passes before the move.
	batchBody := `{"command":"brew_upgrade","targetEndpointIds":["` + scopedDevice + `","` + otherScopedDevice + `"]}`
	before := httptest.NewRequest(http.MethodPost, "/api/v1/operations", strings.NewReader(batchBody))
	metadataCookies(before)
	recBefore := httptest.NewRecorder()
	router.ServeHTTP(recBefore, before)
	if recBefore.Code != http.StatusTeapot {
		t.Fatalf("batch before move = %d, want 418: %s", recBefore.Code, recBefore.Body)
	}

	// Move otherScopedDevice out of scope (and out of readable targets):
	// mixed batch is atomically refused and does NOT leak the moved ID.
	delete(fake.inScope, otherScopedDevice)
	delete(fake.readable, otherScopedDevice)
	afterHidden := httptest.NewRequest(http.MethodPost, "/api/v1/operations", strings.NewReader(batchBody))
	metadataCookies(afterHidden)
	recHidden := httptest.NewRecorder()
	router.ServeHTTP(recHidden, afterHidden)

	missingBody := `{"command":"brew_upgrade","targetEndpointIds":["` + scopedDevice + `","` + missing + `"]}`
	afterMissing := httptest.NewRequest(http.MethodPost, "/api/v1/operations", strings.NewReader(missingBody))
	metadataCookies(afterMissing)
	recMissing := httptest.NewRecorder()
	router.ServeHTTP(recMissing, afterMissing)
	if recHidden.Code != http.StatusForbidden || recMissing.Code != http.StatusForbidden {
		t.Fatalf("after move hidden=%d missing=%d, want 403", recHidden.Code, recMissing.Code)
	}
	if strings.Contains(recHidden.Body.String(), otherScopedDevice) || strings.Contains(recMissing.Body.String(), missing) {
		t.Fatalf("unreadable/missing batch leaked target id: hidden=%s missing=%s", recHidden.Body, recMissing.Body)
	}

	// When EVERY target in the batch IS readable (e.g. Fleet Auditor + Lab
	// Operator), the refusal names only the uncovered target(s).
	fake.readable[otherScopedDevice] = true
	fake.readable[outside] = true
	afterReadable := httptest.NewRequest(http.MethodPost, "/api/v1/operations", strings.NewReader(batchBody))
	metadataCookies(afterReadable)
	recReadable := httptest.NewRecorder()
	router.ServeHTTP(recReadable, afterReadable)
	if recReadable.Code != http.StatusForbidden {
		t.Fatalf("readable mixed batch = %d, want 403", recReadable.Code)
	}
	if !strings.Contains(recReadable.Body.String(), otherScopedDevice) || strings.Contains(recReadable.Body.String(), scopedDevice) {
		t.Fatalf("readable mixed batch cause = %s, want failed target %s only", recReadable.Body, otherScopedDevice)
	}

	// If even one target in the batch is unreadable, redact ALL failed targets.
	mixedWithHidden := `{"command":"brew_upgrade","targetEndpointIds":["` + scopedDevice + `","` + otherScopedDevice + `","` + missing + `"]}`
	reqRedacted := httptest.NewRequest(http.MethodPost, "/api/v1/operations", strings.NewReader(mixedWithHidden))
	metadataCookies(reqRedacted)
	recRedacted := httptest.NewRecorder()
	router.ServeHTTP(recRedacted, reqRedacted)
	if recRedacted.Code != http.StatusForbidden || strings.Contains(recRedacted.Body.String(), otherScopedDevice) || strings.Contains(recRedacted.Body.String(), missing) {
		t.Fatalf("batch containing an unreadable target must redact all targets: %d %s", recRedacted.Code, recRedacted.Body)
	}
}
