package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

const (
	summaryGroupID    = "123e4567-e89b-42d3-a456-426614174101"
	summaryEndpointID = "123e4567-e89b-42d3-a456-426614174102"
	summaryEnrolment  = "123e4567-e89b-42d3-a456-426614174103"
)

type groupSummaryRouteStub struct{ deviceGroupRuleServiceStub }

func (groupSummaryRouteStub) List(context.Context, groups.ListInput) (groups.Page, error) {
	return groups.Page{Items: []groups.Group{{ID: summaryGroupID, Name: "Mixed", Kind: groups.KindDynamic, CurrentRevision: 3, MemberCount: 2, EndpointCount: 1}}}, nil
}

func (groupSummaryRouteStub) ReadRevision(context.Context, string, string, string, uint64) (groups.Revision, error) {
	return groups.Revision{GroupID: summaryGroupID, Revision: 3, EndpointIDs: []string{summaryEndpointID}, AgentlessEnrolmentIDs: []string{summaryEnrolment}, MDMMembers: []groups.MDMMember{{EnrolmentID: summaryEnrolment, Source: groups.MemberSourceMDM}}}, nil
}

func TestDeviceGroupSummaryOpenAPI(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	addDeviceGroupOpenAPI(document)
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	group := schemas["DeviceGroupV1"].(map[string]any)
	for _, key := range []string{"kind", "currentRevision", "memberCount", "endpointCount"} {
		if !slices.Contains(group["required"].([]string), key) || group["properties"].(map[string]any)[key] == nil {
			t.Fatalf("group summary contract does not require %s", key)
		}
	}
	revision := schemas["DeviceGroupRevisionV1"].(map[string]any)
	if !slices.Contains(revision["required"].([]string), "mdmMembers") {
		t.Fatal("revision contract does not require mdmMembers")
	}
	mdmMembers := revision["properties"].(map[string]any)["mdmMembers"].(map[string]any)
	member := mdmMembers["items"].(map[string]any)
	if member["additionalProperties"] != false || !slices.Contains(member["required"].([]string), "source") || member["properties"].(map[string]any)["source"].(map[string]any)["const"] != "mdm" {
		t.Fatalf("MDM-only members must have a closed shape and an exact source: %v", member)
	}
	paths := document["paths"].(map[string]any)
	read := paths["/api/v1/device-groups/{groupId}"].(map[string]any)["get"].(map[string]any)
	response := read["responses"].(map[string]any)["200"].(map[string]any)
	headers := response["headers"].(map[string]any)
	incomplete, ok := headers["BrewMDM-Endpoint-Members-Incomplete"].(map[string]any)
	if !ok || incomplete["required"] == true || incomplete["schema"].(map[string]any)["const"] != "true" {
		t.Fatalf("current group read must describe the optional display-only incomplete header: %v", headers)
	}
}

func serveGroupRead(t *testing.T, service DeviceGroupService, path string, responseLimit uint64, change func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	router := chi.NewRouter()
	if err := MountDeviceGroupRoutes(router, DeviceGroupRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}},
		Service:  service, ExpectedOrigin: "https://control.example.test", IngressBytes: 4096, CursorUTF8Bytes: 4096, ResponseBytes: responseLimit, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, path, nil)
	addOwnerWaveTwoCredentials(request)
	if change != nil {
		change(request)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestDeviceGroupCurrentReadKeepsLargeRosterWithinExistingByteCap(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// An ordinary fleet-wide dynamic group, with display names of typical length.
	const endpointCount = 28000
	const name = "Fleet Macs"
	stamp := time.Date(2026, time.November, 24, 10, 0, 0, 0, time.UTC)
	state := currentGroupReadStub{result: groups.MutationResult{
		Group: groups.Group{ID: summaryGroupID, Name: name, Kind: groups.KindDynamic, CurrentRevision: 8, MemberCount: endpointCount + 1, EndpointCount: endpointCount, CreatedAt: stamp, UpdatedAt: stamp},
		Revision: groups.Revision{
			GroupID: summaryGroupID, Revision: 8, Name: name, MembershipDigest: strings.Repeat("A", 43),
			CreatedByUserID: "123e4567-e89b-42d3-a456-426614174021", CreatedAt: stamp,
			MDMMembers: []groups.MDMMember{{EnrolmentID: summaryEnrolment, Source: "mdm"}},
		},
	}}
	liveness := "current"
	for i := range endpointCount {
		id := fmt.Sprintf("87654321-abcd-42ef-a012-%012d", i)
		state.result.Revision.EndpointIDs = append(state.result.Revision.EndpointIDs, id)
		state.result.EndpointMembers = append(state.result.EndpointMembers, groups.EndpointMember{EndpointID: id, Name: fmt.Sprintf("Studio Mac %05d", i), Platform: "macos", Liveness: &liveness})
	}
	core := state.result
	core.EndpointMembers = nil
	marshal := func(result groups.MutationResult) uint64 {
		t.Helper()
		body, err := json.Marshal(map[string]groups.MutationResult{"result": result})
		if err != nil {
			t.Fatal(err)
		}
		return uint64(len(body)) + 1
	}
	if marshal(core) > limits.ResponseBytes || marshal(state.result) <= limits.ResponseBytes {
		t.Fatal("fixture must fit without display data and overflow with it")
	}
	const path = "/api/v1/device-groups/" + summaryGroupID
	for _, limit := range []uint64{limits.ResponseBytes, marshal(core)} {
		response := serveGroupRead(t, state, path, limit, nil)
		responseBytes := uint64(len(response.Body.Bytes()))
		if response.Code != http.StatusOK || responseBytes > limit {
			t.Fatalf("current read at %d byte cap = %d (%d bytes), want bounded 200", limit, response.Code, responseBytes)
		}
		var decoded struct{ Result groups.MutationResult }
		if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(decoded.Result.Revision, state.result.Revision) || !reflect.DeepEqual(decoded.Result.Group, state.result.Group) {
			t.Fatal("trimming display data changed the exact roster or group summary")
		}
		if len(decoded.Result.EndpointMembers) >= endpointCount || response.Header().Get("BrewMDM-Endpoint-Members-Incomplete") != "true" {
			t.Fatal("the successful read must announce that display data was trimmed")
		}
	}
	if response := serveGroupRead(t, state, path, marshal(core)-1, nil); response.Code != http.StatusServiceUnavailable || response.Header().Get("BrewMDM-Endpoint-Members-Incomplete") != "" {
		t.Fatalf("a required roster above the cap returned %d, want 503 without a display-only marker", response.Code)
	}
	// The service may already have fitted the display prefix and set the signal.
	state.result.EndpointMembers = state.result.EndpointMembers[:1]
	state.result.EndpointMembersIncomplete = true
	response := serveGroupRead(t, state, path, limits.ResponseBytes, nil)
	if response.Code != http.StatusOK || response.Header().Get("BrewMDM-Endpoint-Members-Incomplete") != "true" {
		t.Fatalf("route lost the service's incomplete signal on a bounded prefix: %d", response.Code)
	}
	var decoded struct{ Result groups.MutationResult }
	if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil || !reflect.DeepEqual(decoded.Result.EndpointMembers, state.result.EndpointMembers) {
		t.Fatalf("a bounded visible display prefix was lost: %v", err)
	}
}

type currentGroupReadStub struct {
	groupSummaryRouteStub
	result groups.MutationResult
}

func (s currentGroupReadStub) Read(context.Context, string, string, string) (groups.MutationResult, error) {
	return s.result, nil
}

func TestDeviceGroupSummaryAndRevisionWireContract(t *testing.T) {
	t.Parallel()
	serve := func(path string, responseLimit uint64, change func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		return serveGroupRead(t, groupSummaryRouteStub{}, path, responseLimit, change)
	}
	const listPath = "/api/v1/device-groups"
	const revisionPath = listPath + "/" + summaryGroupID + "/revisions/3"
	list := serve(listPath, 4096, nil)
	var page groups.Page
	if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &page) != nil || len(page.Items) != 1 {
		t.Fatalf("list response = %d %s", list.Code, list.Body)
	}
	group := page.Items[0]
	if group.Kind != "dynamic" || group.CurrentRevision != 3 || group.MemberCount != 2 || group.EndpointCount != 1 {
		t.Fatalf("unexpected summary: %+v", group)
	}
	response := serve(revisionPath, 4096, nil)
	var envelope struct{ Revision groups.Revision }
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &envelope) != nil {
		t.Fatalf("revision response = %d %s", response.Code, response.Body)
	}
	if revision := envelope.Revision; !reflect.DeepEqual(revision.EndpointIDs, []string{summaryEndpointID}) || !reflect.DeepEqual(revision.MDMMembers, []groups.MDMMember{{EnrolmentID: summaryEnrolment, Source: "mdm"}}) || len(revision.AgentlessEnrolmentIDs) != 0 {
		t.Fatalf("unexpected wire members: %+v", revision)
	}
	// Both responses decoded successfully above, so their bodies are non-empty.
	for path, size := range map[string]uint64{listPath: uint64(len(list.Body.Bytes())), revisionPath: uint64(len(response.Body.Bytes()))} {
		if got := serve(path, size-1, nil); got.Code == http.StatusOK {
			t.Fatalf("%s ignored the response byte cap", path)
		}
		for _, header := range []string{"Content-Type", "Idempotency-Key"} {
			if got := serve(path, 4096, func(r *http.Request) { r.Header.Set(header, "unexpected") }); got.Code != http.StatusBadRequest {
				t.Fatalf("%s accepted %s: %d", path, header, got.Code)
			}
		}
	}
}
