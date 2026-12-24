package fleetbrewfilesuite

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

// A declarative client reads a group's layer priority before it plans, writes
// it only from the revision it read, and moves a group library assignment to
// another revision in place. On main the priority has no read, its write has
// no revision check and a group library assignment cannot change its pin.
func TestBearerGroupPriorityReadAndCheckedLibraryPin(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		kit.tokens.EnableReadScopes()
		kit.withGroups(config)
		mountLibraryLayerRoutes(t, kit, config)
	})
	bearer := kit.grant.Secret
	scoped, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "fixture fleet read", Scopes: []apitoken.Scope{apitoken.FleetRead}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	group := kit.group("Priority target")
	priorityPath := "/api/v1/mdm/device-groups/" + group + "/layer-priority"
	readPriority := func() layercompose.GroupPriority {
		t.Helper()
		var priority layercompose.GroupPriority
		kit.decode(expectCheckedHTTP(t, kit.bearer(bearer, http.MethodGet, priorityPath, "", ""), http.StatusOK, ""), &priority)
		if priority.GroupID.String() != group {
			t.Fatalf("priority read names group %s, want %s", priority.GroupID, group)
		}
		return priority
	}
	wantPriority := func(want int, revision int64) {
		t.Helper()
		if got := readPriority(); got.Priority == nil || *got.Priority != want || got.PriorityRevision != revision {
			t.Fatalf("priority read: %+v, want priority %d at revision %d", got, want, revision)
		}
	}

	// An existing group without a priority is a successful read of "unset".
	// Only a missing group is not found.
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodGet, priorityPath, "", ""), http.StatusOK, `"priority":null,"priorityRevision":0`)
	if unset := readPriority(); unset.Priority != nil || unset.PriorityRevision != 0 {
		t.Fatalf("unset priority read: %+v", unset)
	}
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodGet, "/api/v1/mdm/device-groups/"+uuid.NewString()+"/layer-priority", "", ""), http.StatusNotFound, "")
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodGet, priorityPath+"?unexpected=1", "", ""), http.StatusBadRequest, "")
	expectCheckedHTTP(t, kit.bearer(scoped.Secret, http.MethodGet, priorityPath, "", ""), http.StatusForbidden, "")

	setPriority := func(body, key string) *httptest.ResponseRecorder {
		return kit.bearer(bearer, http.MethodPut, priorityPath, body, key)
	}
	before := kit.snapshot("mdm_layer_group_priorities", "mdm_layer_group_priority_revisions", "mdm_layer_triggers")
	expectCheckedHTTP(t, setPriority(`{"priority":10,"expectedPriorityRevision":1}`, "checked-priority-early-01"), http.StatusConflict, `"cause":"stale-priority-revision"`)
	expectCheckedHTTP(t, setPriority(`{"priority":10,"expectedPriorityRevision":-1}`, "checked-priority-negative-01"), http.StatusBadRequest, "")
	expectCheckedHTTP(t, setPriority(`{"priority":10,"expectedPriorityRevision":"0"}`, "checked-priority-string-01"), http.StatusBadRequest, "")
	kit.unchanged(before)

	const firstKey = "checked-priority-first-01"
	first := expectCheckedHTTP(t, setPriority(`{"priority":10,"expectedPriorityRevision":0}`, firstKey), http.StatusOK, `"priority":10,"priorityRevision":1`)
	kit.attributed("PUT /api/v1/mdm/device-groups/{groupId}/layer-priority", group)
	wantPriority(10, 1)

	// A second plan made while the group had no priority must not overwrite
	// the first. Its refusal changes nothing.
	before = kit.snapshot("mdm_layer_group_priorities", "mdm_layer_group_priority_revisions", "mdm_layer_triggers")
	expectCheckedHTTP(t, setPriority(`{"priority":30,"expectedPriorityRevision":0}`, "checked-priority-stale-01"), http.StatusConflict, `"cause":"stale-priority-revision"`)
	kit.unchanged(before)
	expectCheckedHTTP(t, setPriority(`{"priority":20,"expectedPriorityRevision":1}`, "checked-priority-second-01"), http.StatusOK, `"priority":20,"priorityRevision":2`)
	wantPriority(20, 2)

	// The first write's exact retry still returns its receipt after the head
	// has moved, and writes nothing.
	before = kit.snapshot("mdm_layer_group_priorities", "mdm_layer_group_priority_revisions", "mdm_layer_triggers")
	if replay := expectCheckedHTTP(t, setPriority(`{"priority":10,"expectedPriorityRevision":0}`, firstKey), http.StatusOK, ""); replay.Body.String() != first.Body.String() {
		t.Fatalf("priority replay changed the receipt: %s", replay.Body)
	}
	// The same key with another precondition is a different request, not a retry.
	expectCheckedHTTP(t, setPriority(`{"priority":10,"expectedPriorityRevision":2}`, firstKey), http.StatusConflict, "")
	kit.unchanged(before)
	// The write without a revision stays unconditional.
	expectCheckedHTTP(t, setPriority(`{"priority":25}`, "checked-priority-plain-01"), http.StatusOK, `"priority":25,"priorityRevision":3`)
	wantPriority(25, 3)

	expectCheckedHTTP(t, setPriority(fmt.Sprintf(`{"priority":%d}`, math.MinInt32), "priority-minimum-fixture"), http.StatusOK, "")
	wantPriority(math.MinInt32, 4)
	expectCheckedHTTP(t, setPriority(fmt.Sprintf(`{"priority":%d}`, math.MaxInt32), "priority-maximum-fixture"), http.StatusOK, "")
	wantPriority(math.MaxInt32, 5)
	before = kit.snapshot("mdm_layer_group_priorities", "mdm_layer_group_priority_revisions", "mdm_layer_triggers")
	for _, outside := range []int64{math.MinInt32 - 1, math.MaxInt32 + 1} {
		expectCheckedHTTP(t, setPriority(fmt.Sprintf(`{"priority":%d}`, outside), "priority-outside-fixture"), http.StatusUnprocessableEntity, "invalid-layer-request")
	}
	kit.unchanged(before)

	profile, newer := seedCheckedLibraryPair(t, kit)
	copyID := uuid.New()
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
SELECT $1,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source FROM mdm_profiles WHERE id=$2`, copyID, newer); err != nil {
		t.Fatal(err)
	}
	library := kit.snapshot("mdm_profiles", "mdm_profile_library_revisions")
	var created layercompose.AssignmentRevision
	createBody := fmt.Sprintf(`{"authoringKind":"profile","selector":{"kind":"group","groupId":"%s"},"displayName":"Pinned fixture","claim":{"libraryProfileId":"%s"}}`, group, profile)
	kit.decode(expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, checkedLayerPath, createBody, "checked-pin-create-01"), http.StatusCreated, ""), &created)
	if created.AssignmentID == uuid.Nil || created.Revision != 1 {
		t.Fatalf("create receipt: %+v", created)
	}
	assignmentPath := checkedLayerPath + "/" + created.AssignmentID.String()
	revisePath := assignmentPath + "/revisions"
	const reviseRoute = "POST " + checkedLayerPath + "/{assignmentId}/revisions"
	pin := func(id uuid.UUID, expected int) string {
		return fmt.Sprintf(`{"claim":{"libraryProfileId":"%s"},"expectedRevision":%d}`, id, expected)
	}
	read := func() layercompose.AssignmentDetail {
		t.Helper()
		var detail layercompose.AssignmentDetail
		kit.decode(expectCheckedHTTP(t, kit.bearer(bearer, http.MethodGet, assignmentPath, "", ""), http.StatusOK, ""), &detail)
		if detail.ID != created.AssignmentID || detail.SelectorKind != "group" || detail.GroupID == nil || detail.GroupID.String() != group || len(detail.Revisions) != int(detail.CurrentRevision) {
			t.Fatalf("assignment identity changed: %+v", detail)
		}
		return detail
	}
	wantPin := func(revision int64, want uuid.UUID) {
		t.Helper()
		detail := read()
		if detail.CurrentRevision != revision {
			t.Fatalf("assignment at revision %d, want %d", detail.CurrentRevision, revision)
		}
		head := detail.Revisions[revision-1]
		if head.Revision != revision || head.State != "claim" || head.ProfileID == nil || *head.ProfileID != want {
			t.Fatalf("head revision: %+v, want an exact pin of %s", head, want)
		}
	}
	wantPin(1, profile)

	// Refusals leave the assignment, its triggers and the agent effects alone.
	before = kit.snapshot("mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_layer_triggers", "api_agent_resource_effects", "audit_events")
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, fmt.Sprintf(`{"claim":{"libraryProfileId":"%s"}}`, newer), "checked-pin-unchecked-01"), http.StatusUnprocessableEntity, "")
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, `{"claim":{"profile":{"rawBase64":"eA=="}},"expectedRevision":1}`, "checked-pin-raw-01"), http.StatusBadRequest, "")
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, fmt.Sprintf(`{"state":"retracted","claim":{"libraryProfileId":"%s"},"expectedRevision":1}`, newer), "checked-pin-mixed-01"), http.StatusBadRequest, "")
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, `{"expectedRevision":1}`, "checked-pin-empty-01"), http.StatusBadRequest, "")
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, pin(newer, 2), "checked-pin-ahead-01"), http.StatusConflict, `"cause":"stale-assignment-revision"`)
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, pin(copyID, 1), "checked-pin-copy-01"), http.StatusNotFound, "")
	expectCheckedHTTP(t, kit.bearer(scoped.Secret, http.MethodPost, revisePath, pin(newer, 1), "checked-pin-denied-01"), http.StatusForbidden, "")
	kit.unchanged(before)

	// Two plans seen at revision 1 compete to move the pin. Only one lands,
	// and its exact retry succeeds after the head has moved.
	type attempt struct {
		key string
		w   *httptest.ResponseRecorder
	}
	results := make(chan attempt, 2)
	for _, key := range []string{"checked-pin-left-01", "checked-pin-right-01"} {
		go func() { results <- attempt{key, kit.bearer(bearer, http.MethodPost, revisePath, pin(newer, 1), key)} }()
	}
	winner, stale := <-results, <-results
	if winner.w.Code != http.StatusAccepted {
		winner, stale = stale, winner
	}
	expectCheckedHTTP(t, winner.w, http.StatusAccepted, `"revision":2`)
	expectCheckedHTTP(t, stale.w, http.StatusConflict, `"cause":"stale-assignment-revision"`)
	if replay := expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, pin(newer, 1), winner.key), http.StatusAccepted, ""); replay.Body.String() != winner.w.Body.String() {
		t.Fatalf("pin replay changed the receipt: %s", replay.Body)
	}
	wantPin(2, newer)
	if history := read().Revisions[0]; history.ProfileID == nil || *history.ProfileID != profile {
		t.Fatalf("the first revision lost its pin: %+v", history)
	}

	// The pin is exact, so it can move back to the earlier library revision.
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, pin(profile, 2), "checked-pin-back-01"), http.StatusAccepted, `"revision":3`)
	wantPin(3, profile)

	// A retracted assignment takes no new pin.
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, `{"state":"retracted","expectedRevision":3}`, "checked-pin-retract-01"), http.StatusAccepted, `"revision":4`)
	before = kit.snapshot("mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_layer_triggers")
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, pin(newer, 4), "checked-pin-retracted-01"), http.StatusConflict, "")
	kit.unchanged(before)
	kit.unchanged(library)
	// Each landed revision names the credential use that ordered it.
	var attributed int
	if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*) FROM mdm_layer_assignment_revisions r
 JOIN api_token_audit_events a ON a.id=r.agent_use_id
 JOIN api_agent_resource_effects e ON e.use_event_id=a.id AND e.resource_id=r.assignment_id
 WHERE r.assignment_id=$1 AND r.revision>1 AND r.actor_session_id IS NULL
   AND a.actor_token_id=$2 AND a.operation='use' AND a.request_operation=$3`, created.AssignmentID, kit.grant.Token.ID, reviseRoute).Scan(&attributed); err != nil || attributed != 3 {
		t.Fatalf("attributed pin and retraction revisions: %d, error %v; want 3", attributed, err)
	}

	var document struct {
		Paths map[string]map[string]struct {
			Capability string `json:"x-agent-credential-capability"`
		}
		Components struct {
			Schemas map[string]struct{ Properties map[string]json.RawMessage }
		}
	}
	kit.decode(expectCheckedHTTP(t, kit.serve(kit.request(http.MethodGet, "/api/v1/openapi.json", "", "")), http.StatusOK, ""), &document)
	priority := document.Paths["/api/v1/mdm/device-groups/{groupId}/layer-priority"]
	if priority["get"].Capability != string(authz.OperationsRead) || priority["put"].Capability != string(authz.OperationsCreate) || len(document.Components.Schemas["MDMLayerPriorityRequest"].Properties["expectedPriorityRevision"]) == 0 || len(document.Components.Schemas["MDMLayerGroupPriority"].Properties["priorityRevision"]) == 0 {
		t.Fatal("served OpenAPI omits the group priority read or its checked write")
	}
}
