package fleetbrewfilesuite

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

const checkedLayerPath = "/api/v1/mdm/layer-assignments"
const checkedGroupPath = "/api/v1/device-groups/"

func checkedGroupDelete(kit *agentKit, secret, group, match string) *httptest.ResponseRecorder {
	r := kit.request(http.MethodDelete, checkedGroupPath+group, "", "")
	r.Header.Set("Authorization", "Bearer "+secret)
	if match != "" {
		r.Header.Set("If-Match", match)
	}
	return kit.serve(r)
}

// A stale bearer delete must preserve the revision someone else committed.
// The same request on main ignores If-Match and deletes the group.
func TestBearerGroupDeleteChecksCurrentRevision(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) { kit.withGroups(config) })
	var created, revised, read groups.CurrentDetail
	bearer := kit.grant.Secret
	body := `{"name":"Checked delete fixture","endpointIds":[]}`
	kit.decode(expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, strings.TrimSuffix(checkedGroupPath, "/"), body, "checked-group-create-01"), http.StatusCreated, ""), &created)
	group := created.Result.Group.ID
	first := created.Result.Group.CurrentRevision
	endpoint := kit.device()
	body = fmt.Sprintf(`{"name":"Edited delete fixture","endpointIds":[%q],"enrolmentIds":[],"expectedRevision":%d}`, endpoint, first)
	revisePath := checkedGroupPath + group + "/revisions"
	const reviseKey = "checked-group-revise-01"
	kit.decode(expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, body, reviseKey), http.StatusOK, ""), &revised)
	kit.attributed("POST /api/v1/device-groups/{groupId}/revisions", group)
	var replay groups.CurrentDetail
	kit.decode(expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, body, reviseKey), http.StatusOK, ""), &replay)
	if !replay.Result.Replayed || replay.Result.Revision.Revision != revised.Result.Revision.Revision {
		t.Fatalf("exact retry did not return the committed membership revision: %+v", replay.Result)
	}

	before := kit.snapshot("device_groups", "device_group_revisions", "audit_events", "api_agent_resource_effects")
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, revisePath, body, "checked-stale-revise-01"), http.StatusConflict, `"error":"stale-group-revision"`)
	expectCheckedHTTP(t, checkedGroupDelete(kit, bearer, group, fmt.Sprintf(`"%d"`, first)), http.StatusConflict, `"error":"stale-group-revision"`)
	expectCheckedHTTP(t, checkedGroupDelete(kit, bearer, group, ""), http.StatusBadRequest, "")
	expectCheckedHTTP(t, checkedGroupDelete(kit, bearer, group, "*"), http.StatusBadRequest, "")
	kit.unchanged(before)
	kit.decode(expectCheckedHTTP(t, kit.bearer(bearer, http.MethodGet, checkedGroupPath+group, "", ""), http.StatusOK, ""), &read)
	if read.Result.Group.ID != group || read.Result.Group.CurrentRevision != first+1 || read.Result.Group.CurrentRevision != revised.Result.Group.CurrentRevision || read.Result.Revision.Name != "Edited delete fixture" {
		t.Fatalf("stale writes changed the group: %+v", read.Result.Group)
	}
	if got := read.Result.Revision.EndpointIDs; len(got) != 1 || got[0] != endpoint || len(read.Result.Revision.MDMMembers) != 0 {
		t.Fatalf("readback membership: endpointIds=%v, mdmMembers=%v; want only %s", got, read.Result.Revision.MDMMembers, endpoint)
	}
	match := fmt.Sprintf(`"%d"`, read.Result.Group.CurrentRevision)
	expectCheckedHTTP(t, checkedGroupDelete(kit, bearer, group, match), http.StatusNoContent, "")
	const route = "DELETE /api/v1/device-groups/{groupId}"
	kit.domainEvent(route, "device-group.deleted", group)
	kit.attributed(route, group)
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodGet, checkedGroupPath+group, "", ""), http.StatusNotFound, "")
}

func TestBearerExactGroupLibraryAssignment(t *testing.T) {
	t.Parallel()
	var authoring *layercompose.Authoring
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		kit.tokens.EnableReadScopes()
		kit.withGroups(config)
		authoring = mountLibraryLayerRoutes(t, kit, config)
	})
	const createRoute = "POST " + checkedLayerPath
	const reviseRoute = "POST " + checkedLayerPath + "/{assignmentId}/revisions"
	bearer := kit.grant.Secret
	group, siblingGroup, dynamic := kit.group("Reference target"), kit.group("Sibling target"), kit.group("Dynamic target")
	for _, target := range []string{group, siblingGroup, dynamic} {
		expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPut, "/api/v1/mdm/device-groups/"+target+"/layer-priority", `{"priority":10}`, "checked-priority-"+target), http.StatusOK, "")
	}
	expectCheckedHTTP(t, kit.console(http.MethodPost, checkedGroupPath+dynamic+"/rule", `{"predicate":{"fact":"platform","op":"equals","value":"macos"}}`, ""), http.StatusOK, "")
	profile, newer := seedCheckedLibraryPair(t, kit)
	// Materialisation may store identical raw bytes without creating a
	// numbered library revision. Such a delivery copy is not a valid pin.
	copyID := uuid.New()
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
SELECT $1,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source FROM mdm_profiles WHERE id=$2`, copyID, profile); err != nil {
		t.Fatal(err)
	}
	library := kit.snapshot("mdm_profiles", "mdm_profile_library_revisions")
	body := func(target string, id uuid.UUID) string {
		return fmt.Sprintf(`{"authoringKind":"profile","selector":{"kind":"group","groupId":"%s"},"displayName":"Reference fixture","claim":{"libraryProfileId":"%s"}}`, target, id)
	}
	const createKey = "checked-library-create-01"
	create := func(target, key string) (layercompose.AssignmentRevision, string) {
		t.Helper()
		w := expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, checkedLayerPath, body(target, profile), key), http.StatusCreated, "")
		var result layercompose.AssignmentRevision
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.AssignmentID == uuid.Nil || result.Revision != 1 {
			t.Fatalf("create receipt: %s (%v)", w.Body, err)
		}
		return result, w.Body.String()
	}
	created, receipt := create(group, createKey)
	kit.attributed(createRoute, created.AssignmentID.String())
	if replay, raw := create(group, createKey); replay != created || raw != receipt {
		t.Fatalf("create replay changed the receipt: %s", raw)
	}
	sibling, _ := create(siblingGroup, "checked-library-sibling-01")
	read := func(id uuid.UUID) (layercompose.AssignmentDetail, string) {
		t.Helper()
		w := expectCheckedHTTP(t, kit.bearer(bearer, http.MethodGet, checkedLayerPath+"/"+id.String(), "", ""), http.StatusOK, "")
		var detail layercompose.AssignmentDetail
		if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
			t.Fatal(err)
		}
		return detail, w.Body.String()
	}
	checkClaim := func(detail layercompose.AssignmentDetail, id uuid.UUID, target string) {
		t.Helper()
		if detail.ID != id || detail.AuthoringKind != "profile" || detail.SelectorKind != "group" || detail.GroupID == nil || detail.GroupID.String() != target || detail.CurrentRevision != 1 || len(detail.Revisions) != 1 {
			t.Fatalf("wrong assignment: %+v", detail)
		}
		r := detail.Revisions[0]
		if r.Revision != 1 || r.ProfileID == nil || *r.ProfileID != profile || r.State != "claim" || len(r.AbsentKeys) != 0 {
			t.Fatalf("wrong library pin: %+v, want %s", r, profile)
		}
	}
	original, _ := read(created.AssignmentID)
	checkClaim(original, created.AssignmentID, group)
	siblingDetail, siblingJSON := read(sibling.AssignmentID)
	checkClaim(siblingDetail, sibling.AssignmentID, siblingGroup)

	const retract = `{"state":"retracted","expectedRevision":1}`
	path := checkedLayerPath + "/" + created.AssignmentID.String() + "/revisions"
	scoped, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "fixture fleet read", Scopes: []apitoken.Scope{apitoken.FleetRead}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	demoted := kit.lostOwnerGrants()[1]
	before := kit.snapshot("mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_layer_triggers", "api_agent_resource_effects", "audit_events")
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, checkedLayerPath, body(group, newer), createKey), http.StatusConflict, "")
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, checkedLayerPath, body(dynamic, profile), "checked-reject-dynamic-01"), http.StatusUnprocessableEntity, "")
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, checkedLayerPath, body(group, copyID), "checked-reject-copy-01"), http.StatusNotFound, "")
	mixed := strings.Replace(body(group, profile), `"claim":{`, `"claim":{"profile":{"rawBase64":"eA=="},`, 1)
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, checkedLayerPath, mixed, "checked-reject-mixed-01"), http.StatusBadRequest, "")
	expectCheckedHTTP(t, checkedGroupDelete(kit, bearer, group, `"1"`), http.StatusConflict, `"error":"group-in-use"`)
	for _, secret := range []string{scoped.Secret, demoted.Secret} {
		expectCheckedHTTP(t, kit.bearer(secret, http.MethodPost, checkedLayerPath, body(group, profile), createKey), http.StatusForbidden, "")
		expectCheckedHTTP(t, kit.bearer(secret, http.MethodGet, checkedLayerPath+"/"+created.AssignmentID.String(), "", ""), http.StatusForbidden, "")
		expectCheckedHTTP(t, kit.bearer(secret, http.MethodPost, path, retract, "checked-retract-denied-01"), http.StatusForbidden, "")
		expectCheckedHTTP(t, checkedGroupDelete(kit, secret, group, `"1"`), http.StatusForbidden, "")
	}
	kit.unchanged(before)

	// Two plans seen at revision 1 compete. Only one can retract it; its
	// exact retry must still succeed after the head has moved to revision 2.
	type attempt struct {
		key string
		w   *httptest.ResponseRecorder
	}
	results := make(chan attempt, 2)
	for _, key := range []string{"checked-retract-left-01", "checked-retract-right-01"} {
		go func() { results <- attempt{key, kit.bearer(bearer, http.MethodPost, path, retract, key)} }()
	}
	winner, stale := <-results, <-results
	if winner.w.Code != http.StatusAccepted {
		winner, stale = stale, winner
	}
	expectCheckedHTTP(t, winner.w, http.StatusAccepted, `"revision":2`)
	expectCheckedHTTP(t, stale.w, http.StatusConflict, `"cause":"stale-assignment-revision"`)
	replayed := expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, path, retract, winner.key), http.StatusAccepted, "")
	if replayed.Body.String() != winner.w.Body.String() {
		t.Fatalf("retraction replay changed the receipt: %s", replayed.Body)
	}
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, path, `{"state":"retracted","expectedRevision":2}`, winner.key), http.StatusConflict, "")
	detail, _ := read(created.AssignmentID)
	if detail.ID != created.AssignmentID || detail.GroupID == nil || detail.GroupID.String() != group || detail.CurrentRevision != 2 || len(detail.Revisions) != 2 || detail.Revisions[0].ProfileID == nil || *detail.Revisions[0].ProfileID != profile || detail.Revisions[1].Revision != 2 || detail.Revisions[1].State != "retracted" || detail.Revisions[1].ProfileID != nil {
		t.Fatalf("retracted assignment: %+v", detail)
	}
	if _, raw := read(sibling.AssignmentID); raw != siblingJSON {
		t.Fatalf("retraction changed sibling: %s", raw)
	}
	kit.unchanged(library)
	assertCheckedRevisionAudit(t, kit, created.AssignmentID, createRoute, reviseRoute)
	assertCheckedOpenAPI(t, kit)

	createCtx, createActor := kit.admit(createRoute, authz.OperationsCreate)
	kit.revoke()
	before = kit.snapshot("device_groups", "mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_layer_triggers", "api_agent_resource_effects", "audit_events")
	if _, err := authoring.Create(createCtx, createActor, layercompose.AssignmentInput{SelectorKind: "group", GroupID: uuid.MustParse(group), DisplayName: "Reference fixture", LibraryProfileID: &profile}, createKey); !errors.Is(err, layercompose.ErrForbidden) {
		t.Errorf("revoked use replaying the create: %v", err)
	}
	expectCheckedHTTP(t, kit.bearer(bearer, http.MethodPost, checkedLayerPath+"/"+sibling.AssignmentID.String()+"/revisions", retract, "checked-revoked-retract-01"), http.StatusUnauthorized, "")
	expectCheckedHTTP(t, checkedGroupDelete(kit, bearer, group, `"1"`), http.StatusUnauthorized, "")
	kit.unchanged(before)
}

func mountLibraryLayerRoutes(t *testing.T, kit *agentKit, config *httpapi.RouterConfig) *layercompose.Authoring {
	t.Helper()
	const uploadBytes = 4096
	validator, err := profiles.NewValidator(uploadBytes)
	if err != nil {
		t.Fatal(err)
	}
	library, err := profiles.NewService(profiles.NewPostgresStore(kit.pool, audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	correlation, err := deviceread.NewService(kit.pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	authoring := layercompose.NewAuthoring(kit.pool, validator, nil)
	config.MDMProfiles = &httpapi.MDMProfileRoutesConfig{Sessions: kit.sessions, Service: library, ExpectedOrigin: agentKitOrigin, UploadBytes: uploadBytes}
	config.MDMLayer = &httpapi.MDMLayerRoutesConfig{Sessions: kit.sessions, Authoring: authoring, Correlation: correlation, Control: layercompose.NewControlWriter(kit.pool), ExpectedOrigin: agentKitOrigin, UploadBytes: uploadBytes}
	return authoring
}

func expectCheckedHTTP(t *testing.T, w *httptest.ResponseRecorder, status int, marker string) *httptest.ResponseRecorder {
	t.Helper()
	if w.Code != status || !strings.Contains(w.Body.String(), marker) {
		t.Fatalf("HTTP status %d, want %d (marker %q): %s", w.Code, status, marker, w.Body)
	}
	return w
}

func seedCheckedLibraryPair(t *testing.T, kit *agentKit) (uuid.UUID, uuid.UUID) {
	t.Helper()
	fixture := func(name string) string {
		t.Helper()
		const ident = "com.example.checked-library"
		raw, err := plist.Marshal(map[string]any{
			"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": ident,
			"PayloadUUID": uuid.NewString(), "PayloadDisplayName": name,
			"PayloadContent": []any{map[string]any{
				"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": ident + ".payload",
				"PayloadUUID": uuid.NewString(), "SSID_STR": name, "EncryptionType": "None",
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	var first, second struct {
		ProfileID uuid.UUID `json:"profileId"`
	}
	kit.decode(expectCheckedHTTP(t, kit.console(http.MethodPost, "/api/v1/mdm/profiles", fmt.Sprintf(`{"profile":"%s"}`, fixture("Original")), "checked-library-import-01"), http.StatusCreated, ""), &first)
	kit.decode(expectCheckedHTTP(t, kit.console(http.MethodPost, "/api/v1/mdm/profiles/library/"+first.ProfileID.String()+"/revisions", fmt.Sprintf(`{"profile":"%s","expectedRevision":1,"reinstall":true}`, fixture("Replacement")), "checked-library-replacement-01"), http.StatusCreated, ""), &second)
	if first.ProfileID == uuid.Nil || second.ProfileID == uuid.Nil || first.ProfileID == second.ProfileID {
		t.Fatalf("distinct library revisions were not created: %s %s", first.ProfileID, second.ProfileID)
	}
	return first.ProfileID, second.ProfileID
}

func assertCheckedOpenAPI(t *testing.T, kit *agentKit) {
	t.Helper()
	var document struct {
		Paths map[string]map[string]struct {
			Capability string `json:"x-agent-credential-capability"`
			Parameters []struct{ Name, In string }
		}
		Components struct {
			Schemas map[string]struct{ Properties map[string]json.RawMessage }
		}
	}
	kit.decode(expectCheckedHTTP(t, kit.serve(kit.request(http.MethodGet, "/api/v1/openapi.json", "", "")), http.StatusOK, ""), &document)
	groupDelete := document.Paths[checkedGroupPath+"{groupId}"]["delete"]
	if groupDelete.Capability != string(authz.DeviceGroupsManage) {
		t.Fatalf("unexpected group delete grant: %q", groupDelete.Capability)
	}
	var match bool
	for _, p := range groupDelete.Parameters {
		match = match || p.Name == "If-Match" && p.In == "header"
	}
	revise := document.Paths[checkedLayerPath+"/{assignmentId}/revisions"]["post"]
	if !match || revise.Capability != string(authz.OperationsCreate) || len(document.Components.Schemas["MDMLayerRevisionRequest"].Properties["expectedRevision"]) == 0 {
		t.Fatal("served OpenAPI omits the checked bearer mutation contract")
	}
}

func assertCheckedRevisionAudit(t *testing.T, kit *agentKit, id uuid.UUID, createRoute, reviseRoute string) {
	t.Helper()
	var linked, effects int
	if err := kit.pool.QueryRow(kit.ctx, `SELECT
 (SELECT count(*) FROM mdm_layer_assignment_revisions r
 JOIN api_token_audit_events a ON a.id=r.agent_use_id
 JOIN api_agent_resource_effects e ON e.use_event_id=a.id AND e.resource_id=r.assignment_id
 WHERE r.assignment_id=$1 AND r.actor_user_id=$2 AND r.actor_session_id IS NULL
   AND a.actor_user_id=$2 AND a.actor_token_id=$3 AND a.operation='use'
   AND ((r.revision=1 AND a.request_operation=$4) OR (r.revision=2 AND a.request_operation=$5))),
 (SELECT count(*) FROM api_agent_resource_effects WHERE resource_id=$1)`, id, kit.owner.UserID, kit.grant.Token.ID, createRoute, reviseRoute).Scan(&linked, &effects); err != nil || linked != 2 || effects != 2 {
		t.Fatalf("assignment effects: %d exact attributed revisions, %d total effects, error %v; want one create and one retraction", linked, effects, err)
	}
}
