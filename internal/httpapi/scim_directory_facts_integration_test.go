package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

func TestSCIMDirectoryFactsRoundTripAndKeepAcceptedPushTime(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startSCIMRouteHarness(t)
	owner, _, _, _ := seedSCIMRouteIdentities(ctx, t, h)
	service, err := scim.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	token, err := service.RotateBearer(ctx, owner.session)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountSCIMRoutes(router, &SCIMRoutesConfig{Service: service, Sessions: owner, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	type resource struct {
		ID          string  `json:"id"`
		Active      bool    `json:"active"`
		UserName    string  `json:"userName"`
		DisplayName *string `json:"displayName"`
		Title       *string `json:"title"`
		Enterprise  *struct {
			Department string `json:"department"`
		} `json:"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"`
	}
	request := func(method, path, body string, status int) resource {
		t.Helper()
		resp := performSCIMRoute(router, method, path, body, "Bearer "+token)
		if resp.Code != status {
			t.Fatalf("%s: status %d, want %d", method, resp.Code, status)
		}
		var result resource
		if status < 300 && status != http.StatusNoContent {
			if err := json.Unmarshal(resp.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	post := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"externalId":"fixture-job-subject","userName":"fixture-job@example.test","displayName":"Zoë\u034f 山田","title":"Fixture Ana\u3164lyst","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Fixture Re\uffa0search"}}`
	user := request(http.MethodPost, "/scim/v2/Users", post, http.StatusCreated)
	if user.DisplayName == nil || *user.DisplayName != "Zoë 山田" {
		t.Error("the accepted SCIM display name did not match the expected text")
	}
	if user.Title == nil || *user.Title != "Fixture Analyst" || user.Enterprise == nil || user.Enterprise.Department != "Fixture Research" {
		t.Error("the accepted SCIM title or department did not match the expected text")
	}
	path := "/scim/v2/Users/" + user.ID
	pushedAt := func() time.Time {
		t.Helper()
		var at time.Time
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT last_pushed_at FROM scim_identities WHERE id=$1`, user.ID).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	old := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	age := func() {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE scim_identities SET last_pushed_at=$2 WHERE id=$1`, user.ID, old); err != nil {
			t.Fatal(err)
		}
	}
	age()
	user = request(http.MethodGet, path, "", http.StatusOK)
	if !user.Active || !pushedAt().Equal(old) {
		t.Fatal("an old user observation expired or was refreshed by a read")
	}
	if user.UserName != "fixture-job@example.test" || user.DisplayName == nil || *user.DisplayName != "Zoë 山田" ||
		user.Title == nil || *user.Title != "Fixture Analyst" || user.Enterprise == nil || user.Enterprise.Department != "Fixture Research" {
		t.Error("the stored SCIM profile did not match the accepted text")
	}
	const patch = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":`
	request(http.MethodPatch, path, patch+`[{"op":"replace","path":"title","value":false}]}`, http.StatusBadRequest)
	for _, name := range []string{`fixture-jo\u206fb@example.test`, `fixture-jo\u0000b@example.test`} {
		request(http.MethodPatch, path, patch+`[{"op":"replace","path":"userName","value":"`+name+`"}]}`, http.StatusBadRequest)
	}
	if !pushedAt().Equal(old) || request(http.MethodGet, path, "", http.StatusOK).UserName != "fixture-job@example.test" {
		t.Fatal("a rejected update changed the accepted username or push time")
	}
	user = request(http.MethodPatch, path, patch+`[{"op":"replace","path":"title","value":"Fixture Analyst"}]}`, http.StatusOK)
	if user.Enterprise == nil || user.Enterprise.Department != "Fixture Research" || !pushedAt().After(old) {
		t.Fatal("a no-op title push did not refresh age or discarded the unmentioned department")
	}
	request(http.MethodPatch, path, patch+`[{"op":"replace","path":"displayName","value":"\u00ad\u180e\ufe0f"},{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"\u2064"}]}`, http.StatusOK)
	user = request(http.MethodGet, path, "", http.StatusOK)
	if user.DisplayName != nil || user.Enterprise != nil || user.Title == nil || *user.Title != "Fixture Analyst" {
		t.Fatal("PATCH did not clear the two named fields and keep the unmentioned title")
	}
	user = request(http.MethodPatch, path, patch+`[{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"Fixture De\u2061sign"},{"op":"remove","path":"title"}]}`, http.StatusOK)
	if user.Title != nil || user.Enterprise == nil || user.Enterprise.Department != "Fixture Design" {
		t.Fatal("PATCH did not update the named facts")
	}
	user = request(http.MethodPut, path, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"fixture-job-subject","userName":"fixture-job@example.test"}`, http.StatusOK)
	if user.Title != nil || user.Enterprise != nil {
		t.Fatal("PUT kept a fact omitted from the replacement")
	}
	age()
	request(http.MethodDelete, path, "", http.StatusNoContent)
	if request(http.MethodGet, path, "", http.StatusOK).Active || !pushedAt().After(old) {
		t.Fatal("deactivation did not end the active directory fact and record its push")
	}
}

func TestSCIMAcceptsRolelessDirectoryGroupsWithoutGrantingAuthority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startSCIMRouteHarness(t)
	owner, operator, _, existingSCIM := seedSCIMRouteIdentities(ctx, t, h)
	pool := h.ApplicationPool()
	service, err := scim.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	token, err := service.RotateBearer(ctx, owner.session)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountSCIMRoutes(router, &SCIMRoutesConfig{Service: service, Sessions: owner, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	actor, ok := service.VerifyBearer(ctx, token)
	if !ok {
		t.Fatal("test bearer was refused")
	}
	user, err := service.UpsertUser(ctx, actor, scim.User{ExternalID: "fixture-group-member", UserName: "fixture-member@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	const groupID = "fixture-targeting-group"
	const groupPath = "/scim/v2/Groups/" + groupID
	const bearerPrefix = "Bearer "
	body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"` + groupID + `","displayName":"Fixture Targeting Group","members":[{"value":"` + user.ID + `"},{"value":"` + existingSCIM.String() + `"}]}`
	assertSCIMRouteStatus(t, router, http.MethodPost, "/scim/v2/Groups", body, bearerPrefix+token, http.StatusCreated)
	var identityID, personID uuid.UUID
	var role, operatorRole *string
	if err := pool.QueryRow(ctx, `SELECT s.oidc_identity_id,u.id,(SELECT role FROM access_assignments WHERE user_id=u.id),(SELECT role FROM access_assignments WHERE user_id=$2) FROM scim_identities s JOIN users u ON u.id=s.user_id WHERE s.id=$1`, user.ID, operator).
		Scan(&identityID, &personID, &role, &operatorRole); err != nil {
		t.Fatal(err)
	}
	if role != nil || operatorRole == nil || *operatorRole != "operator" {
		t.Fatal("an unmapped push granted or altered a console role")
	}
	old := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `UPDATE scim_groups SET updated_at=$2 WHERE external_group_id=$1`, groupID, old); err != nil {
		t.Fatal(err)
	}
	groups, err := service.ListGroups(ctx, groupID, true)
	if err != nil || len(groups) != 1 || !slices.Contains(groups[0].Members, user.ID) || !slices.Contains(groups[0].Members, existingSCIM.String()) {
		t.Fatal("the targeting-only group or its members were not readable after an old push")
	}
	pushTime := func() time.Time {
		t.Helper()
		var at time.Time
		if err := pool.QueryRow(ctx, `SELECT updated_at FROM scim_groups WHERE external_group_id=$1`, groupID).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	if !pushTime().Equal(old) {
		t.Fatal("reading the group refreshed its push time")
	}
	assertSCIMRouteStatus(t, router, http.MethodPut, groupPath, body, bearerPrefix+token, http.StatusOK)
	if !pushTime().After(old) {
		t.Fatal("an unchanged group push did not refresh its push time")
	}
	checkEnrolment := func(group string, want audit.UserEnrolmentRefusal) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		got, err := oidc.CheckEnrolmentEntitlementTx(ctx, tx, identityID, []string{group})
		if err != nil || got != want {
			t.Fatalf("enrolment entitlement = %q, %v; want %q", got, err, want)
		}
	}
	checkEnrolment("fixture-other-group", audit.UserEnrolmentGroupNotAllowed)
	checkEnrolment(groupID, "")
	preview, err := service.PreviewGroupMapping(ctx, groupID, scim.GroupMappingChoice{Role: scim.RoleAuditor})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(preview)
	var impact mappingImpact
	if err != nil || json.Unmarshal(wire, &impact) != nil || len(impact.Changes) != 2 || impact.Changes[0].UserID == impact.Changes[1].UserID {
		t.Fatalf("mapping preview omitted an existing membership: %s", wire)
	}
	for _, change := range impact.Changes {
		if len(change.NextAssignments) != 1 || change.NextAssignments[0].Role != "auditor" || change.NextAssignments[0].Scope.Kind != "fleet" {
			t.Fatalf("wrong directory projection: %+v", change)
		}
		switch change.UserID {
		case personID.String():
			if change.CurrentAssignments == nil || len(change.CurrentAssignments) != 0 {
				t.Fatal("roleless membership must have no grants")
			}
		case operator.String():
			if len(change.CurrentAssignments) != 1 || change.CurrentAssignments[0].Role != "operator" {
				t.Fatal("preview did not show the replaced manual grant")
			}
		default:
			t.Fatal("unexpected directory member")
		}
	}
	if err := service.SetGroupMapping(ctx, owner.session, groupID, scim.GroupMappingChoice{Role: scim.RoleAuditor}, preview.Version); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT (SELECT role FROM access_assignments WHERE user_id=$1)`, personID).Scan(&role); err != nil || role == nil || *role != "auditor" {
		t.Fatal("the separately authorised console mapping did not grant the mapped role")
	}
	assertSCIMRouteStatus(t, router, http.MethodDelete, groupPath, "", bearerPrefix+token, http.StatusNoContent)
	checkEnrolment(groupID, audit.UserEnrolmentGroupNotAllowed)
}
