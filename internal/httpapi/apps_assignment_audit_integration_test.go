package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
)

const (
	storeSetEvent       = "mdm.apps-books.assignment-set"
	storeWithdrawnEvent = "mdm.apps-books.assignment-withdrawn"
)

type appAssignmentEvent struct {
	Type, Actor, Subject, Token, Use string
	Data                             map[string]any
}

// Every change to which groups receive an App Store app is audited, whoever
// makes it: a person, an agent credential or a Git apply.
func TestAppStoreGroupAssignmentChangesAreAudited(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	unit := c.location(9)
	limits, err := adminapi.LimitsV1()
	c.must(err)
	timeline, err := auditexport.NewService(c.h.ApplicationPool())
	c.must(err)
	sessions := ownerWaveTwoSessionsStub{session: c.owner}
	console := c.composeWith(false, func(config *RouterConfig) {
		config.AppsCatalogue = &AppsCatalogueRoutesConfig{Sessions: sessions, ExpectedOrigin: appsCatalogueTestOrigin, Limits: limits, Service: appsCatalogueServiceFunc(appsCatalogueMissingRead), Assignments: c.store}
		config.AuditExport = &AuditExportRoutesConfig{Sessions: &auditExportSessionStub{userID: c.owner.UserID}, Service: timeline, ExpectedOrigin: appsCatalogueTestOrigin}
		config.APITokens = &APITokenRoutesConfig{Sessions: sessions, Service: c.tokens, ExpectedOrigin: appsCatalogueTestOrigin}
	})
	design, office := c.groups["design"].String(), c.groups["office"].String()

	seen := map[uuid.UUID]bool{}
	// fresh returns the events written since the last call, by group key.
	fresh := func(want int) map[string]appAssignmentEvent {
		t.Helper()
		rows, err := c.h.AdminPool().Query(c.ctx, `SELECT e.id,e.event_type,e.actor_user_id::text,e.subject_id::text,e.data::text,COALESCE(u.actor_token_id::text,''),COALESCE(u.id::text,'')
 FROM audit_events e JOIN outbox_events o ON o.topic='audit.event-recorded' AND o.payload->>'auditEventId'=e.id::text
 LEFT JOIN api_agent_domain_events l ON l.event_id=e.id LEFT JOIN api_token_audit_events u ON u.id=l.use_event_id
 WHERE e.event_type IN ($1,$2)`, storeSetEvent, storeWithdrawnEvent)
		c.must(err)
		found := map[string]appAssignmentEvent{}
		var id uuid.UUID
		var event appAssignmentEvent
		var data string
		added := 0
		_, err = pgx.ForEachRow(rows, []any{&id, &event.Type, &event.Actor, &event.Subject, &data, &event.Token, &event.Use}, func() error {
			if seen[id] {
				return nil
			}
			seen[id] = true
			added++
			event.Data = nil
			if err := json.Unmarshal([]byte(data), &event.Data); err != nil {
				return err
			}
			for key, group := range map[string]string{"design": design, "office": office} {
				if event.Data["groupId"] == group {
					found[key] = event
				}
			}
			return nil
		})
		c.must(err)
		if added != want || len(found) != want {
			t.Fatalf("%d new events for %d groups, want %d", added, len(found), want)
		}
		return found
	}
	options := func(mode string, unassign bool, updates string) map[string]any {
		return map[string]any{"installMode": mode, "removeOnUnassign": unassign, "removeOnUnenrol": false, "automaticUpdates": updates}
	}
	row := func(group string, removed bool) string {
		t.Helper()
		var id string
		c.must(c.h.ApplicationPool().QueryRow(c.ctx, `SELECT id::text FROM mdm_apps_books_group_assignments WHERE group_id=$1 AND (removed_at IS NOT NULL)=$2 ORDER BY assigned_at DESC LIMIT 1`, group, removed).Scan(&id))
		return id
	}
	// check compares one event with everything it may hold.
	check := func(got appAssignmentEvent, eventType, group, assignment string, actor map[string]any, before, after map[string]any) {
		t.Helper()
		want := map[string]any{"schemaVersion": 1.0, "unitId": unit.String(), "adamId": gitSoftwareAdam, "pricingParam": gitSoftwarePricing, "groupId": group, "assignmentId": assignment}
		for key, value := range actor {
			want[key] = value
		}
		if before != nil {
			want["before"] = before
		}
		if after != nil {
			want["after"] = after
		}
		if got.Type != eventType || got.Actor != c.owner.UserID || got.Subject != unit.String() || !reflect.DeepEqual(got.Data, want) {
			t.Fatalf("event = %s by %s on %s: %v, want %s: %v", got.Type, got.Actor, got.Subject, got.Data, eventType, want)
		}
	}
	person := map[string]any{"sessionId": c.owner.ID}
	// credential requires the event to be linked to this credential's use.
	credential := func(event appAssignmentEvent, token string) map[string]any {
		t.Helper()
		if event.Token != token || event.Use == "" {
			t.Fatalf("event linked to credential %q, want %q", event.Token, token)
		}
		return map[string]any{"agentCredentialId": token, "agentUseId": event.Use}
	}

	body := func(more string, groups ...string) string {
		return `{"unitId":"` + unit.String() + `","adamId":"` + gitSoftwareAdam + `","pricingParam":"` + gitSoftwarePricing + `","groupIds":["` + strings.Join(groups, `","`) + `"]` + more + `}`
	}
	serve := func(request *http.Request, want int) string {
		t.Helper()
		response := httptest.NewRecorder()
		console.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s %s = %d %s", request.Method, request.URL.Path, response.Code, response.Body)
		}
		return response.Body.String()
	}
	save := func(payload string) {
		t.Helper()
		serve(libraryGroupWrite(http.MethodPut, appsCataloguePath+"/assignments", payload), http.StatusNoContent)
	}

	save(body("", design, office))
	created := fresh(2)
	for key, group := range map[string]string{"design": design, "office": office} {
		check(created[key], storeSetEvent, group, row(group, false), person, nil, options("required", false, appsbooks.AutomaticUpdatesAlwaysOn))
	}
	save(body("", design, office))
	fresh(0)
	save(body(`,"groupAutomaticUpdates":[{"groupId":"`+design+`","automaticUpdates":"always-off"}]`, design, office))
	check(fresh(1)["design"], storeSetEvent, design, row(design, false), person,
		options("required", false, appsbooks.AutomaticUpdatesAlwaysOn), options("required", false, appsbooks.AutomaticUpdatesAlwaysOff))

	agent := c.mint(c.owner, apitoken.AgentOperations)
	request := httptest.NewRequest(http.MethodPut, appsCatalogueTestOrigin+appsCataloguePath+"/assignments", strings.NewReader(body("", design)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+agent.Secret)
	serve(request, http.StatusNoContent)
	removed := fresh(1)["office"]
	check(removed, storeWithdrawnEvent, office, row(office, true), credential(removed, agent.Token.ID), options("required", false, appsbooks.AutomaticUpdatesAlwaysOn), nil)

	spec := func(more string) string {
		return `{"groupKey":"office","adamId":"` + gitSoftwareAdam + `","pricingParam":"` + gitSoftwarePricing + `"` + more + `}`
	}
	c.apps(gitApp("office-notes", spec("")))
	c.must(c.applyPlan(c.planned("office-notes create")))
	applied := fresh(1)["office"]
	check(applied, storeSetEvent, office, row(office, false), credential(applied, c.apply.Token.ID), nil, options("required", false, appsbooks.AutomaticUpdatesAlwaysOn))
	c.must(c.applyPlan(c.planned("office-notes noop")))
	fresh(0)
	c.apps(gitApp("office-notes", spec(`,"installMode":"optional","removeOnUnassign":true`)))
	c.must(c.applyPlan(c.planned("office-notes update")))
	applied = fresh(1)["office"]
	check(applied, storeSetEvent, office, row(office, false), credential(applied, c.apply.Token.ID),
		options("required", false, appsbooks.AutomaticUpdatesAlwaysOn), options("optional", true, appsbooks.AutomaticUpdatesAlwaysOn))
	c.apps(gitApp("office-notes", ""))
	c.must(c.applyPlan(c.planned("office-notes delete")))
	applied = fresh(1)["office"]
	check(applied, storeWithdrawnEvent, office, row(office, true), credential(applied, c.apply.Token.ID), options("optional", true, appsbooks.AutomaticUpdatesAlwaysOn), nil)

	// An apply that a person runs from the console names their session.
	actor := codeownership.ApplyActor{UserID: uuid.MustParse(c.owner.UserID), SessionID: uuid.MustParse(c.owner.ID)}
	var assigned uuid.UUID
	c.must(pgx.BeginFunc(c.ctx, c.h.ApplicationPool(), func(tx pgx.Tx) (err error) {
		assigned, err = c.store.ApplyGroupAssignmentTx(c.ctx, tx, appsbooks.GroupAssignmentTx{Actor: actor, UnitID: unit, GroupID: c.groups["office"],
			Asset: appsbooks.Asset{AdamID: gitSoftwareAdam, PricingParam: gitSoftwarePricing}, InstallMode: "required"})
		return err
	}))
	check(fresh(1)["office"], storeSetEvent, office, assigned.String(), person, nil, options("required", false, appsbooks.AutomaticUpdatesAlwaysOn))
	c.must(pgx.BeginFunc(c.ctx, c.h.ApplicationPool(), func(tx pgx.Tx) error {
		return c.store.WithdrawGroupAssignmentsTx(c.ctx, tx, actor, []uuid.UUID{assigned})
	}))
	check(fresh(1)["office"], storeWithdrawnEvent, office, assigned.String(), person, options("required", false, appsbooks.AutomaticUpdatesAlwaysOn), nil)

	// The activity log lists them under the names it offers as filters.
	var page struct {
		Items []json.RawMessage `json:"items"`
	}
	listed := serve(mdmDeviceRouteRequest(http.MethodGet, "/api/v1/audit-events/timeline?category=mdm&eventNames="+storeSetEvent+","+storeWithdrawnEvent), http.StatusOK)
	c.must(json.Unmarshal([]byte(listed), &page))
	if len(page.Items) != len(seen) || !strings.Contains(listed, storeSetEvent) || !strings.Contains(listed, storeWithdrawnEvent) {
		t.Fatalf("the activity log lists %d of %d events: %s", len(page.Items), len(seen), listed)
	}
}
