package fleetbrewfilesuite

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenancewindow"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

type agentParityDEK struct{ key []byte }

func (provider agentParityDEK) WithDEK(_ context.Context, use func([]byte) error) error {
	return use(append([]byte(nil), provider.key...))
}

// agentParitySinkTester stands in for the outbound test delivery. during runs
// while the delivery is being sent, between the service's two transactions.
type agentParitySinkTester struct{ during func() }

func (tester *agentParitySinkTester) TestSink(context.Context, uuid.UUID) error {
	if tester.during != nil {
		tester.during()
	}
	return nil
}

const agentParityOrigin = "https://console.example.test"

// TestAgentGrantDelegatesFreshOwnerRoutes covers the operations newly open to
// an agent credential. The issuing Owner's browser and the agent get the same
// result; the agent's effect is attributed to its exact use; a stale browser
// session is refused where the grant is not; and a scoped, junk, revoked,
// demoted or disabled credential is refused without an effect.
func TestAgentGrantDelegatesFreshOwnerRoutes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	owner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cipher, err := endpointsecret.NewAESGCMCipher(agentParityDEK{key: key}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notices, err := notification.NewService(pool, cipher)
	if err != nil {
		t.Fatal(err)
	}
	tester := &agentParitySinkTester{}
	if err := notices.SetSinkTester(tester); err != nil {
		t.Fatal(err)
	}
	deliveries, err := appinstall.NewService(pool, agentParityOrigin)
	if err != nil {
		t.Fatal(err)
	}
	catalogue, err := pkgcatalogue.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	const bound = 1 << 20
	groupService := groups.NewService(pool, groups.Limits{PageItems: 100, CursorUTF8Bytes: 4096, ResponseBytes: bound, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100})
	windows := maintenancewindow.NewService(pool)
	attributes := customattribute.NewService(pool)
	declarations := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), false)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "agent-test", Ready: fleetHTTPReady{}, BrowserOrigin: agentParityOrigin, BrowserSessions: sessions,
		APITokens:             &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: agentParityOrigin},
		MaintenanceWindows:    &httpapi.MaintenanceWindowRoutesConfig{Sessions: sessions, Service: windows, ExpectedOrigin: agentParityOrigin},
		OwnerCustomAttributes: &httpapi.OwnerCustomAttributeRoutesConfig{Sessions: sessions, Service: attributes, ExpectedOrigin: agentParityOrigin},
		DeviceGroups: &httpapi.DeviceGroupRoutesConfig{Sessions: sessions, Service: groupService, ExpectedOrigin: agentParityOrigin, IngressBytes: bound, CursorUTF8Bytes: 4096, ResponseBytes: bound,
			NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100},
		Notifications:       &httpapi.NotificationRoutesConfig{Sessions: sessions, Service: notices, ExpectedOrigin: agentParityOrigin},
		MDMApplications:     &httpapi.MDMApplicationRoutesConfig{Sessions: sessions, Service: deliveries, ExpectedOrigin: agentParityOrigin, ManifestBytes: 1 << 16},
		MDMPackageCatalogue: &httpapi.MDMPackageCatalogueRoutesConfig{Sessions: sessions, Service: catalogue, ExpectedOrigin: agentParityOrigin},
		MDMDeclarations:     &httpapi.MDMDeclarationRoutesConfig{Sessions: sessions, Authority: declarations, Service: declarations, ExpectedOrigin: agentParityOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if _, err := pool.Exec(ctx, "UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1", owner.ID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body, idempotency string) *http.Request {
		var payload io.Reader
		if body != "" {
			payload = strings.NewReader(body)
		}
		r := httptest.NewRequest(method, path, payload)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if idempotency != "" {
			r.Header.Set("Idempotency-Key", idempotency)
		}
		return r
	}
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	console := func(method, path, body, idempotency string) *httptest.ResponseRecorder {
		r := request(method, path, body, idempotency)
		addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
		r.Header.Set("Origin", agentParityOrigin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		return serve(r)
	}
	bearer := func(secret, method, path, body, idempotency string) *httptest.ResponseRecorder {
		r := request(method, path, body, idempotency)
		r.Header.Set("Authorization", "Bearer "+secret)
		return serve(r)
	}
	decode := func(w *httptest.ResponseRecorder, into any) {
		t.Helper()
		if err := json.NewDecoder(w.Body).Decode(into); err != nil {
			t.Fatal(err)
		}
	}
	mint := func(issuer auth.Session, scope apitoken.Scope) apitoken.Minted {
		t.Helper()
		minted, err := tokens.Mint(ctx, issuer, apitoken.MintInput{Name: "parity " + uuid.NewString()[:8], Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return minted
	}
	grant := mint(owner, apitoken.AgentOperations)
	scoped := mint(owner, apitoken.FleetConfigExport)

	// lastUse is the newest recorded use of the grant for one route pattern,
	// carrying the issuing Owner and the credential.
	lastUse := func(route string) uuid.UUID {
		t.Helper()
		var use uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT id FROM api_token_audit_events WHERE operation='use' AND actor_token_id=$1 AND actor_user_id=$2 AND request_operation=$3 ORDER BY occurred_at DESC, id DESC LIMIT 1`, grant.Token.ID, owner.UserID, route).Scan(&use); err != nil {
			t.Fatalf("no recorded use of %s: %v", route, err)
		}
		return use
	}
	attributed := func(route, want string) {
		t.Helper()
		var resource string
		if err := pool.QueryRow(ctx, `SELECT resource_id::text FROM api_agent_resource_effects WHERE use_event_id=$1`, lastUse(route)).Scan(&resource); err != nil || resource != want {
			t.Fatalf("%s attributed to %q (%v), want %s", route, resource, err, want)
		}
	}
	// same sends one request as the browser Owner and its twin as the agent,
	// and requires the same status, or want when it is set.
	same := func(name, method, browserPath, agentPath, browserBody, agentBody, key string, want int) *httptest.ResponseRecorder {
		t.Helper()
		browserKey, agentKey := key, key
		if key != "" {
			browserKey, agentKey = "browser-"+key, "agent-"+key
		}
		browser := console(method, browserPath, browserBody, browserKey)
		if want != 0 && browser.Code != want {
			t.Fatalf("%s: browser Owner got %d %s, want %d", name, browser.Code, browser.Body, want)
		}
		agent := bearer(grant.Secret, method, agentPath, agentBody, agentKey)
		if agent.Code != browser.Code {
			t.Fatalf("%s: agent got %d %s, browser Owner got %d", name, agent.Code, agent.Body, browser.Code)
		}
		return agent
	}

	window := func() string {
		t.Helper()
		var created struct{ Window maintenancewindow.Record }
		w := console("POST", "/api/v1/maintenance-windows", `{"name":"Fixture window `+uuid.NewString()[:8]+`","kind":"weekly","timeBasis":"device-local","weekdays":32,"startMinute":1020,"endMinute":1380,"scope":{"fleetWide":true,"groupIds":[]}}`, "")
		if w.Code != 201 {
			t.Fatalf("seed window: %d %s", w.Code, w.Body)
		}
		decode(w, &created)
		return created.Window.ID
	}
	schedule := func() string {
		t.Helper()
		id := uuid.NewString()
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,created_at) VALUES($1,$2,'homebrew-install','formula','homebrew/core/jq',clock_timestamp(),clock_timestamp()+interval '1 hour','pending',clock_timestamp())`, id, owner.UserID); err != nil {
			t.Fatal(err)
		}
		return id
	}

	// Maintenance windows and the emergency override of a pending schedule.
	agentWindow := window()
	same("delete maintenance window", "DELETE", "/api/v1/maintenance-windows/"+window(), "/api/v1/maintenance-windows/"+agentWindow, "", "", "", 204)
	attributed("DELETE /api/v1/maintenance-windows/{windowId}", agentWindow)
	override := `{"confirmation":"` + maintenancewindow.OverrideConfirmation + `","reason":"Fixture emergency"}`
	agentSchedule := schedule()
	same("override maintenance", "POST", "/api/v1/operation-schedules/"+schedule()+"/maintenance-override", "/api/v1/operation-schedules/"+agentSchedule+"/maintenance-override", override, override, "", 204)
	attributed("POST /api/v1/operation-schedules/{scheduleId}/maintenance-override", agentSchedule)

	// Custom attributes: each publish replaces the set at the next revision.
	definitions := func(revision int) string {
		return fmt.Sprintf(`{"expectedRevision":%d,"definitions":[{"definitionId":"%s","name":"Asset tag","valueType":"string"}]}`, revision, uuid.NewString())
	}
	agentSet := same("publish custom attributes", "POST", "/api/v1/custom-attributes", "/api/v1/custom-attributes", definitions(0), definitions(1), "", 201)
	var published customattribute.Definitions
	decode(agentSet, &published)
	var setID, setCreator string
	if err := pool.QueryRow(ctx, `SELECT id::text, created_by_user_id::text FROM custom_attribute_definition_sets WHERE revision=$1`, published.Revision).Scan(&setID, &setCreator); err != nil || setCreator != owner.UserID {
		t.Fatalf("agent definition set creator=%q err=%v, want the issuing Owner", setCreator, err)
	}
	attributed("POST /api/v1/custom-attributes", setID)

	// Device groups: create, revise, set a rule and evaluate it.
	var browserGroup, agentGroup struct{ Result groups.MutationResult }
	created := same("create group", "POST", "/api/v1/device-groups", "/api/v1/device-groups", `{"name":"Browser group","endpointIds":[]}`, `{"name":"Agent group","endpointIds":[]}`, "group-create-key-0001", 201)
	decode(created, &agentGroup)
	if err := pool.QueryRow(ctx, `SELECT id::text FROM device_groups WHERE name='Browser group'`).Scan(&browserGroup.Result.Group.ID); err != nil {
		t.Fatal(err)
	}
	attributed("POST /api/v1/device-groups", agentGroup.Result.Group.ID)
	bg, ag := "/api/v1/device-groups/"+browserGroup.Result.Group.ID, "/api/v1/device-groups/"+agentGroup.Result.Group.ID
	same("revise group", "POST", bg+"/revisions", ag+"/revisions", `{"name":"Browser renamed","endpointIds":[],"expectedRevision":1}`, `{"name":"Agent renamed","endpointIds":[],"expectedRevision":1}`, "group-revise-key-0001", 200)
	rule := `{"predicate":{"fact":"platform","op":"equals","value":"macos"}}`
	same("set group rule", "POST", bg+"/rule", ag+"/rule", rule, rule, "", 200)
	same("evaluate group rule", "POST", bg+"/rule/evaluate", ag+"/rule/evaluate", `{}`, `{}`, "", 200)
	for _, route := range []string{"POST /api/v1/device-groups/{groupId}/revisions", "POST /api/v1/device-groups/{groupId}/rule", "POST /api/v1/device-groups/{groupId}/rule/evaluate"} {
		attributed(route, agentGroup.Result.Group.ID)
	}

	// Notifications: sink and subscription lifecycle and a test delivery.
	sinkBody := func(path string) string {
		return `{"kind":"webhook","destinationSource":"sealed","host":"","url":"https://hooks.example.test/` + path + `","signingKey":"fixture-signing-key","recipient":""}`
	}
	var browserSink, agentSink struct{ ID string }
	sinkCreated := same("create sink", "POST", "/api/v1/notifications/sinks", "/api/v1/notifications/sinks", sinkBody("browser"), sinkBody("agent"), "", 201)
	decode(sinkCreated, &agentSink)
	if err := pool.QueryRow(ctx, `SELECT id::text FROM notification_sinks WHERE id<>$1`, agentSink.ID).Scan(&browserSink.ID); err != nil {
		t.Fatal(err)
	}
	var sealed []byte
	if err := pool.QueryRow(ctx, `SELECT endpoint_url_ciphertext FROM notification_sinks WHERE id=$1`, agentSink.ID).Scan(&sealed); err != nil || len(sealed) == 0 || strings.Contains(string(sealed), "hooks.example.test/agent") {
		t.Fatalf("agent sink destination is not sealed at rest: %v", err)
	}
	attributed("POST /api/v1/notifications/sinks", agentSink.ID)
	bs, as := "/api/v1/notifications/sinks/"+browserSink.ID, "/api/v1/notifications/sinks/"+agentSink.ID
	same("update sink", "PUT", bs, as, sinkBody("browser-2"), sinkBody("agent-2"), "", 200)
	attributed("PUT /api/v1/notifications/sinks/{sinkId}", agentSink.ID)
	same("test sink", "POST", bs+"/test", as+"/test", `{}`, `{}`, "", 200)
	attributed("POST /api/v1/notifications/sinks/{sinkId}/test", agentSink.ID)
	var sinkAudit int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_audit_events WHERE sink_id=$1 AND actor_user_id=$2`, agentSink.ID, owner.UserID).Scan(&sinkAudit); err != nil || sinkAudit != 3 {
		t.Fatalf("agent sink audit rows=%d err=%v, want created, updated and tested by the Owner", sinkAudit, err)
	}
	subscription := func(sink string) string {
		return `{"sinkId":"` + sink + `","eventType":"` + string(notification.OperationFailed) + `"}`
	}
	var browserSubscription, agentSubscription struct{ ID string }
	decode(console("POST", "/api/v1/notifications/subscriptions", subscription(browserSink.ID), ""), &browserSubscription)
	subscribed := bearer(grant.Secret, "POST", "/api/v1/notifications/subscriptions", subscription(agentSink.ID), "")
	if subscribed.Code != 201 {
		t.Fatalf("agent subscribe: %d %s", subscribed.Code, subscribed.Body)
	}
	decode(subscribed, &agentSubscription)
	attributed("POST /api/v1/notifications/subscriptions", agentSubscription.ID)
	// The event record route (#1604): an agent credential holding the
	// notifications capability reads what a published event is about; a
	// credential without it is refused and learns nothing about the record.
	eventRecord, eventSubject := uuid.NewString(), uuid.NewString()
	if err := notices.PublishSubject(ctx, notification.OperationFailed, eventRecord, &notification.Ref{Kind: notification.SubjectOperation, ID: eventSubject}, nil); err != nil {
		t.Fatal(err)
	}
	recordPath := "/api/v1/notifications/event-records/" + eventRecord
	if w := bearer(grant.Secret, "GET", recordPath, "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"id":"`+eventRecord+`"`) || !strings.Contains(w.Body.String(), `"eventType":"operation.failed"`) || !strings.Contains(w.Body.String(), eventSubject) {
		t.Fatalf("event record read by a credential holding the capability: %d %s", w.Code, w.Body)
	}
	if w := bearer(scoped.Secret, "GET", recordPath, "", ""); w.Code != 403 || strings.Contains(w.Body.String(), eventSubject) {
		t.Fatalf("event record read by a credential without the capability: %d %s", w.Code, w.Body)
	}
	if w := bearer("brewmdm_junk_credential", "GET", recordPath, "", ""); w.Code != 401 {
		t.Fatalf("event record read by a junk bearer: %d", w.Code)
	}
	same("delete subscription", "DELETE", "/api/v1/notifications/subscriptions/"+browserSubscription.ID, "/api/v1/notifications/subscriptions/"+agentSubscription.ID, "", "", "", 204)
	attributed("DELETE /api/v1/notifications/subscriptions/{subscriptionId}", agentSubscription.ID)
	same("delete sink", "DELETE", bs, as, "", "", "", 204)
	attributed("DELETE /api/v1/notifications/sinks/{sinkId}", agentSink.ID)

	// Reads: delivery status and the hosted package catalogue.
	missing := uuid.NewString()
	same("deliveries of an unknown enrolment", "GET", "/api/v1/mdm/enrolments/"+missing+"/applications", "/api/v1/mdm/enrolments/"+missing+"/applications", "", "", "", 404)
	same("package catalogue", "GET", "/api/v1/mdm/package-catalogue", "/api/v1/mdm/package-catalogue", "", "", "", 200)
	same("unknown catalogue item", "GET", "/api/v1/mdm/package-catalogue/items/"+missing, "/api/v1/mdm/package-catalogue/items/"+missing, "", "", "", 404)
	same("unknown catalogue package", "GET", "/api/v1/mdm/package-catalogue/items/"+missing+"/revisions/"+missing+"/package", "/api/v1/mdm/package-catalogue/items/"+missing+"/revisions/"+missing+"/package", "", "", "", 0)
	same("catalogue assignments of an unknown item", "GET", "/api/v1/mdm/package-catalogue/items/"+missing+"/assignments", "/api/v1/mdm/package-catalogue/items/"+missing+"/assignments", "", "", "", 404)
	same("catalogue assignment status of an unknown item", "GET", "/api/v1/mdm/package-catalogue/items/"+missing+"/assignment-status", "/api/v1/mdm/package-catalogue/items/"+missing+"/assignment-status", "", "", "", 404)
	lastUse("GET /api/v1/mdm/package-catalogue/items/{itemId}/assignments")
	lastUse("GET /api/v1/mdm/package-catalogue/items/{itemId}/assignment-status")
	// The catalogue writes are delegated (#1603): the browser Owner and the
	// agent get the same refusal on an unknown item. Their recorded effects
	// are proved in agent_grant_k1cat_integration_test.go.
	catalogueItem := "/api/v1/mdm/package-catalogue/items/" + missing
	assignBody := `{"targetKind":"group","targetId":"` + missing + `","versionPolicy":"follow-approved"}`
	same("catalogue assignment on an unknown item", "POST", catalogueItem+"/assignments", catalogueItem+"/assignments", assignBody, assignBody, "", 404)
	same("catalogue withdrawal on an unknown item", "POST", catalogueItem+"/assignments/"+missing+"/withdrawal", catalogueItem+"/assignments/"+missing+"/withdrawal", "{}", "{}", "", 404)
	same("catalogue reconciliation of an unknown item", "POST", catalogueItem+"/reconciliation", catalogueItem+"/reconciliation", "{}", "{}", "", 0)
	lastUse("POST /api/v1/mdm/package-catalogue/items/{itemId}/assignments")
	lastUse("POST /api/v1/mdm/package-catalogue/items/{itemId}/assignments/{assignmentId}/withdrawal")
	lastUse("POST /api/v1/mdm/package-catalogue/items/{itemId}/reconciliation")
	lastUse("GET /api/v1/mdm/enrolments/{enrolmentId}/applications")

	// A grant may change who is in a group an endpoint secret targets, as its
	// Owner may (owner ruling, 2026-12-22). Permission is the control.
	endpointID := uuid.NewString()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1,'fixture','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, endpointID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	var secretGroup, plainGroup struct{ Result groups.MutationResult }
	decode(console("POST", "/api/v1/device-groups", `{"name":"Secret group","endpointIds":[]}`, "secret-group-create-001"), &secretGroup)
	decode(console("POST", "/api/v1/device-groups", `{"name":"Plain group","endpointIds":[]}`, "plain-group-create-0001"), &plainGroup)
	secretID := uuid.NewString()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO endpoint_secrets (id,display_name,environment_variable_name,created_by_user_id,created_at) VALUES ($1,'Fixture secret','FIXTURE_SECRET',$2,clock_timestamp())`, secretID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO endpoint_secret_group_targets (secret_id,group_id) VALUES ($1,$2)`, secretID, secretGroup.Result.Group.ID); err != nil {
		t.Fatal(err)
	}
	addMember := `{"name":"Secret group","endpointIds":["` + endpointID + `"],"expectedRevision":1}`
	sg := "/api/v1/device-groups/" + secretGroup.Result.Group.ID
	if w := bearer(grant.Secret, "POST", sg+"/revisions", addMember, "secret-group-revise-001"); w.Code != 200 {
		t.Fatalf("grant adding an endpoint to a secret-targeted group: %d %s", w.Code, w.Body)
	}
	if w := bearer(grant.Secret, "POST", sg+"/rule", rule, ""); w.Code != 200 {
		t.Fatalf("grant setting a secret-targeted group's rule: %d %s", w.Code, w.Body)
	}
	if w := bearer(grant.Secret, "POST", sg+"/rule/evaluate", `{}`, ""); w.Code != 200 {
		t.Fatalf("grant evaluating a secret-targeted group: %d %s", w.Code, w.Body)
	}
	pg := "/api/v1/device-groups/" + plainGroup.Result.Group.ID
	if w := bearer(grant.Secret, "POST", pg+"/revisions", `{"name":"Plain group","endpointIds":["`+endpointID+`"],"expectedRevision":1}`, "plain-group-revise-0001"); w.Code != 200 {
		t.Fatalf("grant adding an endpoint to an untargeted group: %d %s", w.Code, w.Body)
	}
	var plainMembers int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM device_group_memberships m JOIN device_groups g ON g.id=m.group_id AND m.revision=g.current_revision WHERE g.id=$1 AND m.endpoint_id=$2`, plainGroup.Result.Group.ID, endpointID).Scan(&plainMembers); err != nil || plainMembers != 1 {
		t.Fatalf("untargeted group membership=%d (%v), want the endpoint", plainMembers, err)
	}
	if w := bearer(grant.Secret, "POST", pg+"/rule", rule, ""); w.Code != 200 {
		t.Fatalf("grant setting an untargeted group's rule: %d %s", w.Code, w.Body)
	}
	if w := bearer(grant.Secret, "POST", pg+"/rule/evaluate", `{}`, ""); w.Code != 200 {
		t.Fatalf("grant evaluating an untargeted group: %d %s", w.Code, w.Body)
	}

	// Callers without the grant: a narrower scope, a junk bearer and a bearer
	// mixed with browser credentials are refused, and no window is deleted.
	target := window()
	if w := bearer(scoped.Secret, "DELETE", "/api/v1/maintenance-windows/"+target, "", ""); w.Code != 403 {
		t.Fatalf("scoped credential: %d", w.Code)
	}
	if w := bearer("brewmdm_junk_credential", "DELETE", "/api/v1/maintenance-windows/"+target, "", ""); w.Code != 401 {
		t.Fatalf("junk bearer: %d", w.Code)
	}
	mixed := request("DELETE", "/api/v1/maintenance-windows/"+target, "", "")
	mixed.Header.Set("Authorization", "Bearer "+grant.Secret)
	addBrowserSessionCredentials(mixed, credentials.SessionToken, credentials.CSRFToken)
	if w := serve(mixed); w.Code != 400 {
		t.Fatalf("bearer with browser credentials: %d", w.Code)
	}
	windowExists := func(id string) bool {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM maintenance_windows WHERE id=$1)`, id).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		return exists
	}
	if !windowExists(target) {
		t.Fatal("a refused caller deleted the window")
	}

	// An unknown enrolment conflicts with the target state even after admission.
	syncPath := "/api/v1/mdm/enrolments/" + missing + "/declarative-management/sync"
	same("sync of an unknown enrolment", "POST", syncPath, syncPath, `{}`, `{}`, "sync-key-00000122", http.StatusConflict)
	var syncUses, syncEffects int
	if err := pool.QueryRow(ctx, `SELECT count(*),count(d.event_id) FROM api_token_audit_events u
LEFT JOIN api_agent_domain_events d ON d.use_event_id=u.id
WHERE u.operation='use' AND u.actor_token_id=$1 AND u.actor_user_id=$2 AND u.request_operation=$3`, grant.Token.ID, owner.UserID, "POST /api/v1/mdm/enrolments/{enrolmentId}/declarative-management/sync").Scan(&syncUses, &syncEffects); err != nil || syncUses != 1 || syncEffects != 0 {
		t.Fatalf("unknown sync target: uses=%d effects=%d (%v), want one admission and no effect", syncUses, syncEffects, err)
	}

	// Session freshness: deleting a maintenance window is routine (#1550), so
	// a browser session whose proof is a day old is admitted, and so
	// is the grant, whose issuance needed a fresh Owner.
	staleWindow := window()
	if _, err := pool.Exec(ctx, "UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1", owner.ID); err != nil {
		t.Fatal(err)
	}
	browserWindow := window()
	if w := console("DELETE", "/api/v1/maintenance-windows/"+browserWindow, "", ""); w.Code != 204 {
		t.Fatalf("browser Owner a day after sign-in deleting a window: %d %s, want 204", w.Code, w.Body)
	}
	if w := bearer(grant.Secret, "DELETE", "/api/v1/maintenance-windows/"+staleWindow, "", ""); w.Code != 204 {
		t.Fatalf("grant deleting a window while its Owner's browser is stale: %d %s", w.Code, w.Body)
	}

	if _, err := pool.Exec(ctx, "UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1", owner.ID); err != nil {
		t.Fatal(err)
	}

	// The service rechecks the grant in its own transaction. Each use below
	// is admitted and succeeds once before revocation; the same use, context
	// and session are then refused, so the refusal comes from that recheck.
	admit := func(route string, capability authz.Capability) (context.Context, auth.Session) {
		t.Helper()
		admitted, err := tokens.AdmitAgent(ctx, grant.Secret, route)
		if err != nil {
			t.Fatal(err)
		}
		session := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(grant.Token.ID), UseID: admitted.UseID, Capability: capability}}
		return audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), admitted.UseID), session
	}
	digest := func() []byte {
		value := make([]byte, 32)
		if _, err := rand.Read(value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	webhook := func(path string) notification.SinkInput {
		return notification.SinkInput{Kind: "webhook", DestinationSource: "sealed", URL: "https://hooks.example.test/" + path, SigningKey: "fixture-signing-key"}
	}
	type recheck struct {
		name   string
		before func() error
		after  func() error
		refuse error
	}
	var rechecks []recheck
	add := func(name, route string, capability authz.Capability, refuse error, call func(context.Context, auth.Session, bool) error) {
		t.Helper()
		useCtx, useSession := admit(route, capability)
		rechecks = append(rechecks, recheck{name: name, refuse: refuse,
			before: func() error { return call(useCtx, useSession, false) },
			after:  func() error { return call(useCtx, useSession, true) }})
	}
	add("group create", "POST /api/v1/device-groups", authz.DeviceGroupsManage, groups.ErrForbidden, func(c context.Context, _ auth.Session, late bool) error {
		_, err := groupService.Create(c, groups.CreateInput{UserID: owner.UserID, Name: fmt.Sprintf("Recheck create %t", late), EndpointIDs: []string{}, IdempotencyDigest: digest(), RequestFingerprint: digest()})
		return err
	})
	add("group revise", "POST /api/v1/device-groups/{groupId}/revisions", authz.DeviceGroupsManage, groups.ErrForbidden, func(c context.Context, _ auth.Session, late bool) error {
		_, err := groupService.ReviseAt(c, groups.ReviseInput{UserID: owner.UserID, GroupID: agentGroup.Result.Group.ID, Name: fmt.Sprintf("Recheck revise %t", late), EndpointIDs: []string{}, IdempotencyDigest: digest(), RequestFingerprint: digest()}, 0)
		return err
	})
	add("group rule", "POST /api/v1/device-groups/{groupId}/rule", authz.DeviceGroupsManage, groups.ErrForbidden, func(c context.Context, _ auth.Session, _ bool) error {
		return groupService.SetRule(c, groups.SetRuleInput{UserID: owner.UserID, GroupID: agentGroup.Result.Group.ID, Rule: groups.Rule{Predicate: &groups.Predicate{Fact: "platform", Op: "equals", Value: "macos"}}})
	})
	add("group evaluate", "POST /api/v1/device-groups/{groupId}/rule/evaluate", authz.DeviceGroupsManage, groups.ErrForbidden, func(c context.Context, _ auth.Session, _ bool) error {
		_, _, err := groupService.Evaluate(c, groups.EvaluateInput{UserID: owner.UserID, GroupID: agentGroup.Result.Group.ID, TriggerKind: "on-demand"})
		return err
	})
	firstWindow := window()
	add("window delete", "DELETE /api/v1/maintenance-windows/{windowId}", authz.OperationsCreate, maintenancewindow.ErrForbidden, func(c context.Context, s auth.Session, late bool) error {
		if late {
			return windows.Delete(c, s, target)
		}
		return windows.Delete(c, s, firstWindow)
	})
	add("sink create", "POST /api/v1/notifications/sinks", authz.NotificationsManage, notification.ErrForbidden, func(c context.Context, s auth.Session, late bool) error {
		_, err := notices.CreateSink(c, s, webhook(fmt.Sprintf("recheck-create-%t", late)))
		return err
	})
	var recheckSink, doomedSink struct{ ID string }
	decode(console("POST", "/api/v1/notifications/sinks", sinkBody("recheck"), ""), &recheckSink)
	decode(console("POST", "/api/v1/notifications/sinks", sinkBody("doomed"), ""), &doomedSink)
	add("sink update", "PUT /api/v1/notifications/sinks/{sinkId}", authz.NotificationsManage, notification.ErrForbidden, func(c context.Context, s auth.Session, late bool) error {
		_, err := notices.UpdateSink(c, s, recheckSink.ID, webhook(fmt.Sprintf("recheck-update-%t", late)))
		return err
	})
	add("sink test", "POST /api/v1/notifications/sinks/{sinkId}/test", authz.NotificationsManage, notification.ErrForbidden, func(c context.Context, s auth.Session, _ bool) error {
		_, err := notices.TestSink(c, s, recheckSink.ID)
		return err
	})
	add("sink delete", "DELETE /api/v1/notifications/sinks/{sinkId}", authz.NotificationsManage, notification.ErrForbidden, func(c context.Context, s auth.Session, late bool) error {
		if late {
			return notices.DeleteSink(c, s, recheckSink.ID)
		}
		return notices.DeleteSink(c, s, doomedSink.ID)
	})
	add("attribute publish", "POST /api/v1/custom-attributes", authz.CustomAttributesManage, customattribute.ErrForbidden, func(c context.Context, s auth.Session, late bool) error {
		revision := published.Revision
		if late {
			revision++
		}
		_, err := attributes.Create(c, s, revision, nil)
		return err
	})
	add("delivery read", "GET /api/v1/mdm/enrolments/{enrolmentId}/applications", authz.FleetRead, appinstall.ErrForbidden, func(c context.Context, s auth.Session, _ bool) error {
		if _, err := deliveries.ReadDeliveries(c, s, uuid.MustParse(missing)); !errors.Is(err, appinstall.ErrNotFound) {
			return err
		}
		return nil
	})
	add("catalogue read", "GET /api/v1/mdm/package-catalogue", authz.FleetRead, pkgcatalogue.ErrForbidden, func(c context.Context, s auth.Session, _ bool) error {
		_, err := catalogue.ReadCatalogue(c, s)
		return err
	})
	// A grant revoked while its test delivery is being sent records no test
	// and no use link.
	racing := mint(owner, apitoken.AgentOperations)
	raceUse, err := tokens.AdmitAgent(ctx, racing.Secret, "POST /api/v1/notifications/sinks/{sinkId}/test")
	if err != nil {
		t.Fatal(err)
	}
	raceSession := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(racing.Token.ID), UseID: raceUse.UseID, Capability: authz.NotificationsManage}}
	raceCtx := audit.WithAgentUse(auth.WithAdmittedAgent(ctx, raceSession), raceUse.UseID)
	testsFired := func() int {
		var n int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM notification_audit_events WHERE action='sink-test-fired') + (SELECT count(*) FROM api_agent_resource_effects WHERE use_event_id=$1)`, raceUse.UseID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	firedBefore := testsFired()
	tester.during = func() {
		if err := tokens.Revoke(ctx, owner, racing.Token.ID); err != nil {
			t.Errorf("revoke during the test delivery: %v", err)
		}
	}
	if _, err := notices.TestSink(raceCtx, raceSession, recheckSink.ID); !errors.Is(err, notification.ErrForbidden) {
		t.Errorf("test delivery whose grant was revoked mid-send: %v, want forbidden", err)
	}
	tester.during = nil
	if firedAfter := testsFired(); firedAfter != firedBefore {
		t.Errorf("a test delivery revoked mid-send was recorded: %d rows before, %d after", firedBefore, firedAfter)
	}

	for _, check := range rechecks {
		if err := check.before(); err != nil {
			t.Fatalf("%s before revocation: %v", check.name, err)
		}
	}
	if w := console("DELETE", "/api/v1/access/api-tokens/"+grant.Token.ID, "", ""); w.Code != 204 {
		t.Fatalf("console revocation: %d %s", w.Code, w.Body)
	}
	revokedAt := map[string]string{}
	for _, table := range []string{"device_groups", "device_group_revisions", "device_group_rule_evaluations", "notification_sinks", "notification_audit_events", "custom_attribute_definition_sets", "maintenance_windows", "api_agent_resource_effects"} {
		var rows string
		// #nosec G202 -- table is one of the fixed names above.
		if err := h.AdminPool().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text), '[]'::jsonb)::text FROM `+table+` AS r`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		revokedAt[table] = rows
	}
	for _, check := range rechecks {
		if err := check.after(); !errors.Is(err, check.refuse) {
			t.Errorf("%s after revocation with the same admitted use: %v, want %v", check.name, err, check.refuse)
		}
	}
	for table, before := range revokedAt {
		var rows string
		// #nosec G202 -- table is one of the fixed names above.
		if err := h.AdminPool().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text), '[]'::jsonb)::text FROM `+table+` AS r`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows != before {
			t.Errorf("%s changed after revocation", table)
		}
	}
	if !windowExists(target) {
		t.Fatal("a revoked use deleted the window")
	}
	// After revocation every newly delegated route refuses the bearer.
	for _, path := range []struct{ method, path string }{
		{"DELETE", "/api/v1/maintenance-windows/" + target},
		{"POST", "/api/v1/device-groups"},
		{"POST", "/api/v1/notifications/sinks"},
		{"POST", "/api/v1/custom-attributes"},
		{"GET", "/api/v1/mdm/package-catalogue"},
		{"GET", "/api/v1/mdm/enrolments/" + missing + "/applications"},
	} {
		if w := bearer(grant.Secret, path.method, path.path, "", ""); w.Code != 401 {
			t.Errorf("revoked grant %s %s: %d", path.method, path.path, w.Code)
		}
	}
	if !windowExists(target) {
		t.Fatal("a revoked grant deleted the window")
	}

	// Disabling the issuer or losing both Owner and Admin roles ends the grant
	// (issue #89, 07-credential-lifecycle.md).
	for _, loss := range []string{"UPDATE users SET state='disabled' WHERE id=$1", "UPDATE access_assignments SET role='operator' WHERE user_id=$1"} {
		issuer := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
		lost := mint(issuer, apitoken.AgentOperations)
		if _, err := h.MigrationPool().Exec(ctx, loss, issuer.UserID); err != nil {
			t.Fatal(err)
		}
		if w := bearer(lost.Secret, "DELETE", "/api/v1/maintenance-windows/"+target, "", ""); w.Code != 403 {
			t.Errorf("%s: grant got %d, want 403", loss, w.Code)
		}
	}
	if !windowExists(target) {
		t.Fatal("a grant without Owner authority deleted the window")
	}
	// The credential itself is stored only as a digest: no row of the token,
	// audit or effect tables carries the bearer value.
	for _, table := range []string{"api_tokens", "api_token_audit_events", "api_agent_resource_effects", "api_agent_domain_events", "audit_events", "notification_audit_events", "maintenance_window_audit"} {
		var leaked int
		// #nosec G202 -- table is one of the fixed names above.
		if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM `+table+` AS r WHERE strpos(to_jsonb(r)::text, $1) > 0`, grant.Secret).Scan(&leaked); err != nil || leaked != 0 {
			t.Fatalf("%s rows carrying the bearer value=%d (%v)", table, leaked, err)
		}
	}
}
