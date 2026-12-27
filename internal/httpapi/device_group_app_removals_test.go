package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const groupEditBundle = "com.example.notes"

// groupEditConsole asks the group routes, with real sessions, what an edit
// removes.
type groupEditConsole struct {
	*gitSoftwareConsole
	unit    uuid.UUID
	console http.Handler
}

func newGroupEditConsole(t *testing.T) *groupEditConsole {
	t.Helper()
	g := &groupEditConsole{gitSoftwareConsole: newGitSoftwareConsole(t)}
	limits, err := adminapi.LimitsV1()
	g.must(err)
	sessions := auth.NewStore(g.h.ApplicationPool())
	g.console = g.composeWith(false, func(config *RouterConfig) {
		config.BrowserSessions, config.DeviceGroupScopes, config.BrowserOrigin = sessions, sessions, "https://console.example.test"
		config.DeviceGroups = &DeviceGroupRoutesConfig{Sessions: sessions, Service: g.fleetApplyFixture.groups, ExpectedOrigin: "https://console.example.test", IngressBytes: limits.ResponseBytes, CursorUTF8Bytes: limits.CursorUTF8Bytes,
			ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: 100}
	})
	g.unit = g.location(9)
	g.seed(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES($1,$2,clock_timestamp())`, gitSoftwareAdam, groupEditBundle)
	return g
}

// assign gives a group the app in the console.
func (g *groupEditConsole) assign(group uuid.UUID, removeOnUnassign bool) {
	g.t.Helper()
	g.seed(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,remove_on_unassign) VALUES(gen_random_uuid(),$1,$2,$3,$4,$5,clock_timestamp(),$6)`,
		g.unit, gitSoftwareAdam, gitSoftwarePricing, group, g.owner.UserID, removeOnUnassign)
}

// group makes a console group with these phones in it.
func (g *groupEditConsole) group(name string, phones ...uuid.UUID) uuid.UUID {
	g.t.Helper()
	g.groups[name] = uuid.MustParse(g.consoleGroup(name))
	for _, phone := range phones {
		g.join(name, phone)
	}
	return g.groups[name]
}

// person signs someone in and returns the cookies and headers of the session.
func (g *groupEditConsole) person(role string, customRole any) (uuid.UUID, http.Header) {
	g.t.Helper()
	user, session := uuid.New(), uuid.New()
	token, csrf := mountedSyncSecretDigest("fixture-token", user[:]), mountedSyncSecretDigest("fixture-csrf", user[:])
	tokenDigest, csrfDigest := mountedSyncSecretDigest("brewmdm.session-token/v1", token[:]), mountedSyncSecretDigest("brewmdm.session-csrf/v1", csrf[:])
	g.seed(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,custom_role_id,limited) SELECT id,$2,$3,false FROM person`, user, role, customRole)
	g.seed(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, user, tokenDigest[:], csrfDigest[:])
	testdb.SignIn(g.ctx, g.t, g.h.ApplicationPool(), session)
	encodedCSRF := base64.RawURLEncoding.EncodeToString(csrf[:])
	header := http.Header{}
	header.Set("Content-Type", "application/json")
	header.Set("Origin", "https://console.example.test")
	header.Set("Sec-Fetch-Site", "same-origin")
	header.Set("Sec-Fetch-Mode", "cors")
	header.Set("X-CSRF-Token", encodedCSRF)
	header.Set("Cookie", "__Host-brewmdm-session="+base64.RawURLEncoding.EncodeToString(token[:])+"; __Host-brewmdm-csrf="+encodedCSRF)
	return user, header
}

func (g *groupEditConsole) ask(header http.Header, group uuid.UUID, body string, want int) string {
	g.t.Helper()
	request := httptest.NewRequest(http.MethodPost, "https://console.example.test/api/v1/device-groups/"+group.String()+"/app-removals", strings.NewReader(body))
	request.Header = header.Clone()
	response := httptest.NewRecorder()
	g.console.ServeHTTP(response, request)
	if response.Code != want {
		g.t.Fatalf("%s = %d %s, want %d", body, response.Code, response.Body, want)
	}
	return response.Body.String()
}

// removes asks about an edit and returns the answer as "bundle count [serials]",
// with "git" for an app that Git gives the group.
func (g *groupEditConsole) removes(header http.Header, group uuid.UUID, body string) string {
	g.t.Helper()
	var answer groups.AppRemovals
	g.must(json.Unmarshal([]byte(g.ask(header, group, body, http.StatusOK)), &answer))
	out := []string{}
	for _, app := range answer.Apps {
		serials := []string{}
		for _, device := range app.Devices {
			serials = append(serials, *device.SerialNumber)
		}
		mark := ""
		if app.SetInGit {
			mark = " git"
		}
		out = append(out, fmt.Sprintf("%s %d %v%s", app.BundleIdentifier, app.DeviceCount, serials, mark))
	}
	if answer.AtLeast {
		out = append(out, "at least")
	}
	return strings.Join(out, ", ")
}

func membersBody(phones ...uuid.UUID) string {
	ids := []string{}
	for _, phone := range phones {
		ids = append(ids, phone.String())
	}
	raw, _ := json.Marshal(map[string]any{"endpointIds": []string{}, "enrolmentIds": ids})
	return string(raw)
}

func (g *groupEditConsole) uninstalls() int {
	g.t.Helper()
	return g.count(`SELECT count(*) FROM mdm_managed_app_removal_checks`)
}

// Before a static group's members change, the server names each app that would go
// from a device, however the app got there, and leaves out one that another group
// still gives. The question itself changes nothing, and the save does what it said.
func TestGroupEditNamesTheAppsItRemoves(t *testing.T) {
	t.Parallel()
	g := newGroupEditConsole(t)
	_, owner := g.person("owner", nil)
	sent, declared := g.installedPhone(g.unit, "EXAMPLE-1"), g.declaredPhone(g.unit, "EXAMPLE-2")
	sentKept, declaredKept := g.installedPhone(g.unit, "EXAMPLE-3"), g.declaredPhone(g.unit, "EXAMPLE-4")
	stays := g.installedPhone(g.unit, "EXAMPLE-5")
	office := g.groups["office"]
	for _, phone := range []uuid.UUID{sent, declared, sentKept, declaredKept, stays} {
		g.join("office", phone)
	}
	g.assign(g.group("Other", sentKept, declaredKept), true)
	g.apps(gitApp("office-notes", `{"groupKey":"office","adamId":"`+gitSoftwareAdam+`","pricingParam":"`+gitSoftwarePricing+`","removeOnUnassign":true}`))
	g.must(g.applyPlan(g.planned("office-notes create")))

	// Git keeps the group, so the console can edit it only while that is suspended.
	g.ask(owner, office, membersBody(stays), http.StatusConflict)
	g.suspend("group", office)
	if got, want := g.removes(owner, office, membersBody(stays)), groupEditBundle+" 2 [EXAMPLE-2 EXAMPLE-1] git"; got != want {
		t.Errorf("four phones leave: %q, want %q", got, want)
	}
	for name, body := range map[string]string{
		"nobody leaves":                      membersBody(sent, declared, sentKept, declaredKept, stays),
		"only phones with the app elsewhere": membersBody(sent, declared, stays),
		"the MDM members are not mentioned":  `{"endpointIds":[]}`,
	} {
		if got := g.removes(owner, office, body); got != "" {
			t.Errorf("%s: %q, want nothing", name, got)
		}
	}

	// Without the removal option only the app sent by declaration goes, and this
	// assignment is the console's own.
	console := g.group("Console", g.installedPhone(g.unit, "EXAMPLE-6"), g.declaredPhone(g.unit, "EXAMPLE-7"))
	g.assign(console, false)
	if got, want := g.removes(owner, console, membersBody()), groupEditBundle+" 1 [EXAMPLE-7]"; got != want {
		t.Errorf("a console assignment: %q, want %q", got, want)
	}

	if n, revision := g.uninstalls(), g.count(`SELECT current_revision FROM device_groups WHERE id=$1`, office); n != 0 || revision != 1 {
		t.Fatalf("asking queued %d uninstalls and left the group at revision %d", n, revision)
	}
	_, err := g.fleetApplyFixture.groups.ReviseAt(g.ctx, groups.ReviseInput{UserID: g.owner.UserID, SessionID: g.owner.ID, GroupID: office.String(), Name: "Office", EndpointIDs: []string{}, EnrolmentIDs: []string{stays.String()},
		IdempotencyDigest: digestOf("save"), RequestFingerprint: digestOf("save fingerprint")}, 1)
	g.must(err)
	if n := g.count(`SELECT count(*) FROM mdm_managed_app_removal_checks r JOIN mdm_enrolment_queue q ON q.id=r.queue_id WHERE q.enrolment_id=$1`, sent); n != 1 || g.uninstalls() != 1 {
		t.Errorf("the save queued %d uninstalls, %d of them for the phone that was named, want that one", g.uninstalls(), n)
	}
}

// A new rule takes away only apps sent by declaration: an app installed by command
// stays, and the answer does not claim otherwise.
func TestGroupRuleEditNamesTheAppsItRemoves(t *testing.T) {
	t.Parallel()
	g := newGroupEditConsole(t)
	_, owner := g.person("owner", nil)
	service := g.fleetApplyFixture.groups
	g.installedPhone(g.unit, "EXAMPLE-1")
	g.declaredPhone(g.unit, "EXAMPLE-2")
	g.assign(g.group("Other", g.declaredPhone(g.unit, "EXAMPLE-3")), true)
	phones := g.group("Phones")
	g.assign(phones, true)
	platform := func(value string) groups.Rule {
		return groups.Rule{Predicate: &groups.Predicate{Fact: "platform", Op: "equals", Value: value}}
	}
	save := func(rule groups.Rule, members int) {
		t.Helper()
		g.must(service.SetRule(g.ctx, groups.SetRuleInput{UserID: g.owner.UserID, SessionID: g.owner.ID, GroupID: phones.String(), Rule: rule}))
		_, _, err := service.Evaluate(g.ctx, groups.EvaluateInput{UserID: g.owner.UserID, SessionID: g.owner.ID, GroupID: phones.String(), TriggerKind: "on-demand"})
		g.must(err)
		if n := g.count(`SELECT count(*) FROM device_group_enrolment_memberships m JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision WHERE g.id=$1`, phones); n != members {
			t.Fatalf("the rule holds %d phones, want %d", n, members)
		}
	}
	asked := func(rule groups.Rule) string {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"rule": rule})
		g.must(err)
		return g.removes(owner, phones, string(raw))
	}
	save(platform("ios"), 3)

	if got := asked(platform("ios")); got != "" {
		t.Errorf("the same rule: %q, want nothing", got)
	}
	if got, want := asked(platform("macos")), groupEditBundle+" 1 [EXAMPLE-2]"; got != want {
		t.Errorf("a rule that leaves every phone out: %q, want %q", got, want)
	}
	g.ask(owner, phones, membersBody(), http.StatusConflict)
	save(platform("macos"), 0)
	if n := g.uninstalls(); n != 0 {
		t.Errorf("the new rule queued %d uninstalls that the answer did not name", n)
	}
}

// The question needs the right to make the edit. It names no device to a person
// who may not read the fleet, and is refused to one limited to some groups, as the
// edit is.
func TestGroupEditRemovalsFollowTheRightsOfTheEdit(t *testing.T) {
	t.Parallel()
	g := newGroupEditConsole(t)
	group := g.group("Console", g.declaredPhone(g.unit, "EXAMPLE-1"))
	g.assign(group, false)
	_, admin := g.person("admin", nil)
	if got, want := g.removes(admin, group, membersBody()), groupEditBundle+" 1 [EXAMPLE-1]"; got != want {
		t.Fatalf("an Admin is told %q, want %q", got, want)
	}

	role := uuid.New()
	g.seed(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Groups only',1,$2,now(),$2,now())`, role, g.owner.UserID)
	g.seed(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'device-groups.read'),($1,'device-groups.manage')`, role)
	_, groupsOnly := g.person("custom", role)
	if got, want := g.removes(groupsOnly, group, membersBody()), groupEditBundle+" 1 []"; got != want {
		t.Errorf("a person who cannot read the fleet is told %q, want %q", got, want)
	}
	// A rule answers for every device, so it needs the right to read its facts.
	rule := `{"rule":{"predicate":{"fact":"platform","op":"equals","value":"macos"}}}`
	g.ask(admin, group, rule, http.StatusOK)
	g.ask(groupsOnly, group, rule, http.StatusForbidden)

	_, auditor := g.person("auditor", nil)
	scopedUser, scoped := g.person("custom", role)
	g.seed(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, scopedUser, g.owner.UserID)
	g.seed(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, scopedUser, group)
	for name, header := range map[string]http.Header{"an auditor": auditor, "a person limited to this group": scoped} {
		if body := g.ask(header, group, membersBody(), http.StatusForbidden); strings.Contains(body, "EXAMPLE") || strings.Contains(body, groupEditBundle) {
			t.Errorf("the refusal to %s names what it protects: %s", name, body)
		}
	}

	g.ask(admin, uuid.New(), membersBody(), http.StatusNotFound)
	for _, body := range []string{`{}`, `{"enrolmentIds":[]}`, `{"rule":null}`, `{"rule":{"predicate":{"fact":"platform","op":"equals","value":"ios"}},"endpointIds":[]}`, `{"endpointIds":["not-an-id"]}`} {
		g.ask(admin, group, body, http.StatusBadRequest)
	}
}

// The counts stop at the limit that a Git plan has, and then say so.
func TestGroupEditRemovalsStopAtTheLimitOfAPlan(t *testing.T) {
	t.Parallel()
	const limit = 10000 // planAppRemovals in api/fleet-config-limits.v1.json.
	const phones = limit/2 + 1
	d := newGitDeparture(t, phones, phones)
	var group uuid.UUID
	d.must(d.h.ApplicationPool().QueryRow(d.ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_class='group'`).Scan(&group))
	_, err := codeownership.NewService(d.h.ApplicationPool()).Suspend(d.ctx, codeownership.SuspendInput{UserID: d.owner.UserID, SessionID: d.owner.ID, Class: "group", ResourceID: group.String(), Reason: "Outage"})
	d.must(err)
	ask := func() (int, bool) {
		t.Helper()
		started := time.Now()
		answer, err := d.groups.PreviewAppRemovals(d.ctx, groups.AppRemovalsInput{UserID: d.owner.UserID, SessionID: d.owner.ID, GroupID: group.String(), EndpointIDs: []string{}, EnrolmentIDs: []string{}}, layercompose.PreviewProfileRemovals)
		d.must(err)
		t.Logf("answered in %s", time.Since(started))
		total := 0
		for _, app := range answer.Apps {
			total += app.DeviceCount
			if len(app.Devices) != 50 {
				t.Errorf("%s names %d devices, want one page of 50", app.BundleIdentifier, len(app.Devices))
			}
		}
		return total, answer.AtLeast
	}
	if total, atLeast := ask(); total <= limit || !atLeast {
		t.Errorf("%d removals counted as %d, at least %v", 2*phones, total, atLeast)
	}
	d.exec(`UPDATE mdm_apps_books_installs SET retired_at=clock_timestamp() WHERE serial_number='EXAMPLE1'`)
	if total, atLeast := ask(); total != limit || atLeast {
		t.Errorf("%d removals counted as %d, at least %v", limit, total, atLeast)
	}
}
