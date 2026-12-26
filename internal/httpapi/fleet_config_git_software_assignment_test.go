package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// gitSoftwareConsole is the fixture with the console's own two services, which
// an apply also writes through.
type gitSoftwareConsole struct {
	*gitSoftwareFixture
	catalogue *pkgcatalogue.Service
	store     *appsbooks.CatalogueService
	applied   int
}

func newGitSoftwareConsole(t *testing.T) *gitSoftwareConsole {
	t.Helper()
	c := &gitSoftwareConsole{gitSoftwareFixture: newGitSoftwareFixture(t, nil)}
	limits, err := adminapi.LimitsV1()
	c.must(err)
	c.catalogue, err = pkgcatalogue.NewService(c.h.ApplicationPool())
	c.must(err)
	c.store, err = appsbooks.NewCatalogueService(c.h.ApplicationPool(), limits)
	c.must(err)
	// Every router of the fixture shares one apply service.
	c.router = c.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.gitTransport = c.source
		config.FleetConfigApply.Service.UsePackageAssignments(c.catalogue)
		config.FleetConfigApply.Service.UseAppStoreAssignments(c.store)
	})
	return c
}

func (c *gitSoftwareConsole) must(err error) {
	c.t.Helper()
	if err != nil {
		c.t.Fatal(err)
	}
}

// planned prepares a plan and requires exactly these changes, as "key action".
func (c *gitSoftwareConsole) planned(want string, adopt ...string) fleetclient.ReviewedPlan {
	c.t.Helper()
	reviewed, err := c.planner.PlanGit(c.ctx, adopt...)
	c.must(err)
	got := []string{}
	for _, entry := range reviewed.Plan.Entries {
		got = append(got, entry.Key+" "+entry.Action)
	}
	if strings.Join(got, ", ") != want {
		c.t.Fatalf("plan = %q, want %q", strings.Join(got, ", "), want)
	}
	return reviewed
}

func (c *gitSoftwareConsole) applyPlan(reviewed fleetclient.ReviewedPlan) error {
	c.applied++
	_, err := c.applier.Apply(c.ctx, reviewed, reviewed.Plan.PlanDigest, fmt.Sprintf("git-software-apply-%04d", c.applied))
	return err
}

func (c *gitSoftwareConsole) codeOwned(err error, key string) {
	c.t.Helper()
	var conflict *codeownership.Conflict
	if !errors.As(err, &conflict) || conflict.ResourceKey != key || conflict.SourceRevision != c.source.commit {
		c.t.Fatalf("console change to %s, which Git owns: %v", key, err)
	}
}

func (c *gitSoftwareConsole) suspend(class string, id uuid.UUID) {
	c.t.Helper()
	metadata, err := codeownership.NewService(c.h.ApplicationPool()).Suspend(c.ctx, codeownership.SuspendInput{UserID: c.owner.UserID, SessionID: c.owner.ID, Class: class, ResourceID: id.String(), Reason: "Outage"})
	c.must(err)
	if metadata.State != "suspended" {
		c.t.Fatalf("suspended = %+v", metadata)
	}
}

// bound is the assignment a key names now.
func (c *gitSoftwareConsole) bound(key string) uuid.UUID {
	c.t.Helper()
	var id uuid.UUID
	c.must(c.h.ApplicationPool().QueryRow(c.ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key=$1`, key).Scan(&id))
	return id
}

// refusal prepares a plan through the route and returns the reason it was refused.
func (c *gitSoftwareConsole) refusal() string {
	c.t.Helper()
	response := c.post("plan", c.plan.Secret, "", []byte(`{"source":"connection"}`), nil)
	var body struct {
		Error string `json:"error"`
		Cause string `json:"cause"`
	}
	if response.Code != http.StatusUnprocessableEntity || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.Error != "unrepresentable-resource" {
		c.t.Fatalf("plan = %d %s, want a refusal", response.Code, response.Body)
	}
	return body.Cause
}

// Git creates, changes, adopts and withdraws the console's own kind of package
// assignment, through the console's writer.
func TestGitConnectionPlanAppliesPackageAssignments(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	const installer = "com.example.editor"
	item := c.item(installer, "command")
	first, firstDigest := c.revision(item, 1, true)
	second, secondDigest := c.revision(item, 2, true)
	pin := func(group, digest string) string {
		return `{"groupKey":"` + group + `","installerIdentifier":"` + installer + `","versionPolicy":"fixed","contentDigest":"` + digest + `"}`
	}
	live := func(group string) (id, revision uuid.UUID) {
		t.Helper()
		var pinned *uuid.UUID
		c.must(c.h.ApplicationPool().QueryRow(c.ctx, `SELECT id,revision_id FROM mdm_package_catalogue_assignments WHERE item_id=$1 AND group_id=$2 AND withdrawn_at IS NULL`, item, c.groups[group]).Scan(&id, &pinned))
		if pinned != nil {
			revision = *pinned
		}
		return id, revision
	}
	owned := func(id uuid.UUID, state, drift string) {
		t.Helper()
		page, err := c.catalogue.ReadAssignments(c.ctx, c.owner, item)
		c.must(err)
		for _, assignment := range page.Items {
			if assignment.ID == id.String() {
				if o := assignment.Ownership; o == nil || o.State != state || o.Drift != drift || o.ResourceKey != "office-editor" {
					t.Fatalf("ownership = %+v, want %s %s", o, state, drift)
				}
				return
			}
		}
		t.Fatalf("the console does not list assignment %s", id)
	}

	c.packages(gitPackage("office-editor", pin("office", firstDigest)))
	c.must(c.applyPlan(c.planned("office-editor create")))
	created, revision := live("office")
	if revision != first || c.bound("office-editor") != created {
		t.Fatalf("created %s with revision %s", created, revision)
	}
	// The console's own audit event names the person and the token.
	if n := c.count(`SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.assignment-set' AND actor_user_id=$1::uuid AND data->>'agentCredentialId'=$2::text AND data->>'assignmentId'=$3::text`,
		c.owner.UserID, c.apply.Token.ID, created.String()); n != 1 {
		t.Fatalf("%d assignment events name the apply token, want one", n)
	}
	c.planned("office-editor noop")
	owned(created, "code-owned", "in-sync")

	// The console can neither withdraw nor replace it.
	_, err := c.catalogue.WithdrawAssignment(c.ctx, c.owner, item, created)
	c.codeOwned(err, "office-editor")
	follow := pkgcatalogue.AssignmentInput{TargetKind: "group", TargetID: c.groups["office"].String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved}
	_, _, err = c.catalogue.SetAssignment(c.ctx, c.owner, item, follow)
	c.codeOwned(err, "office-editor")

	// A change replaces the assignment, and the key follows.
	c.packages(gitPackage("office-editor", pin("office", secondDigest)))
	c.must(c.applyPlan(c.planned("office-editor update")))
	changed, revision := live("office")
	if changed == created || revision != second || c.bound("office-editor") != changed {
		t.Fatalf("changed %s with revision %s", changed, revision)
	}
	owned(changed, "code-owned", "in-sync")

	// A suspension makes a reviewed plan stale and opens the console.
	c.packages(gitPackage("office-editor", pin("office", firstDigest)))
	reviewed := c.planned("office-editor update")
	c.suspend("package_assignment", changed)
	owned(changed, "suspended", "suspended")
	c.refused(c.applyPlan(reviewed), "stale-plan", "")
	_, err = c.catalogue.WithdrawAssignment(c.ctx, c.owner, item, changed)
	c.must(err)
	c.must(c.applyPlan(c.planned("office-editor update")))
	restored, revision := live("office")
	if revision != first {
		t.Fatalf("restored revision %s, want %s", revision, first)
	}
	owned(restored, "code-owned", "in-sync")

	// An assignment made in the console changes only once it is adopted.
	follow.TargetID = c.groups["design"].String()
	existing, _, err := c.catalogue.SetAssignment(c.ctx, c.owner, item, follow)
	c.must(err)
	c.packages(gitPackage("design-editor", pin("design", secondDigest)), gitPackage("office-editor", pin("office", firstDigest)))
	_, err = c.planner.PlanGit(c.ctx)
	c.refused(err, "unrepresentable-resource", "design-editor")
	if id, _ := live("design"); id.String() != existing.ID {
		t.Fatal("a refused plan changed the console's assignment")
	}
	c.must(c.applyPlan(c.planned("design-editor adopt, office-editor noop", "design-editor")))
	if id, revision := live("design"); revision != second || c.bound("design-editor") != id {
		t.Fatalf("adopted %s with revision %s", id, revision)
	}

	// Taking a key out of Git leaves the assignment. Absent withdraws it.
	c.packages(gitPackage("design-editor", pin("design", secondDigest)))
	c.planned("design-editor noop")
	c.packages(gitPackage("design-editor", pin("design", secondDigest)), gitPackage("office-editor", ""))
	c.must(c.applyPlan(c.planned("design-editor noop, office-editor delete")))
	if n := c.count(`SELECT count(*) FROM mdm_package_catalogue_assignments WHERE item_id=$1 AND group_id=$2 AND withdrawn_at IS NULL`, item, c.groups["office"]); n != 0 {
		t.Fatal("the withdrawn assignment is still live")
	}
	if n := c.count(`SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.assignment-withdrawn' AND data->>'agentCredentialId'=$1::text AND data->>'assignmentId'=$2::text`, c.apply.Token.ID, restored.String()); n != 1 {
		t.Fatalf("%d withdrawal events name the apply token, want one", n)
	}
	if n := c.count(`SELECT count(*) FROM fleet_config_resource_keys WHERE resource_key='office-editor'`); n != 0 {
		t.Fatal("a withdrawn assignment kept its key")
	}
	if n := c.count(`SELECT count(*) FROM audit_events WHERE event_type='fleet-config.resource.applied' AND data->>'kind'='PackageAssignment'`); n != 5 {
		t.Fatalf("audited %d changes, want create, two updates, adopt and delete", n)
	}
}

// The same for an App Store app. What Git does not hold is left alone: other
// groups, and the choice to allocate licences.
func TestGitConnectionPlanAppliesAppStoreAssignments(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	unit := c.location(5)
	spec := func(group, more string) string {
		return `{"groupKey":"` + group + `","adamId":"` + gitSoftwareAdam + `","pricingParam":"` + gitSoftwarePricing + `"` + more + `}`
	}
	live := func(group string) (id uuid.UUID, mode string) {
		t.Helper()
		c.must(c.h.ApplicationPool().QueryRow(c.ctx, `SELECT id,install_mode FROM mdm_apps_books_group_assignments WHERE unit_id=$1 AND group_id=$2 AND removed_at IS NULL`, unit, c.groups[group]).Scan(&id, &mode))
		return id, mode
	}
	edit := func(mode string, groups ...string) error {
		ids := []string{}
		for _, group := range groups {
			ids = append(ids, c.groups[group].String())
		}
		return c.store.ReplaceInstallAssignment(c.ctx, c.owner, unit.String(), gitSoftwareAdam, gitSoftwarePricing, ids, nil, mode, nil, nil, nil)
	}
	owned := func(group, state, drift string) {
		t.Helper()
		read, err := c.store.ReadAssignments(c.ctx, c.owner)
		c.must(err)
		id, _ := live(group)
		for _, asset := range read.Items {
			for _, assigned := range asset.Groups {
				if assigned.GroupID == c.groups[group].String() {
					if o := assigned.Ownership; o == nil || o.State != state || o.Drift != drift || assigned.OwnedAssignmentID != id.String() {
						t.Fatalf("ownership = %+v of %s, want %s %s", o, assigned.OwnedAssignmentID, state, drift)
					}
					return
				}
			}
		}
		t.Fatalf("the console does not list the %s group", group)
	}
	allocating := func(want int) {
		t.Helper()
		if n := c.count(`SELECT count(*) FROM mdm_apps_books_licence_plans WHERE unit_id=$1 AND enabled`, unit); n != want {
			t.Fatalf("%d enabled licence plans, want %d", n, want)
		}
	}

	c.must(c.store.ReplaceLicenceAssignment(c.ctx, c.owner, unit.String(), gitSoftwareAdam, gitSoftwarePricing, []string{c.groups["design"].String()}, true))
	design, _ := live("design")
	c.apps(gitApp("office-notes", spec("office", "")))
	c.must(c.applyPlan(c.planned("office-notes create")))
	created, mode := live("office")
	if mode != "required" || c.bound("office-notes") != created {
		t.Fatalf("created %s as %s", created, mode)
	}
	if id, _ := live("design"); id != design {
		t.Fatal("the apply changed another group's assignment")
	}
	allocating(1)
	owned("office", "code-owned", "in-sync")

	// The console can still change the other group, but not this one.
	c.codeOwned(edit("", "design"), "office-notes")
	c.codeOwned(edit("optional", "design", "office"), "office-notes")
	c.must(edit("", "office"))
	allocating(1)

	c.apps(gitApp("office-notes", spec("office", `,"installMode":"optional","removeOnUnassign":true`)))
	reviewed := c.planned("office-notes update")
	c.suspend("app_store_assignment", created)
	owned("office", "suspended", "suspended")
	c.refused(c.applyPlan(reviewed), "stale-plan", "")
	c.must(c.applyPlan(c.planned("office-notes update")))
	changed, mode := live("office")
	if changed == created || mode != "optional" || c.bound("office-notes") != changed {
		t.Fatalf("changed %s to %s", changed, mode)
	}
	owned("office", "code-owned", "in-sync")

	// As in the console, a change of an optional assignment's options keeps an
	// app that a local user already asked for.
	request, mac := uuid.New(), c.member("office", "FIXTURE00001")
	c.seed(`INSERT INTO mdm_licensed_self_service_requests(id,unit_id,adam_id,pricing_param,group_assignment_id,device_id,enrolment_id,authentication_generation,requester_local_uid,requester_audit_session_id,requested_at)
 SELECT $1,$2,$3,$4,$5,$6,e.id,d.authentication_generation,501,1,now() FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$7`,
		request, unit, gitSoftwareAdam, gitSoftwarePricing, changed, c.endpoint(), mac)
	c.apps(gitApp("office-notes", spec("office", `,"installMode":"optional","removeOnUnenrol":true`)))
	c.must(c.applyPlan(c.planned("office-notes update")))
	kept, _ := live("office")
	if n := c.count(`SELECT count(*) FROM mdm_licensed_self_service_requests WHERE id=$1 AND group_assignment_id=$2 AND closed_at IS NULL`, request, kept); kept == changed || n != 1 {
		t.Fatal("a change of options from Git lost a user's open request")
	}
	c.apps(gitApp("office-notes", spec("office", `,"installMode":"optional","removeOnUnassign":true`)))
	c.must(c.applyPlan(c.planned("office-notes update")))

	// An assignment made in the console changes only once it is adopted.
	c.must(edit("", "design", "office"))
	design, _ = live("design")
	c.apps(gitApp("design-notes", spec("design", `,"installMode":"optional"`)), gitApp("office-notes", spec("office", `,"installMode":"optional","removeOnUnassign":true`)))
	_, err := c.planner.PlanGit(c.ctx)
	c.refused(err, "unrepresentable-resource", "design-notes")
	if id, _ := live("design"); id != design {
		t.Fatal("a refused plan changed the console's assignment")
	}
	// Git does not hold the automatic update choice, so a change from Git keeps it.
	c.must(c.store.ReplaceInstallAssignment(c.ctx, c.owner, unit.String(), gitSoftwareAdam, gitSoftwarePricing, []string{c.groups["design"].String(), c.groups["office"].String()}, nil, "", nil, nil,
		map[string]string{c.groups["design"].String(): appsbooks.AutomaticUpdatesAlwaysOff}))
	c.must(c.applyPlan(c.planned("design-notes adopt, office-notes noop", "design-notes")))
	var updates string
	c.must(c.h.ApplicationPool().QueryRow(c.ctx, `SELECT automatic_updates FROM mdm_apps_books_group_assignments WHERE group_id=$1 AND removed_at IS NULL`, c.groups["design"]).Scan(&updates))
	if updates != appsbooks.AutomaticUpdatesAlwaysOff {
		t.Fatalf("automatic updates after adoption = %s", updates)
	}
	if id, mode := live("design"); mode != "optional" || c.bound("design-notes") != id {
		t.Fatalf("adopted %s as %s", id, mode)
	}

	c.apps(gitApp("design-notes", spec("design", `,"installMode":"optional"`)), gitApp("office-notes", ""))
	c.must(c.applyPlan(c.planned("design-notes noop, office-notes delete")))
	allocating(1)
	// As in the console, an app with no group left stops allocating licences.
	c.apps(gitApp("design-notes", ""))
	c.must(c.applyPlan(c.planned("design-notes delete")))
	allocating(0)
	if n := c.count(`SELECT (SELECT count(*) FROM mdm_apps_books_group_assignments WHERE removed_at IS NULL)+(SELECT count(*) FROM fleet_config_resource_keys WHERE resource_class='app_store_assignment')`); n != 0 {
		t.Fatalf("%d assignments or keys are left", n)
	}
	if n := c.count(`SELECT count(*) FROM audit_events WHERE event_type='fleet-config.resource.applied' AND data->>'kind'='AppStoreAssignment'`); n != 7 {
		t.Fatalf("audited %d changes, want create, three updates, adopt and two deletes", n)
	}
}

// A plan is refused, with the reason, when this installation lacks what an
// assignment names.
func TestGitConnectionRefusesSoftwareItCannotAssign(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	editor := c.item("com.example.editor", "command")
	_, approved := c.revision(editor, 1, true)
	_, waiting := c.revision(editor, 2, false)
	retired, retiredDigest := c.revision(editor, 3, true)
	c.seed(`UPDATE mdm_package_catalogue_revisions SET retired_at=now() WHERE id=$1`, retired)
	c.item("com.example.declared", "declaration")
	c.location(5)
	pkg := func(group, installer, rest string) string {
		return gitPackage("fixture", `{"groupKey":"`+group+`","installerIdentifier":"`+installer+`",`+rest+`}`)
	}
	fixed := func(digest string) string { return `"versionPolicy":"fixed","contentDigest":"` + digest + `"` }
	app := func(group, adam string) string {
		return gitApp("fixture", `{"groupKey":"`+group+`","adamId":"`+adam+`","pricingParam":"`+gitSoftwarePricing+`"}`)
	}
	for _, test := range []struct{ name, pkg, app, reason string }{
		{"missing item", pkg("office", "com.example.other", `"versionPolicy":"follow-approved"`), "", "the package catalogue here has no com.example.other"},
		{"missing revision", pkg("office", "com.example.editor", fixed(strings.Repeat("0", 64))), "", "is not in the package catalogue here"},
		{"revision waiting for approval", pkg("office", "com.example.editor", fixed(waiting)), "", "is not approved here"},
		{"retired revision", pkg("office", "com.example.editor", fixed(retiredDigest)), "", "has been retired here"},
		{"item with another delivery route", pkg("office", "com.example.declared", `"versionPolicy":"follow-approved"`), "", "is not installed by group assignment here"},
		{"missing prerequisite", pkg("office", "com.example.editor", fixed(approved)+`,"prerequisiteInstallerIdentifier":"com.example.other"`), "", "which it needs first"},
		{"package for a missing group", pkg("nobody", "com.example.editor", fixed(approved)), "", "no group here has the key nobody"},
		{"missing app", "", app("office", "99"), "no Apps and Books location here has app 99"},
		{"app for a missing group", "", app("nobody", gitSoftwareAdam), "no group here has the key nobody"},
	} {
		c.packages()
		c.apps()
		if test.pkg != "" {
			c.packages(test.pkg)
		}
		if test.app != "" {
			c.apps(test.app)
		}
		if cause := c.refusal(); !strings.Contains(cause, test.reason) {
			t.Errorf("%s: refused because %q, want %q", test.name, cause, test.reason)
		}
	}
	// The same revision is accepted, so the refusals are not about the fixture.
	c.apps()
	c.packages(pkg("office", "com.example.editor", fixed(approved)))
	reviewed := c.planned("fixture create")
	// A revision retired after review stops the apply.
	c.seed(`UPDATE mdm_package_catalogue_revisions SET retired_at=now() WHERE package_sha256=decode($1,'hex')`, approved)
	c.refused(c.applyPlan(reviewed), "stale-plan", "")
	if n := c.count(`SELECT count(*) FROM mdm_package_catalogue_assignments`); n != 0 {
		t.Fatalf("a refused apply wrote %d assignments", n)
	}
}

// The plan counts the devices each change reaches and the licences the app would
// still need, and changes no licence.
func TestGitConnectionPlanCountsSoftwareReach(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	_, digest := c.revision(c.item("com.example.editor", "command"), 1, true)
	c.location(2)
	c.member("office", "FIXTURE00001")
	shared := c.member("office", "FIXTURE00002")
	c.member("design", "FIXTURE00003")
	c.join("design", shared)
	app := func(key, group string) string {
		return gitApp(key, `{"groupKey":"`+group+`","adamId":"`+gitSoftwareAdam+`","pricingParam":"`+gitSoftwarePricing+`"}`)
	}
	c.source.files["base/groups.json"] = "[" + gitGroup("macs", "Macs", "arm64") + "]"
	c.packages(gitPackage("office-editor", `{"groupKey":"office","installerIdentifier":"com.example.editor","versionPolicy":"fixed","contentDigest":"`+digest+`"}`))
	// Three different Macs need the app and two licences are free. The Mac in both
	// groups counts once. A group this plan creates has no members yet.
	c.apps(app("design-notes", "design"), app("macs-notes", "macs"), app("office-notes", "office"))
	reviewed, err := c.planner.PlanGit(c.ctx)
	c.must(err)
	count := func(n *int) string {
		if n == nil {
			return "unknown"
		}
		return fmt.Sprint(*n)
	}
	got := map[string]string{}
	for _, effect := range reviewed.AssignmentEffects {
		got[effect.Key] = count(effect.Devices) + " devices, " + count(effect.LicencesShort) + " short"
	}
	for key, want := range map[string]string{
		"office-editor": "2 devices, unknown short", "design-notes": "2 devices, 1 short",
		"office-notes": "2 devices, 1 short", "macs-notes": "unknown devices, 1 short",
	} {
		if got[key] != want {
			t.Errorf("%s affects %q, want %q", key, got[key], want)
		}
	}
	if len(got) != 4 {
		t.Errorf("effects = %v, want one for each assignment", got)
	}
	// The group and its assignment are created by the same apply.
	c.must(c.applyPlan(reviewed))
	if n := c.count(`SELECT count(*) FROM mdm_apps_books_group_assignments a JOIN device_groups g ON g.id=a.group_id WHERE g.name='Macs' AND a.removed_at IS NULL`); n != 1 {
		t.Fatalf("%d assignments to the new group, want one", n)
	}
	if n := c.count(`SELECT (SELECT count(*) FROM mdm_apps_books_licence_plans)+(SELECT count(*) FROM mdm_apps_books_assignments)`); n != 0 {
		t.Fatalf("an apply from Git changed %d licence rows", n)
	}
}

// An apply needs the permission the console asks for, for the assignment itself
// and not only for the apply. Without it the whole apply is refused and nothing
// is written, a group it had already created included.
func TestGitConnectionApplyNeedsSoftwarePermission(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	_, digest := c.revision(c.item("com.example.editor", "command"), 1, true)
	c.location(5)
	// Every role that may apply can also assign software today. This takes the
	// Owner's permissions away between the check on the credential and the first
	// assignment.
	c.seed(`CREATE FUNCTION test_withdraw_permission() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN UPDATE public.access_assignments SET role='auditor' WHERE role='owner'; RETURN NULL; END $$`)
	withdrawPermission := func() {
		c.seed(`CREATE TRIGGER test_withdraw_permission AFTER INSERT ON fleet_config_resource_keys FOR EACH ROW WHEN (NEW.resource_class='group') EXECUTE FUNCTION test_withdraw_permission()`)
	}
	restorePermission := func() { c.seed(`DROP TRIGGER test_withdraw_permission ON fleet_config_resource_keys`) }
	refusedWhole := func(name string, apply func() error) {
		t.Helper()
		before := c.witness("")
		c.refused(apply(), "forbidden", "")
		if c.witness("") != before {
			t.Fatalf("%s: a refused apply wrote something", name)
		}
	}
	declared := []string{}
	groups := func(key, name string) {
		declared = append(declared, gitGroup(key, name, "arm64"))
		c.source.files["base/groups.json"] = "[" + strings.Join(declared, ",") + "]"
	}
	// The console keeps fleet-wide changes from an Operator who is limited to some
	// device groups, and so does an apply with a token from before the limit.
	admin := seedAPITokenBrowserSession(c.ctx, t, c.h, authz.Admin)
	adminToken := c.mint(admin, apitoken.FleetConfigApply)
	c.seed(`UPDATE access_assignments SET role='operator',limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, admin.UserID, c.owner.UserID)
	c.seed(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, admin.UserID, c.groups["office"])
	limited := func(name string, reviewed fleetclient.ReviewedPlan) {
		t.Helper()
		before := c.witness("")
		if response := c.post("apply", adminToken.Secret, "git-software-limited-01", applyBody(reviewed.Bundle, reviewed.Plan), nil); response.Code != http.StatusForbidden {
			t.Fatalf("%s by a limited Operator = %d %s, want 403", name, response.Code, response.Body)
		}
		if c.witness("") != before {
			t.Fatalf("%s by a limited Operator wrote something", name)
		}
	}
	settled := ""
	for _, test := range []struct {
		name, key, first, second string
		declare                  func(...string)
		present, absent          string
	}{
		{"package", "office-editor", "aa-package", "ab-package", c.packages,
			gitPackage("office-editor", `{"groupKey":"office","installerIdentifier":"com.example.editor","versionPolicy":"fixed","contentDigest":"`+digest+`"}`), gitPackage("office-editor", "")},
		{"App Store app", "office-notes", "ac-app", "ad-app", c.apps,
			gitApp("office-notes", `{"groupKey":"office","adamId":"`+gitSoftwareAdam+`","pricingParam":"`+gitSoftwarePricing+`"}`), gitApp("office-notes", "")},
	} {
		groups(test.first, test.name+" first")
		test.declare(test.present)
		reviewed := c.planned(settled + test.first + " create, " + test.key + " create")
		// A credential that may only plan cannot apply either.
		refusedWhole(test.name+" with a plan credential", func() error {
			_, err := c.planner.Apply(c.ctx, reviewed, reviewed.Plan.PlanDigest, "git-software-plan-only-01")
			return err
		})
		limited(test.name+" assignment", reviewed)
		withdrawPermission()
		refusedWhole(test.name+" assignment", func() error { return c.applyPlan(reviewed) })
		restorePermission()
		// The same plan applies with the permission, so that was the only reason.
		c.must(c.applyPlan(reviewed))

		groups(test.second, test.name+" second")
		test.declare(test.absent)
		reviewed = c.planned(settled + test.first + " noop, " + test.second + " create, " + test.key + " delete")
		limited(test.name+" withdrawal", reviewed)
		withdrawPermission()
		refusedWhole(test.name+" withdrawal", func() error { return c.applyPlan(reviewed) })
		restorePermission()
		c.must(c.applyPlan(reviewed))
		test.declare()
		settled += test.first + " noop, " + test.second + " noop, "
	}
}

// installedPhone enrols an iPhone that has the app because BrewMDM installed it.
func (c *gitSoftwareConsole) installedPhone(unit uuid.UUID, serial string) uuid.UUID {
	c.t.Helper()
	pool, queue := c.h.ApplicationPool(), command.NewPostgresQueue(c.h.ApplicationPool())
	id, channel := uuid.New(), "git-software-"+serial
	c.seed(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) VALUES($1,'iOS','18.4','ios','iPhone',gen_random_uuid(),$2)`, channel, serial)
	c.seed(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, id, channel)
	c.seed(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
	c.must(pgx.BeginFunc(c.ctx, pool, func(tx pgx.Tx) error {
		scope, err := mdm.LockTargetMutationScope(c.ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
		if err != nil {
			return err
		}
		queued, err := command.QueueManagedAppInstall(c.ctx, tx, scope, id, json.RawMessage(`{"iTunesStoreID":`+gitSoftwareAdam+`}`), time.Now().UTC())
		if err != nil {
			return err
		}
		_, err = tx.Exec(c.ctx, `INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,queue_id,queued_at,queued_authentication_generation)
 SELECT gen_random_uuid(),$1,$2,$3,$4,$5,$6,clock_timestamp(),authentication_generation FROM mdm_devices WHERE device_channel_id=$7`, unit, gitSoftwareAdam, gitSoftwarePricing, id, serial, queued, channel)
		return err
	}))
	reply, err := queue.ReportAndNext(c.ctx, id, command.Result{Status: "Idle"})
	c.must(err)
	if reply.Command == nil || reply.Command.RequestType != "InstallApplication" {
		c.t.Fatalf("install fixture command = %+v", reply.Command)
	}
	_, err = queue.ReportAndNext(c.ctx, id, command.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID})
	c.must(err)
	return id
}

// One apply withdraws an app from one group and takes a device out of another.
// Each device loses the app once, as it would in the console.
func TestGitConnectionWithdrawalRemovesTheApp(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	unit := c.location(5)
	c.seed(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES($1,'com.example.notes',clock_timestamp())`, gitSoftwareAdam)
	withdrawn, leaver, kept := c.installedPhone(unit, "EXAMPLE-PHONE-1"), c.installedPhone(unit, "EXAMPLE-PHONE-2"), c.installedPhone(unit, "EXAMPLE-PHONE-3")
	c.join("office", withdrawn)
	c.join("office", kept)
	c.join("design", kept)
	studio := func(serials string) {
		c.source.files["base/static-groups.json"] = `[{"apiVersion":"config.brewmdm.io/v2","kind":"StaticGroup","key":"studio","desiredState":"present","spec":{"name":"Studio","serialNumbers":[` + serials + `]}}]`
	}
	studio(`"EXAMPLE-PHONE-2"`)
	c.apps(gitApp("office-notes", `{"groupKey":"office","adamId":"`+gitSoftwareAdam+`","pricingParam":"`+gitSoftwarePricing+`","removeOnUnassign":true}`))
	c.must(c.applyPlan(c.planned("studio create, office-notes create")))
	for _, group := range []uuid.UUID{c.bound("studio"), c.groups["design"]} {
		c.seed(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,remove_on_unassign) VALUES(gen_random_uuid(),$1,$2,$3,$4,$5,clock_timestamp(),true)`,
			unit, gitSoftwareAdam, gitSoftwarePricing, group, c.owner.UserID)
	}

	studio("")
	c.apps(gitApp("office-notes", ""))
	c.must(c.applyPlan(c.planned("studio update, office-notes delete")))
	for name, test := range map[string]struct {
		phone uuid.UUID
		want  int
	}{"withdrawn": {withdrawn, 1}, "out of the group": {leaver, 1}, "still assigned": {kept, 0}} {
		// Each removal names the person and the token's use.
		if n := c.count(`SELECT count(*) FROM mdm_managed_app_removal_checks r JOIN mdm_enrolment_queue q ON q.id=r.queue_id JOIN mdm_commands m ON m.id=q.command_id
JOIN audit_events e ON e.event_type='mdm.remote-operation.requested' AND e.subject_id=q.enrolment_id AND e.data->>'commandUuid'=m.command_uuid AND e.actor_user_id=$2
JOIN api_agent_domain_events link ON link.event_id=e.id JOIN api_token_audit_events used ON used.id=link.use_event_id AND used.actor_token_id=$3::uuid
WHERE q.enrolment_id=$1`, test.phone, c.owner.UserID, c.apply.Token.ID); n != test.want {
			t.Errorf("%s: %d removals, want %d", name, n, test.want)
		}
	}
}

// An apply has a time limit, so what it asks the database must not grow with
// the devices that lose a withdrawn app.
func TestGitAppWithdrawalStatementsDoNotGrowWithTheFleet(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	unit := c.location(9)
	c.seed(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES($1,'com.example.notes',clock_timestamp())`, gitSoftwareAdam)
	tally := &statementTally{}
	config := c.h.ApplicationPool().Config()
	config.ConnConfig.Tracer = tally
	pool, err := pgxpool.NewWithConfig(c.ctx, config)
	c.must(err)
	t.Cleanup(pool.Close)
	base := c.fleetApplyFixture
	writes, err := fleetconfig.NewApplyService(pool, fleetconfig.Limits{MaximumTargets: 100}, c.tokens, base.groups, c.brews, c.policy, audit.NewPostgresAppender())
	c.must(err)
	writes.UsePackageAssignments(c.catalogue)
	writes.UseAppStoreAssignments(c.store)
	server := httptest.NewTLSServer(c.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.gitTransport = c.source
		config.FleetConfigApply.Service = writes
	}))
	t.Cleanup(server.Close)
	c.applier, err = fleetclient.New(server.URL, c.apply.Secret, server.Client().Transport)
	c.must(err)

	// withdraw gives the app to a group of this many phones and then takes the
	// assignment out of Git. It returns the statements of that last apply.
	withdraw := func(group string, phones int) map[string]int {
		t.Helper()
		ids := make([]uuid.UUID, phones)
		for i := range ids {
			ids[i] = c.installedPhone(unit, fmt.Sprintf("EXAMPLE-%s-%d", group, i+1))
			c.join(group, ids[i])
		}
		key := group + "-notes"
		c.apps(gitApp(key, `{"groupKey":"`+group+`","adamId":"`+gitSoftwareAdam+`","pricingParam":"`+gitSoftwarePricing+`","removeOnUnassign":true}`))
		c.must(c.applyPlan(c.planned(key + " create")))
		c.apps(gitApp(key, ""))
		reviewed := c.planned(key + " delete")
		tally.take()
		c.must(c.applyPlan(reviewed))
		statements := tally.take()
		if n := c.count(`SELECT count(DISTINCT q.enrolment_id) FROM mdm_managed_app_removal_checks r JOIN mdm_enrolment_queue q ON q.id=r.queue_id WHERE q.enrolment_id=ANY($1::uuid[])`, ids); n != phones {
			t.Fatalf("%d of %d phones lose the app", n, phones)
		}
		return statements
	}
	const few, many = 2, 6
	small, large := withdraw("office", few), withdraw("design", many)
	if len(small) == 0 || len(large) == 0 {
		t.Fatal("the applies were not counted")
	}
	for sql, n := range large {
		if n-small[sql] >= many-few {
			t.Errorf("%d phones ran this %d times and %d phones %d times: %.120s", many, n, few, small[sql], sql)
		}
	}
}

// A package retired and added again has two catalogue entries with one installer
// identifier. Git names the live one, and a retired entry alone is no entry.
func TestGitConnectionAssignsTheLiveCatalogueEntry(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	retire := func(item uuid.UUID) {
		c.seed(`UPDATE mdm_package_catalogue_items SET retired_at=now(),active_revision_id=NULL WHERE id=$1`, item)
	}
	add := func(installer string) (uuid.UUID, string) {
		id := c.item(installer, "command")
		_, digest := c.revision(id, 1, true)
		return id, digest
	}
	oldEditor, _ := add("com.example.editor")
	retire(oldEditor)
	editor, digest := add("com.example.editor")
	oldRuntime, _ := add("com.example.runtime")
	retire(oldRuntime)
	runtime, _ := add("com.example.runtime")
	gone, _ := add("com.example.gone")
	retire(gone)
	pkg := func(key, installer, digest, rest string) string {
		return gitPackage(key, `{"groupKey":"office","installerIdentifier":"`+installer+`","versionPolicy":"fixed","contentDigest":"`+digest+`"`+rest+`}`)
	}
	needs := func(installer string) string { return `,"prerequisiteInstallerIdentifier":"` + installer + `"` }
	refused := func(want string) {
		t.Helper()
		if cause := c.refusal(); !strings.Contains(cause, want) {
			t.Errorf("refused because %q, want %q", cause, want)
		}
	}
	c.packages(pkg("gone", "com.example.gone", strings.Repeat("0", 64), ""))
	refused("the package catalogue here has no com.example.gone")
	c.packages(pkg("editor", "com.example.editor", digest, needs("com.example.gone")))
	refused("the package catalogue here has no com.example.gone, which it needs first")

	c.packages(pkg("editor", "com.example.editor", digest, needs("com.example.runtime")))
	c.must(c.applyPlan(c.planned("editor create")))
	if n := c.count(`SELECT count(*) FROM mdm_package_catalogue_assignments WHERE item_id=$1 AND prerequisite_item_id=$2 AND withdrawn_at IS NULL`, editor, runtime); n != 1 {
		t.Fatalf("%d assignments name the live package and requirement, want one", n)
	}

	// The key's assignment stays on the entry it was made for, so the file has
	// to move to a new key when that entry is retired and added again.
	retire(editor)
	again, digest := add("com.example.editor")
	c.packages(pkg("editor", "com.example.editor", digest, needs("com.example.runtime")))
	refused("Use a new key")
	c.packages(gitPackage("editor", ""), pkg("editor-again", "com.example.editor", digest, needs("com.example.runtime")))
	c.must(c.applyPlan(c.planned("editor delete, editor-again create")))
	if n := c.count(`SELECT count(*) FROM mdm_package_catalogue_assignments WHERE item_id=$1 AND withdrawn_at IS NULL`, again); n != 1 {
		t.Fatalf("%d assignments on the entry added again, want one", n)
	}
	if n := c.count(`SELECT count(*) FROM mdm_package_catalogue_assignments WHERE item_id=$1 AND withdrawn_at IS NULL`, editor); n != 0 {
		t.Fatalf("%d assignments left on the retired entry", n)
	}
}
