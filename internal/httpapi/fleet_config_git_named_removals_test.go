package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// declaredPhone enrols an iPhone that has the app by declaration. The device
// removes the app when its last assignment ends, whatever the assignment says.
func (c *gitSoftwareConsole) declaredPhone(unit uuid.UUID, serial string) uuid.UUID {
	c.t.Helper()
	id, channel, install, declaration := uuid.New(), "git-software-"+serial, uuid.New(), uuid.New()
	c.seed(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) VALUES($1,'iOS','18.4','ios','iPhone',gen_random_uuid(),$2)`, channel, serial)
	c.seed(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, id, channel)
	c.seed(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
	c.seed(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.app.managed',$2)`, declaration, declarative.ManagedAppPrefix+install.String())
	c.seed(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES(gen_random_uuid(),$1,$2)`, declaration, id)
	c.seed(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,declaration_id,declared_at) VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp())`, install, unit, gitSoftwareAdam, gitSoftwarePricing, id, serial, declaration)
	return id
}

// named returns the devices the command line says lose the app, as "key serial".
func (c *gitSoftwareConsole) named(reviewed fleetclient.ReviewedPlan, bundle string) string {
	c.t.Helper()
	out := []string{}
	for _, entry := range reviewed.Plan.Entries {
		one := reviewed.Plan
		one.Entries = nil
		one.Entries = append(one.Entries, entry)
		var printed bytes.Buffer
		c.must(fleetclient.HumanPlan(&printed, one))
		for line := range strings.Lines(printed.String()) {
			if serial, ok := strings.CutPrefix(strings.TrimSpace(line), fmt.Sprintf("remove-app %q from ", bundle)); ok {
				out = append(out, entry.Key+" "+strings.Trim(serial, `"`))
			}
		}
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// A plan names every app it takes off a device, worked out from what the apply
// leaves behind: both kinds of install, a withdrawal, a device that leaves a
// group, and the two together.
func TestGitPlanNamesEveryAppItRemoves(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	unit := c.location(9)
	const bundle = "com.example.notes"
	c.seed(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES($1,$2,clock_timestamp())`, gitSoftwareAdam, bundle)
	spec := func(group, more string) string {
		return `{"groupKey":"` + group + `","adamId":"` + gitSoftwareAdam + `","pricingParam":"` + gitSoftwarePricing + `"` + more + `}`
	}
	const removes = `,"removeOnUnassign":true`
	statics := map[string][]string{}
	static := func(key string, serials ...string) {
		statics[key] = append([]string{}, serials...)
		documents := []any{}
		for _, key := range []string{"lab", "studio"} {
			if serials, ok := statics[key]; ok {
				documents = append(documents, map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "StaticGroup", "key": key, "desiredState": "present", "spec": map[string]any{"name": key, "serialNumbers": serials}})
			}
		}
		raw, err := json.Marshal(documents)
		c.must(err)
		c.source.files["base/static-groups.json"] = string(raw)
	}
	// queued counts the uninstalls an apply has asked this device for.
	queued := func(phone uuid.UUID) int {
		t.Helper()
		return c.count(`SELECT count(*) FROM mdm_managed_app_removal_checks r JOIN mdm_enrolment_queue q ON q.id=r.queue_id WHERE q.enrolment_id=$1`, phone)
	}
	shows := func(reviewed fleetclient.ReviewedPlan, want ...string) {
		t.Helper()
		if got := c.named(reviewed, bundle); got != strings.Join(want, ", ") {
			t.Fatalf("the plan names %q, want %q", got, strings.Join(want, ", "))
		}
	}

	sent, declared, kept := c.installedPhone(unit, "EXAMPLE-1"), c.declaredPhone(unit, "EXAMPLE-2"), c.installedPhone(unit, "EXAMPLE-3")
	declaredKept := c.declaredPhone(unit, "EXAMPLE-4")
	for _, phone := range []uuid.UUID{sent, declared, kept, declaredKept} {
		c.join("office", phone)
	}
	c.join("design", kept)
	c.join("design", declaredKept)
	c.apps(gitApp("office-notes", spec("office", removes)))
	c.must(c.applyPlan(c.planned("office-notes create")))
	c.seed(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,remove_on_unassign) VALUES(gen_random_uuid(),$1,$2,$3,$4,$5,clock_timestamp(),true)`,
		unit, gitSoftwareAdam, gitSoftwarePricing, c.groups["design"], c.owner.UserID)

	// A change of options removes nothing.
	c.apps(gitApp("office-notes", spec("office", removes+`,"installMode":"optional"`)))
	reviewed := c.planned("office-notes update")
	shows(reviewed)
	c.must(c.applyPlan(reviewed))
	if n := c.count(`SELECT count(*) FROM mdm_managed_app_removal_checks`); n != 0 {
		t.Fatalf("a change of options queued %d uninstalls", n)
	}

	// A withdrawal names each device that has the app only through it. If one
	// more device would lose the app since, the reviewed plan no longer applies.
	c.apps(gitApp("office-notes", ""))
	reviewed = c.planned("office-notes delete")
	shows(reviewed, "office-notes EXAMPLE-1", "office-notes EXAMPLE-2")
	late := c.installedPhone(unit, "EXAMPLE-5")
	c.join("office", late)
	c.refused(c.applyPlan(reviewed), "stale-plan", "")
	reviewed = c.planned("office-notes delete")
	shows(reviewed, "office-notes EXAMPLE-1", "office-notes EXAMPLE-2", "office-notes EXAMPLE-5")
	c.join("office", c.declaredPhone(unit, "EXAMPLE-6"))
	c.refused(c.applyPlan(reviewed), "stale-plan", "")
	if n := c.count(`SELECT count(*) FROM mdm_managed_app_removal_checks`); n != 0 {
		t.Fatalf("a refused apply queued %d uninstalls", n)
	}
	reviewed = c.planned("office-notes delete")
	shows(reviewed, "office-notes EXAMPLE-1", "office-notes EXAMPLE-2", "office-notes EXAMPLE-5", "office-notes EXAMPLE-6")
	c.must(c.applyPlan(reviewed))
	if queued(sent) != 1 || queued(late) != 1 || queued(kept) != 0 || queued(declared) != 0 {
		t.Fatalf("uninstalls queued: %d and %d for the devices named, %d for one that keeps the app, %d for one that has it by declaration", queued(sent), queued(late), queued(kept), queued(declared))
	}

	// Without removeOnUnassign only an app sent by declaration goes.
	c.apps(gitApp("office-notes", spec("office", "")))
	c.must(c.applyPlan(c.planned("office-notes create")))
	c.apps(gitApp("office-notes", ""))
	shows(c.planned("office-notes delete"), "office-notes EXAMPLE-2", "office-notes EXAMPLE-6")

	// The office group gives both of these phones the app too, until the same
	// plan withdraws that.
	leaver, declaredLeaver := c.installedPhone(unit, "EXAMPLE-7"), c.declaredPhone(unit, "EXAMPLE-8")
	c.join("office", leaver)
	c.join("office", declaredLeaver)
	static("studio", "EXAMPLE-7", "EXAMPLE-8")
	c.apps(gitApp("office-notes", spec("office", "")), gitApp("studio-notes", spec("studio", removes)))
	c.must(c.applyPlan(c.planned("studio create, office-notes noop, studio-notes create")))
	static("studio")
	shows(c.planned("studio update, office-notes noop, studio-notes noop"))
	c.apps(gitApp("office-notes", ""), gitApp("studio-notes", spec("studio", removes)))
	reviewed = c.planned("studio update, office-notes delete, studio-notes noop")
	shows(reviewed, "office-notes EXAMPLE-2", "office-notes EXAMPLE-6", "office-notes EXAMPLE-8", "studio EXAMPLE-7")
	c.must(c.applyPlan(reviewed))
	if queued(leaver) != 1 || queued(declaredLeaver) != 0 {
		t.Fatalf("uninstalls queued: %d for the device that left, want one, and %d for one that has the app by declaration", queued(leaver), queued(declaredLeaver))
	}

	// A new group and its new assignment keep the app on the devices that move.
	moved := c.installedPhone(unit, "EXAMPLE-9")
	c.declaredPhone(unit, "EXAMPLE-10")
	static("studio", "EXAMPLE-10", "EXAMPLE-9")
	c.apps(gitApp("studio-notes", spec("studio", removes)))
	c.must(c.applyPlan(c.planned("studio update, studio-notes noop")))
	static("studio")
	static("lab", "EXAMPLE-10", "EXAMPLE-9")
	c.apps(gitApp("lab-notes", spec("lab", "")), gitApp("studio-notes", spec("studio", removes)))
	reviewed = c.planned("lab create, studio update, lab-notes create, studio-notes noop")
	shows(reviewed)
	c.must(c.applyPlan(reviewed))
	if queued(moved) != 0 {
		t.Fatal("a device that moved to a group with the app lost it")
	}

	// A device that leaves is judged by the setting the assignment has before
	// the plan, so turning it on in the same plan removes nothing.
	static("lab")
	c.apps(gitApp("lab-notes", spec("lab", removes)), gitApp("studio-notes", spec("studio", removes)))
	reviewed = c.planned("lab update, studio noop, lab-notes update, studio-notes noop")
	shows(reviewed, "lab EXAMPLE-10")
	c.must(c.applyPlan(reviewed))
	if queued(moved) != 0 {
		t.Fatal("an uninstall the plan did not name was queued")
	}
}

// A withdrawal counts towards the documented limit of one plan, and the largest
// one that is allowed, on one group of thousands of devices, applies in time.
func TestGitWithdrawalFollowsTheRemovalLimitOfAPlan(t *testing.T) {
	t.Parallel()
	const limit = 10000 // planAppRemovals in api/fleet-config-limits.v1.json.
	const phones = limit/2 + 1
	d := newGitDeparture(t, phones, phones)
	d.exec(`INSERT INTO fleet_config_resource_keys(resource_key,resource_class,resource_id,receipt_id)
 SELECT k.resource_key||'-'||a.adam_id,'app_store_assignment',a.id,k.receipt_id FROM mdm_apps_books_group_assignments a JOIN fleet_config_resource_keys k ON k.resource_class='group' AND k.resource_id=a.group_id`)
	keys := []string{gitApp("studio-1-123456", ""), gitApp("studio-1-234567", "")}
	d.source.files["base/app-store-assignments.json"] = "[" + strings.Join(keys, ",") + "]"
	_, err := d.planner.PlanGit(d.ctx)
	var refusal fleetclient.APIError
	if !errors.As(err, &refusal) || refusal.Status != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), fmt.Sprintf("at most %d removals", limit)) {
		t.Fatalf("a plan with %d app removals = %v, want a refusal that names the limit", 2*phones, err)
	}
	d.exec(`UPDATE mdm_apps_books_installs SET retired_at=clock_timestamp() WHERE serial_number='EXAMPLE1'`)
	if _, _, removals := d.applyGit("withdraw"); removals != limit {
		t.Errorf("the largest allowed plan names %d app removals, want %d", removals, limit)
	}
	var queued int
	d.must(d.h.ApplicationPool().QueryRow(d.ctx, `SELECT count(DISTINCT (q.enrolment_id,a.bundle_identifier)) FROM mdm_managed_app_removal_checks a JOIN mdm_enrolment_queue q ON q.id=a.queue_id`).Scan(&queued))
	if queued != limit {
		t.Errorf("%d app removals were queued, want %d", queued, limit)
	}
}

// Every role that can apply can also remove apps today, so this calls the writer
// directly for one that can assign an app and not remove it.
func TestApplyNeedsRemovalPermissionToTurnRemovalOn(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	unit := c.location(5)
	limits, err := adminapi.LimitsV1()
	c.must(err)
	store, err := appsbooks.NewCatalogueService(c.h.ApplicationPool(), limits)
	c.must(err)
	set := func(role authz.Role, unassign, unenrol bool) error {
		t.Helper()
		session := seedAPITokenBrowserSession(c.ctx, t, c.h, role)
		tx, err := c.h.ApplicationPool().BeginTx(c.ctx, pgx.TxOptions{})
		c.must(err)
		defer func() { _ = tx.Rollback(c.ctx) }()
		_, err = store.ApplyGroupAssignmentTx(c.ctx, tx, appsbooks.GroupAssignmentTx{Actor: codeownership.ApplyActor{UserID: uuid.MustParse(session.UserID), SessionID: uuid.MustParse(session.ID)}, UnitID: unit, GroupID: c.groups["office"],
			Asset: appsbooks.Asset{AdamID: gitSoftwareAdam, PricingParam: gitSoftwarePricing}, InstallMode: "required", RemoveOnUnassign: unassign, RemoveOnUnenrol: unenrol})
		return err
	}
	if err := set(authz.Operator, false, false); err != nil {
		t.Fatalf("an operator's plain assignment = %v", err)
	}
	for _, option := range [][2]bool{{true, false}, {false, true}} {
		if err := set(authz.Operator, option[0], option[1]); !errors.Is(err, appsbooks.ErrAssignmentForbidden) {
			t.Errorf("an operator turned removal on (%v): %v, want a refusal", option, err)
		}
		if err := set(authz.Admin, option[0], option[1]); err != nil {
			t.Errorf("an Admin could not turn removal on (%v): %v", option, err)
		}
	}
}
