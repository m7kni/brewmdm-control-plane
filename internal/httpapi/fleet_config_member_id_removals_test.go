package httpapi

import (
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

// A bundle can name the members of a static group by the ids of their agents. An
// app sent by declaration goes from the Mac that leaves, so the plan names it. An
// app sent as a command stays, in the plan and after the apply: BrewMDM never
// uninstalls one by itself from a Mac that has its agent.
func TestFleetPlanNamesTheAppsOfMembersNamedByID(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	unit := c.location(9)
	const bundle = "com.example.notes"
	c.seed(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES($1,$2,clock_timestamp())`, gitSoftwareAdam, bundle)
	// mac gives an enrolment that has the app its agent, and returns the agent's id.
	mac := func(enrolment uuid.UUID) string {
		t.Helper()
		endpoint := c.endpoint()
		c.seed(`UPDATE mdm_devices d SET platform='macos',operating_system='macOS',os_version='26.0',model_family='Mac' FROM mdm_enrolments e WHERE e.id=$1 AND d.device_channel_id=e.device_channel_id`, enrolment)
		c.seed(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 SELECT gen_random_uuid(),device_channel_id,$2::uuid,'verified','verified','{}',sha256('fixture'),clock_timestamp() FROM mdm_enrolments WHERE id=$1`, enrolment, endpoint)
		return endpoint
	}
	declared, declaredStays := mac(c.declaredPhone(unit, "EXAMPLE-DECLARED")), mac(c.declaredPhone(unit, "EXAMPLE-STAYS"))
	sent := mac(c.installedPhone(unit, "EXAMPLE-SENT"))
	office := func(members ...string) fleetconfig.PlanRequest {
		return c.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"office"}}, applyResource{"StaticGroup", "office", map[string]any{"name": "Office", "members": append([]string{}, members...)}})
	}
	apply := func(key string, bundle fleetconfig.PlanRequest, plan fleetconfig.Plan) {
		t.Helper()
		if response := c.post("apply", c.apply.Secret, key, applyBody(bundle, plan), nil); response.Code != http.StatusOK {
			t.Fatalf("apply = %d %s", response.Code, response.Body)
		}
	}
	names := func(plan fleetconfig.Plan, want string) {
		t.Helper()
		if got := c.named(fleetclient.ReviewedPlan{Plan: plan}, bundle); got != want {
			t.Fatalf("the plan names %q, want %q", got, want)
		}
	}
	joined := office(declared, declaredStays, sent)
	apply("member-id-removal-01", joined, c.planOf(joined))
	c.apps(gitApp("office-notes", `{"groupKey":"office","adamId":"`+gitSoftwareAdam+`","pricingParam":"`+gitSoftwarePricing+`","removeOnUnassign":true}`))
	c.must(c.applyPlan(c.planned("office-notes create")))

	// The Mac that has the app as a command leaves alone, and then the other.
	left := office(declared, declaredStays)
	plan := c.planOf(left)
	names(plan, "")
	apply("member-id-removal-02", left, plan)
	left = office(declaredStays)
	plan = c.planOf(left)
	names(plan, "office EXAMPLE-DECLARED")
	apply("member-id-removal-03", left, plan)
	if n := c.count(`SELECT count(*) FROM device_group_memberships m JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
 WHERE g.id=$1 AND m.endpoint_id<>$2`, c.groups["office"], declaredStays); n != 0 {
		t.Fatalf("the group still has %d removed members", n)
	}
	if n := c.count(`SELECT count(*) FROM device_group_memberships m JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
 WHERE g.id=$1 AND m.endpoint_id=$2`, c.groups["office"], declaredStays); n != 1 {
		t.Fatal("the retained member left the group")
	}
	if n := c.count(`SELECT count(*) FROM mdm_managed_app_removal_checks`); n != 0 {
		t.Fatalf("the applies queued %d uninstalls that no plan named", n)
	}
}
