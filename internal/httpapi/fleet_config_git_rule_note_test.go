package httpapi

import (
	"bytes"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
)

// A new rule is evaluated after the apply, so a plan cannot list the apps it
// takes off devices. The plan says so, and only for a group that has an app.
func TestGitPlanSaysThatANewRuleMayRemoveApps(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	c.location(9)
	c.revision(c.item("com.example.editor", "command"), 1, true)
	groups := func(documents ...string) {
		c.source.files["base/groups.json"] = "[" + strings.Join(documents, ",") + "]"
	}
	// noted returns the keys whose entries the command line prints the note on.
	noted := func(reviewed fleetclient.ReviewedPlan, line string) string {
		t.Helper()
		keys := []string{}
		for _, entry := range reviewed.Plan.Entries {
			one := reviewed.Plan
			one.Entries = nil
			one.Entries = append(one.Entries, entry)
			var printed bytes.Buffer
			c.must(fleetclient.HumanPlan(&printed, one))
			if strings.Contains(printed.String(), line) {
				keys = append(keys, entry.Key)
			}
		}
		return strings.Join(keys, ", ")
	}
	step := func(want, notes, membership string) {
		t.Helper()
		reviewed := c.planned(want)
		if got := noted(reviewed, "note This plan cannot list the apps that this group's new rule may remove later."); got != notes {
			t.Fatalf("plan %q notes %q, want %q", want, got, notes)
		}
		if got := noted(reviewed, "note BrewMDM works out which devices belong to this group after you apply the plan."); got != membership {
			t.Fatalf("plan %q names %q for later membership, want %q", want, got, membership)
		}
		c.must(c.applyPlan(reviewed))
	}
	app := func(state string) string {
		if state == "absent" {
			return gitApp("macs-notes", "")
		}
		return gitApp("macs-notes", `{"groupKey":"macs","adamId":"`+gitSoftwareAdam+`","pricingParam":"`+gitSoftwarePricing+`"}`)
	}
	c.packages(gitPackage("lab-editor", `{"groupKey":"lab","installerIdentifier":"com.example.editor","versionPolicy":"follow-approved"}`))

	// A new group takes no app off a device, and nor does a package.
	groups(gitGroup("lab", "Lab", "arm64"), gitGroup("macs", "Macs", "arm64"))
	step("lab create, macs create, lab-editor create", "", "")
	groups(gitGroup("lab", "Lab", "x86_64"), gitGroup("macs", "Macs", "x86_64"))
	step("lab update, macs update, lab-editor noop", "", "lab, macs")

	// The app may be assigned by the same plan, or before it.
	c.apps(app("present"))
	groups(gitGroup("lab", "Lab", "x86_64"), gitGroup("macs", "Macs", "arm64"))
	step("lab noop, macs update, lab-editor noop, macs-notes create", "macs", "macs")
	groups(gitGroup("lab", "Lab", "arm64"), gitGroup("macs", "Macs", "x86_64"))
	step("lab update, macs update, lab-editor noop, macs-notes noop", "macs", "lab, macs")
	groups(gitGroup("lab", "Lab", "arm64"), gitGroup("macs", "Renamed", "x86_64"))
	step("lab noop, macs update, lab-editor noop, macs-notes noop", "", "")

	// An assignment that Git does not declare any more still stands.
	c.apps()
	groups(gitGroup("lab", "Lab", "arm64"), gitGroup("macs", "Renamed", "arm64"))
	step("lab noop, macs update, lab-editor noop", "macs", "macs")
	c.apps(app("absent"))
	groups(gitGroup("lab", "Lab", "arm64"), gitGroup("macs", "Renamed", "x86_64"))
	step("lab noop, macs update, lab-editor noop, macs-notes delete", "", "macs")
}
