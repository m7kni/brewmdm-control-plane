package httpapi

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
)

// A package that another one needs can be retired and added again under the same
// installer identifier. Git names the entry added again, so a plan moves the
// requirement to it and says so, although the document stays the same. Until
// then a Mac is judged by the retired entry.
func TestGitPlanMovesARequirementOffARetiredEntry(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	const library = "com.example.library"
	editor, first := c.item("com.example.editor", "command"), c.item(library, "command")
	_, digest := c.revision(editor, 1, true)
	mac := c.member("office", "EXAMPLE-MAC-1")
	c.seed(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac)
	waitsFor := func(want uuid.UUID) {
		t.Helper()
		status, err := c.catalogue.ReadAssignmentStatus(c.ctx, c.owner, editor, "")
		c.must(err)
		if len(status.Targets) != 1 || status.Targets[0].Prerequisite == nil || status.Targets[0].Prerequisite.ItemID != want.String() {
			t.Fatalf("the Mac's status = %+v, want it to wait for entry %s", status.Targets, want)
		}
	}
	drift := func(want string) {
		t.Helper()
		page, err := c.catalogue.ReadAssignments(c.ctx, c.owner, editor)
		c.must(err)
		for _, assignment := range page.Items {
			if assignment.WithdrawnAt == nil {
				if assignment.Ownership == nil || assignment.Ownership.Drift != want {
					t.Fatalf("ownership = %+v, want drift %s", assignment.Ownership, want)
				}
				return
			}
		}
		t.Fatal("the console lists no live assignment")
	}
	c.packages(gitPackage("office-editor", `{"groupKey":"office","installerIdentifier":"com.example.editor","versionPolicy":"fixed","contentDigest":"`+digest+`","prerequisiteInstallerIdentifier":"`+library+`"}`))
	c.must(c.applyPlan(c.planned("office-editor create")))
	waitsFor(first)
	drift("in-sync")

	c.seed(`UPDATE mdm_package_catalogue_items SET retired_at=now(),active_revision_id=NULL WHERE id=$1`, first)
	if cause := c.refusal(); !strings.Contains(cause, "the package catalogue here has no "+library+", which it needs first") {
		t.Fatalf("a requirement that is only retired is refused because %q", cause)
	}
	again := c.item(library, "command")
	waitsFor(first)
	reviewed := c.planned("office-editor update")
	drift("different")
	// An export names the requirement as Git does, so it still works.
	if response := c.post("export", c.export.Secret, "", []byte(`{"sourceRevision":"0123456789abcdef0123456789abcdef01234567","scope":{"mode":"partial","kinds":["PackageAssignment"]}}`), nil); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "office-editor") {
		t.Fatalf("export = %d %s", response.Code, response.Body)
	}
	var printed bytes.Buffer
	c.must(fleetclient.HumanPlan(&printed, reviewed.Plan))
	if !strings.Contains(printed.String(), "note The package it needs first was retired and added again.") {
		t.Fatalf("the plan does not say why it changes the assignment:\n%s", printed.String())
	}
	c.must(c.applyPlan(reviewed))
	waitsFor(again)
	drift("in-sync")
	c.planned("office-editor noop")
}
