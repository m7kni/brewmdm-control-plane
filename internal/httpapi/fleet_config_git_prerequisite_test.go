package httpapi

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// An apply judges the requirements between packages as they will be, whatever
// order it writes them in.
func TestGitConnectionReversesAPackagePrerequisite(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	const editor, library = "com.example.editor", "com.example.library"
	for _, installer := range []string{editor, library} {
		c.revision(c.item(installer, "command"), 1, true)
	}
	pkg := func(key, installer, needs string) string {
		spec := `{"groupKey":"office","installerIdentifier":"` + installer + `","versionPolicy":"follow-approved"`
		if needs != "" {
			spec += `,"prerequisiteInstallerIdentifier":"` + needs + `"`
		}
		return gitPackage(key, spec+`}`)
	}
	needs := func(want string) {
		t.Helper()
		var got string
		c.must(c.h.ApplicationPool().QueryRow(c.ctx, `SELECT coalesce(string_agg(i.installer_identifier||' needs '||p.installer_identifier,', ' ORDER BY i.installer_identifier),'')
 FROM mdm_package_catalogue_assignments a JOIN mdm_package_catalogue_items i ON i.id=a.item_id JOIN mdm_package_catalogue_items p ON p.id=a.prerequisite_item_id WHERE a.withdrawn_at IS NULL`).Scan(&got))
		if got != want {
			t.Fatalf("requirements = %q, want %q", got, want)
		}
	}
	c.packages(pkg("a-editor", editor, ""), pkg("b-library", library, editor))
	c.must(c.applyPlan(c.planned("a-editor create, b-library create")))
	needs(library + " needs " + editor)

	// The new requirement is written before the old one goes.
	c.packages(pkg("a-editor", editor, library), pkg("b-library", library, ""))
	c.must(c.applyPlan(c.planned("a-editor update, b-library update")))
	needs(editor + " needs " + library)
	c.packages(pkg("a-editor", editor, ""), pkg("b-library", library, editor))
	c.must(c.applyPlan(c.planned("a-editor update, b-library update")))
	needs(library + " needs " + editor)

	// A plan that ends in a loop is still refused, and changes nothing.
	c.packages(pkg("a-editor", editor, library), pkg("b-library", library, editor))
	if err := c.applyPlan(c.planned("a-editor update, b-library noop")); err == nil || !strings.Contains(err.Error(), "a-editor: the package it needs first already needs this one") {
		t.Fatalf("apply of a loop = %v, want a refusal", err)
	}
	needs(library + " needs " + editor)

	// The old requirement may also go with its assignment.
	c.packages(pkg("a-editor", editor, library), gitPackage("b-library", ""))
	c.must(c.applyPlan(c.planned("a-editor update, b-library delete")))
	needs(editor + " needs " + library)
}

// The console cannot add the other half of a loop while an apply is starting.
// The person who applies makes the change, so neither may end in a deadlock.
func TestConsolePrerequisiteWaitsForAnApply(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	const editor, library = "com.example.editor", "com.example.library"
	first, second := c.item(editor, "command"), c.item(library, "command")
	c.revision(first, 1, true)
	c.revision(second, 1, true)
	c.packages(gitPackage("office-editor", `{"groupKey":"office","installerIdentifier":"`+editor+`","versionPolicy":"follow-approved","prerequisiteInstallerIdentifier":"`+library+`"}`))
	reviewed := c.planned("office-editor create")
	saved := make(chan error, 1)
	err := c.whileApplying(func() error { return c.applyPlan(reviewed) }, func(func(string)) {
		go func() {
			_, _, err := c.catalogue.SetAssignment(c.ctx, c.owner, second, pkgcatalogue.AssignmentInput{TargetKind: "group", TargetID: c.groups["design"].String(),
				VersionPolicy: pkgcatalogue.PolicyFollowApproved, PrerequisiteItemID: first.String()})
			saved <- err
		}()
		for deadline := time.Now().Add(20 * time.Second); len(saved) == 0; time.Sleep(20 * time.Millisecond) {
			if c.count(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`) > 1 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("the console change neither finished nor waited")
			}
		}
	})
	if console := <-saved; err != nil || !errors.Is(console, pkgcatalogue.ErrPrerequisiteCycle) {
		t.Fatalf("apply = %v and console change = %v, want an apply and a loop refusal", err, console)
	}
}
