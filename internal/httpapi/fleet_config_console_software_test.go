package httpapi

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

// A person who applies package and App Store assignments in the console is named
// with their session in the audit log and as the one who manages them.
func TestConsoleApplySoftwareAssignmentsAsThePerson(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	const installer = "com.example.editor"
	item := c.item(installer, "command")
	c.revision(item, 1, true)
	unit := c.location(5)
	admin := seedAPITokenBrowserSession(c.ctx, t, c.h, authz.Admin)
	c.router = c.composeWith(false, func(config *RouterConfig) {
		sessions := ownerWaveTwoSessionsStub{session: admin}
		config.FleetConfig.gitTransport, config.FleetConfig.Sessions = c.source, sessions
		config.APITokens = &APITokenRoutesConfig{Sessions: sessions, Service: c.tokens, ExpectedOrigin: "https://console.example.test"}
		config.FleetConfigApply.Service.UsePackageAssignments(c.catalogue)
		config.FleetConfigApply.Service.UseAppStoreAssignments(c.store)
	})
	person := consoleGitFixture{f: c.fleetApplyFixture, source: c.source}
	apply := func(key string) {
		t.Helper()
		if response := person.apply(key, person.plan(t)); response.Code != http.StatusOK {
			t.Fatalf("Admin's console apply = %d %s", response.Code, response.Body)
		}
	}
	audited := func(event string) {
		t.Helper()
		if n := c.count(`SELECT count(*) FROM audit_events WHERE event_type=$1 AND actor_user_id=$2::uuid AND data->>'sessionId'=$3::text AND NOT data ? 'agentCredentialId'`, event, admin.UserID, admin.ID); n != 1 {
			t.Fatalf("%d %s events name the person and session, want one", n, event)
		}
	}
	named := func(ownership *codeownership.Metadata) {
		t.Helper()
		if ownership == nil || ownership.State != "code-owned" || ownership.Drift != "in-sync" || ownership.UserID != admin.UserID || ownership.TokenID != "" {
			t.Fatalf("ownership = %+v, want the person", ownership)
		}
	}
	c.must(c.store.ReplaceLicenceAssignment(c.ctx, c.owner, unit.String(), gitSoftwareAdam, gitSoftwarePricing, []string{c.groups["office"].String()}, true))
	c.must(c.store.ReplaceInstallAssignment(c.ctx, c.owner, unit.String(), gitSoftwareAdam, gitSoftwarePricing, []string{}, nil, "", nil, nil, nil))
	c.seed(`UPDATE mdm_apps_books_licence_plans SET enabled=true`)

	c.packages(gitPackage("office-editor", `{"groupKey":"office","installerIdentifier":"`+installer+`","versionPolicy":"follow-approved"}`))
	c.apps(gitApp("office-notes", `{"groupKey":"office","adamId":"`+gitSoftwareAdam+`","pricingParam":"`+gitSoftwarePricing+`"}`))
	apply("console-software-0001")
	audited("mdm.package-catalogue.assignment-set")
	packages, err := c.catalogue.ReadAssignments(c.ctx, c.owner, item)
	c.must(err)
	named(packages.Items[0].Ownership)
	apps, err := c.store.ReadAssignments(c.ctx, c.owner)
	c.must(err)
	named(apps.Items[0].Groups[0].Ownership)

	c.packages(gitPackage("office-editor", ""))
	c.apps(gitApp("office-notes", ""))
	c.seed(`DELETE FROM audit_events WHERE event_type='mdm.apps-books.device-licences-set'`)
	apply("console-software-0002")
	audited("mdm.package-catalogue.assignment-withdrawn")
	audited("mdm.apps-books.device-licences-set")
}

// A console change that finishes while an apply is adopting the same assignment
// stops the apply. Git must not take over something nobody reviewed.
func TestSoftwareAdoptionStopsOnAConsoleChange(t *testing.T) {
	t.Parallel()
	c := newGitSoftwareConsole(t)
	const installer = "com.example.editor"
	item := c.item(installer, "command")
	c.revision(item, 1, true)
	unit := c.location(5)
	office := c.groups["office"].String()
	for _, test := range []struct{ kind, key, set, withdraw string }{
		{"package", "office-editor", gitPackage("office-editor", `{"groupKey":"office","installerIdentifier":"`+installer+`","versionPolicy":"follow-approved"}`),
			`UPDATE mdm_package_catalogue_assignments SET withdrawn_at=now(),withdrawn_by_user_id=created_by_user_id WHERE withdrawn_at IS NULL`},
		{"app", "office-notes", gitApp("office-notes", `{"groupKey":"office","adamId":"`+gitSoftwareAdam+`","pricingParam":"`+gitSoftwarePricing+`"}`),
			`UPDATE mdm_apps_books_group_assignments SET removed_at=now() WHERE removed_at IS NULL`},
	} {
		c.packages()
		c.apps()
		if test.kind == "package" {
			c.seed(`INSERT INTO mdm_package_catalogue_assignments(id,item_id,target_kind,group_id,version_policy,created_by_user_id,created_at) VALUES(gen_random_uuid(),$1,'group',$2,'follow-approved',$3,now())`, item, office, c.owner.UserID)
			c.packages(test.set)
		} else {
			c.must(c.store.ReplaceInstallAssignment(c.ctx, c.owner, unit.String(), gitSoftwareAdam, gitSoftwarePricing, []string{office}, nil, "required", nil, nil, nil))
			c.apps(test.set)
		}
		reviewed := c.planned(test.key+" adopt", test.key)
		err := c.whileApplying(func() error { return c.applyPlan(reviewed) }, func(exec func(string)) { exec(test.withdraw) })
		if n := c.count(`SELECT count(*) FROM fleet_config_resource_keys WHERE resource_key=$1`, test.key); n != 0 || err == nil || !strings.Contains(err.Error(), "apply-conflict") {
			t.Errorf("%s: adoption during a console withdrawal = %v with %d keys, want apply-conflict and none", test.kind, err, n)
		}
	}
}

// whileApplying runs change after the apply has read its snapshot and before it
// locks anything the change touches.
func (f *fleetApplyFixture) whileApplying(apply func() error, change func(exec func(string))) error {
	f.t.Helper()
	held, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = held.Rollback(f.ctx) }()
	exec := func(sql string) {
		f.t.Helper()
		if _, err := held.Exec(f.ctx, sql); err != nil {
			f.t.Fatalf("%v\n%s", err, sql)
		}
	}
	if err := secrettarget.LockGroupWriter(f.ctx, held); err != nil {
		f.t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- apply() }()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var waiting int
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&waiting); err != nil {
			f.t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if len(result) > 0 || time.Now().After(deadline) {
			f.t.Fatal("the apply did not wait for the group writer")
		}
	}
	change(exec)
	if err := held.Commit(f.ctx); err != nil {
		f.t.Fatal(err)
	}
	return <-result
}
