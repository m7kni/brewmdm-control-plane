package appsbooks

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
)

const (
	storeAdam, storePricing = "123456", "STDQ"
	storeBundle             = "app.example.store-request"
	storeSerial             = "fixture-store-serial"
)

type storeRequestFixture struct {
	catalogueStoreFixture
	mac, device, group, assignment uuid.UUID
}

// newStoreRequestFixture offers one licensed app as optional to a group that
// holds one Mac.
func newStoreRequestFixture(t *testing.T, declarative bool) storeRequestFixture {
	t.Helper()
	f := storeRequestFixture{catalogueStoreFixture: newCatalogueStoreFixture(t), device: uuid.New(), assignment: uuid.New()}
	f.mac = f.seedInstallMac(t, storeSerial)
	if declarative {
		f.exec(t, `UPDATE mdm_devices SET os_version='26.0' WHERE serial_number=$1`, storeSerial)
		f.enableDeclarativeInstall(t, f.mac)
	}
	f.group = f.seedGroup(t, "Store request group")
	f.exec(t, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, f.group, f.mac)
	f.exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
 VALUES($1,'store request Mac','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, f.device, f.session.UserID)
	at := time.Now().UTC()
	c, _ := catalogueFixture(t, catalogueURL, strings.ReplaceAll(catalogueBody, "opaque-id", storeAdam), 200, "pageIndex=2&unlimited=false")
	c.now = func() time.Time { return at }
	if err := c.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	page, err := c.GetAssets(t.Context(), fixtureUnit(), AssetsPageRequest{2, false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.record(page); err != nil {
		t.Fatal(err)
	}
	if err := recordBundle(f.ctx, f.h.ApplicationPool(), ContentMetadata{AdamID: storeAdam, BundleID: storeBundle, Name: "Fixture Store App"}); err != nil {
		t.Fatal(err)
	}
	job := f.seedLedgerJob(t, "ASSOCIATE", "complete", at, storeAdam, storePricing, map[string]string{storeSerial: "succeeded"})
	f.seedLicence(t, job, storeAdam, storePricing, storeSerial, true, false, at)
	f.assign(t, f.assignment, "optional")
	return f
}

func (f storeRequestFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}

func (f storeRequestFixture) assign(t *testing.T, id uuid.UUID, mode string) {
	t.Helper()
	f.exec(t, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode)
 VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),$7)`, id, f.uid, storeAdam, storePricing, f.group, f.session.UserID, mode)
}

func (f storeRequestFixture) pass(t *testing.T) {
	t.Helper()
	setup := &OwnerSetup{custody: &Custody{config: CustodyConfig{Pool: f.h.ApplicationPool()}}}
	if err := setup.reconcileUnitInstalls(f.ctx, f.uid); err != nil {
		t.Fatal(err)
	}
}

func (f storeRequestFixture) offers(t *testing.T, uid uint64) []StoreOffer {
	t.Helper()
	var out []StoreOffer
	if err := f.tx(func(tx pgx.Tx) (err error) {
		out, err = StoreOffersTx(f.ctx, tx, f.device, f.mac, uid)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f storeRequestFixture) state(t *testing.T) StoreRequest {
	t.Helper()
	offers := f.offers(t, 501)
	if len(offers) != 1 || offers[0].Request == nil {
		t.Fatalf("want one offer with this user's request: %+v", offers)
	}
	return *offers[0].Request
}

func (f storeRequestFixture) request(key string, uid uint64) (out StoreRequest, created bool, err error) {
	digest, fingerprint := sha256.Sum256([]byte(key)), sha256.Sum256([]byte("body"))
	err = f.tx(func(tx pgx.Tx) error {
		scope, err := mdmboundary.LockTargetMutationScope(f.ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{f.mac}})
		if err != nil {
			return err
		}
		out, created, err = RequestStoreAppTx(f.ctx, tx, scope, StoreRequestInput{Device: f.device, Enrolment: f.mac,
			ItemID: StoreItemID(f.uid, Asset{AdamID: storeAdam, PricingParam: storePricing}), OfferID: f.assignment, LocalUID: uid, AuditSession: 7,
			Digest: digest[:], Fingerprint: fingerprint[:], Admit: func(context.Context, pgx.Tx, time.Time) error { return nil }, Appender: audit.NewPostgresAppender()})
		return err
	})
	return out, created, err
}

func (f storeRequestFixture) mustRequest(t *testing.T, key string) StoreRequest {
	t.Helper()
	out, created, err := f.request(key, 501)
	if err != nil || !created {
		t.Fatalf("request created %v: %v", created, err)
	}
	return out
}

func (f storeRequestFixture) count(t *testing.T, query string, args ...any) (n int) {
	t.Helper()
	if err := f.h.MigrationPool().QueryRow(f.ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// inventory answers an app list that was asked for at the given time and names
// the requested app.
func (f storeRequestFixture) inventory(t *testing.T, askedAt string) {
	t.Helper()
	id := uuid.New()
	f.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,created_at)
 VALUES($1,$1::uuid::text,'InstalledApplicationList',$2,clock_timestamp()+interval '1 hour',`+askedAt+`)`, id, []byte("fixture inventory command"))
	answer := []byte(`<plist version="1.0"><dict><key>InstalledApplicationList</key><array><dict><key>Identifier</key><string>` + storeBundle + `</string></dict></array></dict></plist>`)
	if err := f.tx(func(tx pgx.Tx) error {
		return observation.ConfirmStoreRequestsTx(f.ctx, tx, f.mac, id, answer, time.Now().UTC())
	}); err != nil {
		t.Fatal(err)
	}
}

// #4321 AC1 and AC2 on the command route: one request gets one install, and
// only an inventory asked for after that install's acknowledgement confirms it.
func TestStoreRequestBindsOneCommandInstallAndItsEvidence(t *testing.T) {
	t.Parallel()
	f := newStoreRequestFixture(t, false)
	f.pass(t)
	if queued, _ := f.queuedInstalls(t, f.mac); queued != 0 {
		t.Fatal("an optional app was installed before anybody asked for it")
	}
	if offers := f.offers(t, 501); len(offers) != 1 || !offers[0].RequestAvailable || offers[0].OfferID != f.assignment || offers[0].Request != nil {
		t.Fatalf("offer = %+v", offers)
	}
	first := f.mustRequest(t, "first")
	for _, key := range []string{"first", "second"} { // A replay, then a new key for the same selection.
		again, created, err := f.request(key, 501)
		if err != nil || created || again.ID != first.ID {
			t.Fatalf("%s submission made request %s created %v: %v", key, again.ID, created, err)
		}
	}
	if _, _, err := f.request("other user", 502); !errors.Is(err, ErrStoreRequestConflict) {
		t.Fatalf("another local user's request = %v", err)
	}
	if other := f.offers(t, 502); len(other) != 1 || other[0].Request != nil || other[0].RequestAvailable {
		t.Fatalf("another local user can read the request, or is offered a request that would be refused: %+v", other)
	}
	f.inventory(t, "clock_timestamp()") // The app is there, but no install was made for this request.
	f.pass(t)
	f.pass(t)
	if queued, _ := f.queuedInstalls(t, f.mac); queued != 1 {
		t.Fatalf("%d installs queued for one request", queued)
	}
	f.inventory(t, "clock_timestamp()") // The Mac has not accepted the install.
	if got := f.state(t); got.State != StoreRequestQueued {
		t.Fatalf("before acknowledgement: %+v", got)
	}
	f.exec(t, `UPDATE mdm_enrolment_queue SET state='acknowledged',updated_at=clock_timestamp() WHERE enrolment_id=$1`, f.mac)
	f.inventory(t, "clock_timestamp()-interval '1 hour'") // Asked for before the acknowledgement.
	if got := f.state(t); got.State != StoreRequestAwaitingConfirmation {
		t.Fatalf("a stale inventory answer confirmed the request: %+v", got)
	}
	f.inventory(t, "clock_timestamp()")
	if got := f.state(t); got.State != StoreRequestConfirmed || got.ID != first.ID {
		t.Fatalf("after current evidence: %+v", got)
	}
	f.pass(t)
	if n := f.count(t, `SELECT count(*) FROM mdm_licensed_self_service_fulfilments f JOIN mdm_apps_books_installs i ON i.id=f.install_id WHERE i.retired_at IS NULL`); n != 1 {
		t.Fatalf("%d live fulfilments after the confirmation", n)
	}

	// The user can ask again later. Old evidence belongs to the old install.
	second := f.mustRequest(t, "again")
	f.pass(t)
	f.inventory(t, "clock_timestamp()")
	if got := f.state(t); second.ID == first.ID || got.ID != second.ID || got.State != StoreRequestQueued {
		t.Fatalf("second request = %+v", got)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.licensed-self-service.requested' AND actor_device_id=$1`, f.device); n != 2 {
		t.Fatalf("%d audit events for two requests", n)
	}
	// A new authentication generation ends the request and its claim to the app.
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE serial_number=$1`, storeSerial)
	f.pass(t)
	if got := f.state(t); got.State != StoreRequestFailed || got.Reason == nil || *got.Reason != storeFailureReenrolled {
		t.Fatalf("after enrolling again: %+v", got)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_apps_books_installs WHERE retired_at IS NULL AND install_mode='Required'`); n != 0 {
		t.Fatal("a stale request still makes the app required")
	}
}

// managedDeclaration is the one app.managed declaration in the Mac's set. It
// fails when there is none or more than one, or when the activation is missing.
func (f storeRequestFixture) managedDeclaration(t *testing.T) (identifier, mode, token string) {
	t.Helper()
	const set = ` FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
 WHERE a.enrolment_id=$1 AND d.identifier LIKE 'app.brewmdm.managed-app.%'`
	if n := f.count(t, `SELECT count(*)`+set, f.mac); n != 2 {
		t.Fatalf("%d app declarations in the Mac's set, want one configuration and its activation", n)
	}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT d.identifier,r.payload#>>'{InstallBehavior,Install}',r.id::text`+set+` AND d.declaration_class='configuration'`, f.mac).Scan(&identifier, &mode, &token); err != nil {
		t.Fatal(err)
	}
	return identifier, mode, token
}

func (f storeRequestFixture) reportApp(t *testing.T, declaration, state string) {
	t.Helper()
	f.reportManagedApps(t, f.mac, `[{"identifier":"`+storeBundle+`","declaration-identifier":"`+declaration+`","state":"`+state+`"}]`)
}

// The Mac removes an app when its declaration goes, and a user may have installed
// the offered app before the Mac reports it. So a request makes the offer's own
// declaration Required and never takes it away, also when the user asks again.
func TestStoreRequestKeepsTheOfferedDeclaration(t *testing.T) {
	t.Parallel()
	f := newStoreRequestFixture(t, true)
	f.pass(t)
	offered, mode, _ := f.managedDeclaration(t)
	if mode != "Optional" {
		t.Fatalf("offer was published as %s", mode)
	}
	required := func(step string) (token string) {
		t.Helper()
		identifier, mode, token := f.managedDeclaration(t)
		if identifier != offered || mode != "Required" {
			t.Fatalf("%s: %s is %s, want %s to be Required", step, identifier, mode, offered)
		}
		return token
	}
	first := f.mustRequest(t, "declared")
	if identifier, _, _ := f.managedDeclaration(t); identifier != offered {
		t.Fatal("the request itself changed the declaration")
	}
	f.pass(t)
	token := required("after the first pass")
	f.pass(t)
	if required("after the second pass") != token {
		t.Fatal("a pass with nothing to do sent the declaration again")
	}
	f.reportApp(t, "other-declaration", "managed")
	f.pass(t)
	if got := f.state(t); got.State != StoreRequestAwaitingConfirmation {
		t.Fatalf("the same app under another declaration confirmed the request: %+v", got)
	}
	f.reportApp(t, offered, "failed")
	if got := f.state(t); got.State != StoreRequestFailed || got.ID != first.ID {
		t.Fatalf("after the Mac reported a failure: %+v", got)
	}

	// Asking again sends the same declaration with a new token. The old failure
	// is not the answer to it, until the Mac has had time to answer.
	second := f.mustRequest(t, "again")
	f.pass(t)
	if required("after asking again") == token {
		t.Fatal("asking again did not send the declaration again")
	}
	if got := f.state(t); got.ID != second.ID || got.State != StoreRequestAwaitingConfirmation || got.StateAt.Before(second.RequestedAt) {
		t.Fatalf("the second request = %+v", got)
	}
	f.reportManagedApps(t, f.mac, `[{"identifier":"`+storeBundle+`","declaration-identifier":"`+offered+`","state":"failed","reasons":[{"code":"Error.DownloadFailed"}]}]`)
	if got := f.state(t); got.ID != second.ID || got.State != StoreRequestFailed {
		t.Fatalf("after a new failure: %+v", got)
	}
	third := f.mustRequest(t, "once more")
	f.pass(t)
	f.reportApp(t, offered, "managed")
	f.pass(t)
	required("at the end")
	if got := f.state(t); got.ID != third.ID || got.State != StoreRequestConfirmed {
		t.Fatalf("own declaration did not confirm the request: %+v", got)
	}
	if offers := f.offers(t, 501); offers[0].RequestAvailable {
		t.Fatal("an app the Mac reports managed can still be requested")
	}
}

// An Owner who changes a group from optional to required takes the same path.
func TestRequiringAnOptionalAppKeepsItsDeclaration(t *testing.T) {
	t.Parallel()
	f := newStoreRequestFixture(t, true)
	f.pass(t)
	offered, _, _ := f.managedDeclaration(t)
	f.edit(t, "required")
	f.pass(t)
	if identifier, mode, _ := f.managedDeclaration(t); identifier != offered || mode != "Required" {
		t.Fatalf("%s is %s, want %s to be Required", identifier, mode, offered)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_apps_books_installs`); n != 1 {
		t.Fatalf("%d installs for one declaration", n)
	}
	// Losing the assignment still takes the app away.
	f.exec(t, `UPDATE mdm_apps_books_group_assignments SET removed_at=clock_timestamp() WHERE removed_at IS NULL`)
	f.pass(t)
	if n := f.count(t, `SELECT count(*) FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE d.identifier LIKE 'app.brewmdm.managed-app.%'`); n != 0 {
		t.Fatal("a withdrawn assignment kept its declaration")
	}
}

// The way back is the same: an Owner who changes a group from required to
// optional must not take the app off the devices that have it.
func TestMakingARequiredAppOptionalKeepsItsDeclaration(t *testing.T) {
	t.Parallel()
	f := newStoreRequestFixture(t, true)
	f.edit(t, "required")
	f.pass(t)
	published, _, _ := f.managedDeclaration(t)
	last := ""
	for _, step := range []struct{ mode, want string }{{"optional", "Optional"}, {"required", "Required"}, {"optional", "Optional"}} {
		f.edit(t, step.mode)
		f.pass(t)
		identifier, mode, token := f.managedDeclaration(t)
		if identifier != published || mode != step.want || token == last {
			t.Fatalf("after %s: %s is %s with token %s, want %s to be %s with a new token", step.mode, identifier, mode, token, published, step.want)
		}
		f.pass(t)
		if _, _, again := f.managedDeclaration(t); again != token {
			t.Fatal("a pass with nothing to do sent the declaration again")
		}
		last = token
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_apps_books_installs`); n != 1 {
		t.Fatalf("%d installs for one declaration", n)
	}
}

// A request that no longer makes the app required ends, and the app is offered
// again under the declaration that the Mac already has.
func TestStoreRequestEndsWhenItsDeclarationBecomesOptional(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change func(*testing.T, storeRequestFixture)
		reason string
	}{
		"an Owner's edits": {func(t *testing.T, f storeRequestFixture) {
			f.edit(t, "required")
			f.pass(t)
			f.edit(t, "optional")
		}, storeFailureWithdrawn},
		"a new authentication": {func(t *testing.T, f storeRequestFixture) {
			f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE serial_number=$1`, storeSerial)
			f.pass(t) // The planner waits for the Mac's capabilities.
			f.capabilityReport(t, f.mac)
		}, storeFailureReenrolled},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newStoreRequestFixture(t, true)
			f.pass(t)
			offered, _, _ := f.managedDeclaration(t)
			first := f.mustRequest(t, "first")
			f.pass(t)
			test.change(t, f)
			f.pass(t)
			if identifier, mode, _ := f.managedDeclaration(t); identifier != offered || mode != "Optional" {
				t.Fatalf("%s is %s, want %s to be Optional", identifier, mode, offered)
			}
			if got := f.state(t); got.ID != first.ID || got.State != StoreRequestFailed || got.Reason == nil || *got.Reason != test.reason {
				t.Fatalf("the ended request = %+v", got)
			}
			f.assignment = f.offers(t, 501)[0].OfferID
			again := f.mustRequest(t, "again")
			f.pass(t)
			if identifier, mode, _ := f.managedDeclaration(t); identifier != offered || mode != "Required" {
				t.Fatalf("asked again: %s is %s, want %s to be Required", identifier, mode, offered)
			}
			if got := f.state(t); got.ID != again.ID || got.State != StoreRequestAwaitingConfirmation {
				t.Fatalf("the new request = %+v", got)
			}
		})
	}
}

// edit saves the group's assignment as an Owner does, with a changed removal
// option. An empty mode keeps the current one.
func (f storeRequestFixture) edit(t *testing.T, mode string) {
	t.Helper()
	group := []string{f.group.String()}
	if err := f.service.ReplaceInstallAssignment(f.ctx, f.session, f.uid.String(), storeAdam, storePricing, group, nil, mode, group, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// More older requests than one pass handles, from Macs that are offline or report
// a failed install, must not keep a finished request from its confirmation.
func TestStoreRequestIsConfirmedBehindStuckOnes(t *testing.T) {
	t.Parallel()
	f := newStoreRequestFixture(t, true)
	f.mustRequest(t, "finished")
	f.pass(t)
	f.pass(t)
	var declaration string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT d.identifier FROM mdm_apps_books_installs i JOIN mdm_declarations d ON d.id=i.declaration_id
 JOIN mdm_licensed_self_service_fulfilments f ON f.install_id=i.id WHERE i.retired_at IS NULL`).Scan(&declaration); err != nil {
		t.Fatal(err)
	}
	report := func(state string) {
		f.reportManagedApps(t, f.mac, `[{"identifier":"`+storeBundle+`","declaration-identifier":"`+declaration+`","state":"`+state+`"}]`)
	}
	const stuck = 2 * (installRowsPerPass + 1) // Each kind alone is more than one pass handles.
	report("failed")
	f.cloneStuckRequests(t, declaration, stuck)
	report("managed")
	f.pass(t)
	if got := f.state(t); got.State != StoreRequestConfirmed {
		t.Fatalf("the finished request behind older stuck ones: %+v", got)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_licensed_self_service_fulfilments f JOIN mdm_apps_books_installs i ON i.id=f.install_id
 WHERE f.confirmed_at IS NULL AND i.retired_at IS NULL AND i.declaration_id IS NOT NULL`); n != stuck {
		t.Fatalf("%d stuck requests are still open, want %d", n, stuck)
	}
}

// stuckRow says how to copy the matching rows of a table for each stuck Mac.
type stuckRow struct{ table, where, changes string }

// cloneStuckRequests copies the fixture Mac and its declared request n times,
// each asked for and declared an hour earlier. Every second copy keeps the Mac's report of a
// failed install, and the others have no report.
func (f storeRequestFixture) cloneStuckRequests(t *testing.T, declaration string, n int) {
	t.Helper()
	own := "enrolment_id='" + f.mac.String() + "'"
	f.cloneMac(t, n,
		stuckRow{"mdm_declarations", "identifier='" + declaration + "'", `'id',s.declaration,'identifier',s.name,'current_revision_id',NULL`},
		stuckRow{"mdm_apps_books_installs", "retired_at IS NULL AND " + own,
			`'id',s.install,'enrolment_id',s.mac,'serial_number',s.name,'declaration_id',s.declaration,'declared_at',source.declared_at-interval '1 hour'`},
		stuckRow{"mdm_licensed_self_service_requests", own,
			`'id',s.request,'enrolment_id',s.mac,'authentication_generation',s.generation,'requested_at',source.requested_at-interval '1 hour'`},
		stuckRow{"mdm_licensed_self_service_fulfilments", "true", `'request_id',s.request,'install_id',s.install`},
		stuckRow{"mdm_declaration_status_reports", "s.n%2=0 AND id=(SELECT last_applied_report_id FROM mdm_enrolment_device_facts WHERE " + own + ")",
			`'id',s.report,'enrolment_id',s.mac,'authentication_generation',s.generation`},
		stuckRow{"mdm_enrolment_device_facts", "s.n%2=0 AND " + own,
			`'enrolment_id',s.mac,'authentication_generation',s.generation,'last_applied_report_id',s.report,'device_facts',replace(source.device_facts::text,'` + declaration + `',s.name)::jsonb`},
	)
}

// cloneMac copies the fixture Mac and its group membership n times, then the
// given rows. changes sets columns of a copy from the table s of new names and IDs.
func (f storeRequestFixture) cloneMac(t *testing.T, n int, rows ...stuckRow) {
	t.Helper()
	f.exec(t, `CREATE TABLE stuck AS SELECT n,'stuck-'||n AS name,gen_random_uuid() AS mac,gen_random_uuid() AS generation,gen_random_uuid() AS declaration,
 gen_random_uuid() AS install,gen_random_uuid() AS request,gen_random_uuid() AS report FROM generate_series(1,$1::int) n`, n)
	for _, row := range append([]stuckRow{
		{"mdm_devices", "serial_number='" + storeSerial + "'", `'device_channel_id',s.name,'serial_number',s.name,'authentication_generation',s.generation`},
		{"mdm_enrolments", "id='" + f.mac.String() + "'", `'id',s.mac,'normalised_id',s.name,'device_channel_id',s.name`},
		{"device_group_enrolment_membership_spans", "enrolment_id='" + f.mac.String() + "'", `'enrolment_id',s.mac`},
	}, rows...) {
		f.exec(t, `INSERT INTO `+row.table+` SELECT (jsonb_populate_record(source,jsonb_build_object(`+row.changes+`))).* FROM `+row.table+` source, stuck s WHERE `+row.where)
	}
}

// More older installs than one pass handles, on Macs that are offline or report a
// failure, must not keep the record that the declaration owns a managed app.
func TestAppOwnershipIsConfirmedBehindStuckOnes(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"managed", "managed-but-uninstalled"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			f := newStoreRequestFixture(t, true)
			f.mustRequest(t, "owned")
			f.pass(t)
			f.pass(t)
			declaration, _, _ := f.managedDeclaration(t)
			f.reportApp(t, declaration, "failed")
			f.cloneStuckRequests(t, declaration, 2*(installRowsPerPass+1))
			f.reportApp(t, declaration, state)
			f.pass(t)
			if n := f.count(t, `SELECT count(*) FROM mdm_app_management_ownership WHERE enrolment_id=$1`, f.mac); n != 1 {
				t.Fatal("the reported app is not recorded behind older stuck ones")
			}
			if n := f.count(t, `SELECT count(*) FROM mdm_app_management_ownership`); n != 1 {
				t.Fatalf("%d apps recorded, want only the reported one", n)
			}
		})
	}
}

// More older installs than one pass handles, all of which must wait, must not keep
// another from being sent, whether it is new or had to wait before.
func TestInstallIsSentBehindStuckOnes(t *testing.T) {
	t.Parallel()
	for name, waited := range map[string]bool{"new": false, "waited before": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newStoreRequestFixture(t, false)
			f.edit(t, "required")
			f.syncInstalls(t)
			// The copies have no issued access rights, so the planner refuses each of them.
			f.cloneMac(t, installRowsPerPass+1,
				stuckRow{"mdm_apps_books_installs", "true", `'id',s.install,'enrolment_id',s.mac,'serial_number',s.name,'created_at',source.created_at-interval '1 hour','waiting_reason','device-not-eligible'`},
				stuckRow{"mdm_apps_books_assignments", "serial_number='" + storeSerial + "'", `'serial_number',s.name`})
			passes := 1
			if waited {
				f.exec(t, `UPDATE mdm_apps_books_installs SET waiting_reason='device-not-eligible' WHERE enrolment_id=$1`, f.mac)
				passes = 8 // Each reaches it with a chance of 200 in 202.
			}
			sent := 0
			for range passes {
				f.pass(t)
				if sent, _ = f.queuedInstalls(t, f.mac); sent == 1 {
					break
				}
			}
			if sent != 1 {
				t.Fatalf("%d installs sent behind older stuck ones after %d passes", sent, passes)
			}
			if n := f.count(t, `SELECT count(*) FROM mdm_apps_books_installs WHERE waiting_reason='device-not-eligible'`); n != installRowsPerPass+1 {
				t.Fatalf("%d installs wait, want every copy", n)
			}
		})
	}
}

// An Owner's change to the removal options must not withdraw an app a user
// asked for. Taking the offer away must.
func TestStoreRequestFollowsItsAssignmentThroughAnOptionEdit(t *testing.T) {
	t.Parallel()
	f := newStoreRequestFixture(t, false)
	f.mustRequest(t, "edit")
	f.pass(t)
	f.edit(t, "")
	var replacement uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_group_assignments WHERE removed_at IS NULL AND install_mode='optional' AND id<>$1`, f.assignment).Scan(&replacement); err != nil {
		t.Fatal(err)
	}
	f.pass(t)
	if got := f.state(t); got.State != StoreRequestQueued || got.OfferID != replacement {
		t.Fatalf("after the edit: %+v", got)
	}
	f.exec(t, `UPDATE mdm_apps_books_group_assignments SET removed_at=clock_timestamp() WHERE id=$1`, replacement)
	f.pass(t)
	if n := f.count(t, `SELECT count(*) FROM mdm_apps_books_installs WHERE retired_at IS NULL`); n != 0 {
		t.Fatal("a withdrawn offer kept its install")
	}
	if offers := f.offers(t, 501); len(offers) != 0 {
		t.Fatalf("a withdrawn offer is still listed: %+v", offers)
	}
}

// A Mac that leaves the group ends the request, whether or not it already had an
// install. Coming back must not send the app again under a request that has ended.
func TestStoreRequestEndsWhenTheMacLeavesTheGroup(t *testing.T) {
	t.Parallel()
	for name, bound := range map[string]bool{"before its install": false, "after its install": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newStoreRequestFixture(t, false)
			first := f.mustRequest(t, "before")
			if bound {
				f.pass(t)
			}
			f.exec(t, `DELETE FROM device_group_enrolment_membership_spans WHERE group_id=$1`, f.group)
			f.pass(t)
			f.exec(t, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, f.group, f.mac)
			f.pass(t)
			if n := f.count(t, `SELECT count(*) FROM mdm_apps_books_installs WHERE retired_at IS NULL AND install_mode='Required'`); n != 0 {
				t.Fatal("an ended request still makes the app required")
			}
			got := f.state(t)
			if got.State != StoreRequestFailed || got.Reason == nil || *got.Reason != storeFailureWithdrawn {
				t.Fatalf("after coming back: %+v", got)
			}
			var ended time.Time
			if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT CASE WHEN f.install_id IS NULL THEN r.closed_at ELSE i.retired_at END
 FROM mdm_licensed_self_service_requests r
 LEFT JOIN mdm_licensed_self_service_fulfilments f ON f.request_id=r.id
 LEFT JOIN mdm_apps_books_installs i ON i.id=f.install_id
 WHERE r.id=$1`, first.ID).Scan(&ended); err != nil {
				t.Fatal(err)
			}
			if !ended.After(first.RequestedAt) || !got.StateAt.Equal(ended) {
				t.Fatalf("withdrawal shown at %s, requested at %s and ended at %s", got.StateAt, first.RequestedAt, ended)
			}
			if again := f.mustRequest(t, "after"); again.ID == first.ID {
				t.Fatal("a new request repeated the ended one")
			}
		})
	}
}

// While App Auto-Patch holds the title the app cannot be requested. A hold that
// starts after the request pauses it (#1705 owns the handover).
func TestStoreRequestWaitsForThePatcher(t *testing.T) {
	t.Parallel()
	t.Run("command", func(t *testing.T) { t.Parallel(); testStoreRequestWaitsForThePatcher(t, false, StoreRequestQueued) })
	t.Run("declaration", func(t *testing.T) {
		t.Parallel()
		testStoreRequestWaitsForThePatcher(t, true, StoreRequestAwaitingConfirmation)
	})
}

func testStoreRequestWaitsForThePatcher(t *testing.T, declarative bool, released string) {
	f := newStoreRequestFixture(t, declarative)
	f.pass(t)
	item, claim := uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO third_party_patcher_profile_revisions(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at)
 VALUES(1,'4.1.0','{}',$1,$2,clock_timestamp())`, f.session.UserID, f.session.ID)
	f.exec(t, `INSERT INTO third_party_patcher_profile_publications(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at)
 VALUES(1,1,'4.1.0',$3,$1,$2,clock_timestamp())`, f.session.UserID, f.session.ID, []byte("fixture preferences"))
	f.exec(t, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route,patcher_label)
 VALUES($1,'fixture-store-request',$2,'TESTTEAM01',$2,'CFBundleShortVersionString',$3,clock_timestamp(),'patcher','fixture-store-request')`, item, storeBundle, f.session.UserID)
	hold := func() {
		t.Helper()
		f.exec(t, `INSERT INTO third_party_patcher_enrolment_title_claims(id,enrolment_id,item_id,authentication_generation,epoch,publication,catalogue_release,patcher_label,install_mode,state,claimed_at)
 SELECT $1,e.id,$2,d.authentication_generation,gen_random_uuid(),1,'4.1.0','fixture-store-request','update','active',clock_timestamp()
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$3`, claim, item, f.mac)
	}
	release := func() {
		t.Helper()
		f.exec(t, `UPDATE third_party_patcher_enrolment_title_claims SET state='released',released_at=clock_timestamp(),release_reason='enrolment-reset' WHERE id=$1`, claim)
	}
	hold()
	if offers := f.offers(t, 501); len(offers) != 1 || offers[0].RequestAvailable {
		t.Fatalf("held title = %+v", offers)
	}
	if _, _, err := f.request("held", 501); !errors.Is(err, ErrStoreRequestConflict) {
		t.Fatalf("request for a held title = %v", err)
	}
	release()
	f.mustRequest(t, "free")
	claim = uuid.New()
	hold()
	f.pass(t)
	if got := f.state(t); got.State != StoreRequestOnHold || got.Reason == nil || *got.Reason != patcherTitleHeld {
		t.Fatalf("hold after the request: %+v", got)
	}
	if queued, _ := f.queuedInstalls(t, f.mac); queued != 0 {
		t.Fatal("a held title was sent an install")
	}
	if declarative {
		if _, mode, _ := f.managedDeclaration(t); mode != "Optional" {
			t.Fatalf("a held title was declared %s", mode)
		}
	}
	release()
	f.pass(t)
	if got := f.state(t); got.State != released {
		t.Fatalf("after the hold ended: %+v", got)
	}
}
