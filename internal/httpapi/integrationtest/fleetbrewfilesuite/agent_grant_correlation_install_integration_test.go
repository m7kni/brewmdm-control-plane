package fleetbrewfilesuite

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

func resolutionCall(mac offerMac, device string) (string, string) {
	if device != "null" {
		device = `"` + device + `"`
	}
	return "/api/v1/mdm/device-correlations/" + mac.channel + "/resolutions", `{"agentDeviceId":` + device + `}`
}

// agentResolves and ownerResolves bind the Mac's channel to device, or remove its
// binding ("null"), over HTTP.
func (kit *offerKit) agentResolves(mac offerMac, device string) *httptest.ResponseRecorder {
	path, body := resolutionCall(mac, device)
	return kit.agent("POST", path, body)
}

func (kit *offerKit) ownerResolves(mac offerMac, device string) *httptest.ResponseRecorder {
	path, body := resolutionCall(mac, device)
	return kit.console("POST", path, body, "owner-"+uuid.NewString())
}

// members makes the devices the group's only members, as the Owner.
func (kit *offerKit) members(group, name string, devices ...string) {
	kit.t.Helper()
	kit.accepted("Owner members of "+name, kit.console("POST", offerGroupPath(group, "/revisions"), offerMembers(name, devices...), "owner-"+uuid.NewString()))
}

func (kit *offerKit) listed(mac offerMac) []pkgcatalogue.DeviceOfferedItem {
	kit.t.Helper()
	catalogue, err := kit.e.service.DeviceSelfServiceCatalogue(kit.ctx, endpoint.SessionTokenDigest(mac.token[:]), pkgcatalogue.DeviceCatalogueQuery{SchemaVersion: 1, LocalUser: pkgcatalogue.DeviceLocalUser{UID: 501, AuditSessionID: 100017}})
	if err != nil {
		kit.t.Fatal(err)
	}
	return catalogue.Items
}

// answered gives the Mac a fresh inventory answer without the item.
func (kit *offerKit) answered(mac offerMac) {
	kit.t.Helper()
	if _, err := inventory.NewService(kit.pool).Enqueue(kit.ctx, kit.owner, mac.enrolment.String(), "InstalledApplicationList"); err != nil {
		kit.t.Fatal(err)
	}
	kit.e.answerInventory(kit.t, mac.enrolment)
}

// unresolved requires what a Mac with no correlation gets: an empty list, not
// found, and nothing recorded, asked or queued.
func (kit *offerKit) unresolved(what string, mac offerMac, offerID string) {
	kit.t.Helper()
	before := kit.snapshot("mdm_self_service_requests", "mdm_self_service_request_receipts", "mdm_self_service_fulfilments", "mdm_enterprise_application_deliveries", "mdm_enrolment_queue")
	if items := kit.listed(mac); len(items) != 0 {
		kit.t.Errorf("%s: the Mac is listed %+v, want nothing", what, items)
	}
	if request, err := kit.submit(mac, offerID); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		kit.t.Fatalf("%s: the Mac's request = %q on enrolment %s (%v), want not found", what, request.State, request.EnrolmentID, err)
	}
	kit.unchanged(before)
}

func (kit *offerKit) queued(what string, mac offerMac, offerID string) pkgcatalogue.SelfServiceRequest {
	kit.t.Helper()
	request, err := kit.install(mac, offerID)
	if err != nil || request.State != pkgcatalogue.RequestQueued || request.EnrolmentID != mac.enrolment.String() {
		kit.t.Fatalf("%s: the Mac's request = %+v (%v), want queued on its enrolment", what, request, err)
	}
	return request
}

// The author of a verified link does not determine whether an offer can install.
// The credential that made the link must still be attributable in the audit.
func TestAgentGrantCorrelationDrivesAnAuditedInstallWithoutApproval(t *testing.T) {
	t.Parallel()
	kit := newOfferKit(t)
	group, later, reviewed := kit.group("Offered"), kit.group("Offered later"), kit.group("Reviewed")
	offer := kit.offer(group, "not-required")
	victim, early, approved := kit.unresolvedMac(), kit.unresolvedMac(), kit.unresolvedMac()
	for _, mac := range []offerMac{victim, early, approved} {
		kit.accepted("agent binds a Mac nothing reaches yet", kit.agentResolves(mac, mac.device))
		kit.answered(mac)
	}

	kit.members(group, "Offered", victim.device)
	items := kit.listed(victim)
	if len(items) != 1 || items[0].OfferID != offer || items[0].Approval != pkgcatalogue.ApprovalNotRequired {
		t.Fatalf("agent-linked member listed %+v, want the unattended offer", items)
	}
	kit.accepted("agent rebinds a member", kit.agentResolves(victim, victim.device))
	kit.queued("bound by an agent while the offer is live", victim, offer)
	if got := k1CatCount(t, kit.agentKit, `SELECT count(*)
 FROM audit_events a JOIN mdm_correlation_resolutions r ON r.id=a.subject_id
 JOIN api_token_audit_events u ON u.id=r.agent_use_id
 WHERE a.event_type='mdm.correlation.resolved' AND a.data->>'resolution'='bind'
 AND r.device_channel_id=$1 AND r.agent_device_id=$2 AND u.actor_token_id=$3 AND u.operation='use'`,
		victim.channel, victim.device, kit.grant.Token.ID); got != 2 {
		t.Fatalf("audited bindings by the permitted credential = %d, want two", got)
	}
	kit.members(later, "Offered later", early.device)
	laterOffer := kit.offer(later, "not-required")
	kit.queued("bound by an agent before the offer", early, laterOffer)

	// The live offer still decides whether the Owner must approve a request.
	reviewedOffer := kit.offer(reviewed, "required")
	kit.members(reviewed, "Reviewed", approved.device)
	if items := kit.listed(approved); len(items) != 1 || items[0].OfferID != reviewedOffer || items[0].Approval != pkgcatalogue.ApprovalRequired {
		t.Fatalf("the Mac is listed %+v, want the offer that needs approval", items)
	}
	request, err := kit.submit(approved, reviewedOffer)
	if err != nil || request.State != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("request under approval = %+v (%v), want awaiting approval", request, err)
	}
	if request, err = kit.e.service.ApproveSelfServiceRequest(kit.ctx, kit.owner, uuid.MustParse(request.ID)); err != nil || request.State != pkgcatalogue.RequestQueued || request.EnrolmentID != approved.enrolment.String() {
		t.Fatalf("the Owner's approval = %+v (%v), want queued", request, err)
	}
}

// The current verified binding decides, regardless of who made it.
func TestVerifiedCorrelationAllowsAnInstallWithoutApprovalRegardlessOfAuthor(t *testing.T) {
	t.Parallel()
	kit := newOfferKit(t)
	group := kit.group("Offered")
	offer := kit.offer(group, "not-required")
	agentBinds := func(mac offerMac) { kit.accepted("agent binds", kit.agentResolves(mac, mac.device)) }
	agentUnbinds := func(mac offerMac) { kit.accepted("agent unbinds", kit.agentResolves(mac, "null")) }
	ownerBinds := func(mac offerMac) { kit.accepted("Owner binds", kit.ownerResolves(mac, mac.device)) }
	ownerUnbinds := func(mac offerMac) { kit.accepted("Owner unbinds", kit.ownerResolves(mac, "null")) }
	reenrols := func(mac offerMac) {
		for _, statement := range []string{
			`DELETE FROM mdm_enrolment_queue WHERE enrolment_id=(SELECT id FROM mdm_enrolments WHERE device_channel_id=$1)`,
			`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`,
		} {
			if _, err := kit.h.MigrationPool().Exec(kit.ctx, statement, mac.channel); err != nil {
				t.Fatal(err)
			}
		}
	}
	correlation, err := deviceread.NewService(kit.pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	reconciles := func(offerMac) {
		if err := correlation.Reconcile(kit.ctx); err != nil {
			t.Fatal(err)
		}
	}
	type step = func(offerMac)
	cases := []struct {
		name     string
		steps    []step
		installs bool
		mac      offerMac
	}{
		{name: "never resolved", steps: nil},
		{name: "correlated automatically", steps: []step{reconciles}},
		{name: "Owner binds", steps: []step{ownerBinds}, installs: true},
		{name: "Owner binds, the Mac enrols again", steps: []step{ownerBinds, reenrols}, installs: true},
		{name: "Owner binds, the automatic pass refreshes", steps: []step{ownerBinds, reconciles}, installs: true},
		{name: "agent binds", steps: []step{agentBinds}, installs: true},
		{name: "agent binds, the Mac enrols again", steps: []step{agentBinds, reenrols}, installs: true},
		{name: "agent binds, the automatic pass refreshes", steps: []step{agentBinds, reconciles}, installs: true},
		{name: "agent binds, Owner confirms", steps: []step{agentBinds, ownerBinds}, installs: true},
		{name: "agent binds, Owner unbinds", steps: []step{agentBinds, ownerUnbinds}},
		{name: "agent binds, Owner unbinds and binds", steps: []step{agentBinds, ownerUnbinds, ownerBinds}, installs: true},
		{name: "Owner binds, agent binds again", steps: []step{ownerBinds, agentBinds}, installs: true},
		{name: "Owner binds, agent unbinds", steps: []step{ownerBinds, agentUnbinds}},
		{name: "Owner binds, agent unbinds, the automatic pass correlates", steps: []step{ownerBinds, agentUnbinds, reconciles}},
		{name: "Owner binds, agent unbinds and binds", steps: []step{ownerBinds, agentUnbinds, agentBinds}, installs: true},
		{name: "Owner binds, agent unbinds and binds, Owner confirms", steps: []step{ownerBinds, agentUnbinds, agentBinds, ownerBinds}, installs: true},
	}
	devices := []string{}
	for index := range cases {
		cases[index].mac = kit.unresolvedMac()
		devices = append(devices, cases[index].mac.device)
		for _, step := range cases[index].steps {
			step(cases[index].mac)
		}
		kit.answered(cases[index].mac)
	}
	kit.members(group, "Offered", devices...)
	for _, c := range cases {
		if c.installs {
			kit.queued(c.name, c.mac, offer)
		} else {
			kit.unresolved(c.name, c.mac, offer)
		}
	}
}

// A waiting request can continue after a verified rebind by either actor, but
// not after its device is unbound. The approver still decides a reviewed request.
func TestWaitingRequestRequiresItsVerifiedCorrelationNotAHumanAuthor(t *testing.T) {
	t.Parallel()
	kit := newOfferKit(t)
	group, reviewed := kit.group("Offered"), kit.group("Reviewed")
	offer := kit.offer(group, "not-required")
	reviewedOffer := kit.offer(reviewed, "required")
	mac, pending, unbound, released := kit.unresolvedMac(), kit.unresolvedMac(), kit.unresolvedMac(), kit.unresolvedMac()
	for _, m := range []offerMac{mac, pending, unbound, released} {
		kit.accepted("Owner binds", kit.ownerResolves(m, m.device))
	}
	kit.members(group, "Offered", mac.device, unbound.device, released.device)
	kit.members(reviewed, "Reviewed", pending.device)
	kit.answered(pending)
	waiting := map[string]pkgcatalogue.SelfServiceRequest{}
	for _, m := range []offerMac{mac, unbound, released} {
		request, err := kit.submit(m, offer)
		if err != nil || request.State != pkgcatalogue.RequestAwaitingInventory {
			t.Fatalf("request = %+v (%v), want awaiting inventory", request, err)
		}
		waiting[m.device] = request
	}
	undecided, err := kit.submit(pending, reviewedOffer)
	if err != nil || undecided.State != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("request = %+v (%v), want awaiting approval", undecided, err)
	}

	kit.accepted("agent binds again", kit.agentResolves(mac, mac.device))
	kit.accepted("agent binds the undecided Mac again", kit.agentResolves(pending, pending.device))
	kit.accepted("agent unbinds", kit.agentResolves(unbound, "null"))
	producer, err := appinstall.NewService(kit.pool, agentKitOrigin)
	if err != nil {
		t.Fatal(err)
	}
	produce := func(m offerMac) error {
		input := appinstall.Input{EnrolmentID: m.enrolment.String(), BundleIdentifier: "com.example.offered", ExpectedVersion: "1.2.3",
			Package: appinstall.Package{URL: "https://packages.example.test/mdm/v1/package-catalogue/revisions/" + kit.revision + "/package"}}
		var digest []byte
		if err := kit.pool.QueryRow(kit.ctx, `SELECT package_sha256,package_size FROM mdm_package_catalogue_revisions WHERE id=$1`, kit.revision).Scan(&digest, &input.Package.Size); err != nil {
			t.Fatal(err)
		}
		copy(input.Package.SHA256[:], digest)
		return storepkg.WithTx(kit.ctx, kit.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			scope, err := mdmboundary.LockTargetMutationScope(kit.ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{m.enrolment}})
			if err != nil {
				return err
			}
			if _, err = producer.CreateSelfServiceTx(kit.ctx, tx, scope, uuid.MustParse(waiting[m.device].ID), input); err != nil {
				return err
			}
			return errProduced
		})
	}
	// Whoever resolved it, the producer also needs the request's own device to be
	// the one the enrolment is bound to.
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `UPDATE mdm_agent_device_correlations SET agent_device_id=$2 WHERE device_channel_id=$1`, released.channel, kit.device()); err != nil {
		t.Fatal(err)
	}
	if err := produce(released); !errors.Is(err, appinstall.ErrForbidden) {
		t.Errorf("bound to another device: the producer = %v, want ErrForbidden", err)
	}
	kit.accepted("Owner unbinds", kit.ownerResolves(released, "null"))
	kit.e.answerInventory(t, mac.enrolment)
	if err := produce(mac); !errors.Is(err, errProduced) {
		t.Errorf("rebound by an agent: the producer = %v, want a delivery", err)
	}
	if request := kit.queued("rebound by an agent", mac, offer); request.ID != waiting[mac.device].ID {
		t.Errorf("rebound by an agent: queued %s, want the waiting %s", request.ID, waiting[mac.device].ID)
	}
	macs := map[string]offerMac{"unbound by an agent": unbound, "unbound by the Owner": released}
	for name, m := range macs {
		kit.e.answerInventory(t, m.enrolment)
		kit.unresolved(name, m, offer)
		if err := produce(m); !errors.Is(err, appinstall.ErrForbidden) {
			t.Errorf("%s: the producer = %v, want ErrForbidden", name, err)
		}
	}
	if request, err := kit.e.service.ApproveSelfServiceRequest(kit.ctx, kit.owner, uuid.MustParse(undecided.ID)); err != nil || request.State != pkgcatalogue.RequestQueued {
		t.Errorf("the Owner's approval = %+v (%v), want queued", request, err)
	}

	for name, m := range macs {
		kit.accepted("Owner binds again", kit.ownerResolves(m, m.device))
		if err := produce(m); !errors.Is(err, errProduced) {
			t.Errorf("%s, then confirmed: the producer = %v, want a delivery", name, err)
		}
		if request := kit.queued(name+", then confirmed", m, offer); request.ID != waiting[m.device].ID {
			t.Errorf("%s, then confirmed: request %s was queued, want the waiting %s", name, request.ID, waiting[m.device].ID)
		}
	}
}

var errProduced = errors.New("the producer queued a delivery; roll it back")

// Submission and a verified rebind still serialize on the target row. Either
// order permits the install on the same enrolment and creates one delivery.
func TestAgentGrantCorrelationRacesASubmission(t *testing.T) {
	t.Parallel()
	kit := newOfferKit(t)
	group := kit.group("Offered")
	kit.accepted("Owner rule", kit.console("POST", offerGroupPath(group, "/rule"), `{"predicate":{"fact":"ring","op":"equals","value":"canary"}}`, ""))
	offer := kit.offer(group, "not-required")
	first, second := kit.unresolvedMac(), kit.unresolvedMac()
	for _, mac := range []offerMac{first, second} {
		kit.accepted("Owner binds", kit.ownerResolves(mac, mac.device))
		kit.answered(mac)
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, `UPDATE managed_endpoints SET update_ring='canary' WHERE id=$1`, mac.device); err != nil {
			t.Fatal(err)
		}
	}
	// hold locks table in a transaction and returns its backend and its release.
	hold := func(table string) (int, func()) {
		t.Helper()
		tx, err := kit.h.MigrationPool().Begin(kit.ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		var pid int
		// #nosec G202 -- the tables are named below.
		if _, err := tx.Exec(kit.ctx, `LOCK TABLE `+table+` IN EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(kit.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return pid, func() { _ = tx.Rollback(kit.ctx) }
	}
	// blocked waits for a backend that pid blocks.
	blocked := func(what string, pid int) int {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			var waiter int
			if err := kit.h.AdminPool().QueryRow(kit.ctx, `SELECT COALESCE((SELECT pid FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) LIMIT 1),0)`, pid).Scan(&waiter); err != nil {
				t.Fatal(err)
			}
			if waiter != 0 {
				return waiter
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s never waited", what)
			}
		}
	}
	type submitted struct {
		request pkgcatalogue.SelfServiceRequest
		err     error
	}
	submit := func(mac offerMac) <-chan submitted {
		out := make(chan submitted, 1)
		go func() {
			request, err := kit.submit(mac, offer)
			out <- submitted{request, err}
		}()
		return out
	}
	bind := func(mac offerMac) <-chan *httptest.ResponseRecorder {
		out := make(chan *httptest.ResponseRecorder, 1)
		go func() { out <- kit.agentResolves(mac, mac.device) }()
		return out
	}

	// The agent's binding is recorded but not committed when the schedule adds the
	// Macs to the group and the Mac asks.
	holder, release := hold("api_agent_resource_effects")
	binding := bind(first)
	binder := blocked("the agent's binding", holder)
	schedule := groups.NewService(kit.pool, groups.Limits{PageItems: 100, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100})
	scheduled, cancel := context.WithTimeout(kit.ctx, time.Minute)
	defer cancel()
	if _, err := schedule.EvaluateScheduled(scheduled); err != nil {
		t.Fatal(err)
	}
	request := submit(first)
	blocked("the submission", binder)
	release()
	if w := <-binding; w.Code != 200 {
		t.Fatalf("the agent's binding: %d %s", w.Code, w.Body)
	}
	if got := <-request; got.err != nil || got.request.State != pkgcatalogue.RequestQueued || got.request.EnrolmentID != first.enrolment.String() {
		t.Fatalf("the submission that raced the agent's binding = %+v (%v), want queued on its enrolment", got.request, got.err)
	}

	// The other way round, the submission holds the target first.
	holder, release = hold("mdm_self_service_requests")
	request = submit(second)
	submitter := blocked("the submission", holder)
	binding = bind(second)
	blocked("the agent's binding", submitter)
	release()
	if got := <-request; got.err != nil || got.request.State != pkgcatalogue.RequestQueued || got.request.EnrolmentID != second.enrolment.String() {
		t.Fatalf("the submission under the Owner's binding = %+v (%v), want queued on its enrolment", got.request, got.err)
	}
	kit.accepted("the agent's binding after the submission", <-binding)
	for _, mac := range []offerMac{first, second} {
		if n := k1CatCount(t, kit.agentKit, `SELECT count(*) FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1`, mac.enrolment); n != 1 {
			t.Errorf("racing submission and rebind produced %d deliveries, want one", n)
		}
	}
}
