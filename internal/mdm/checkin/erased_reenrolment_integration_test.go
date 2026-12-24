package checkin

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

// erasedPhone is a supervised iPhone enrolled by automated enrolment, with
// declarative management on and effective declarative profiles. Its commands go
// through the production queue, observer and poll guards.
type erasedPhone struct {
	f          *policyFixture
	graph      *ownedCheckinGraph
	seeded     *ownedADEAssignment
	enrolment  uuid.UUID
	channel    string
	store      *profiles.PostgresStore
	worker     *layercompose.Worker
	engine     *declarative.PostgresEngine
	queue      *mdmcommand.PostgresQueue
	operator   uuid.UUID
	identities []string
	// installed holds what the phone reports in ProfileList: identifier to
	// payload UUID. An erase empties it.
	installed map[string]string
	// declared makes the phone report its installed profiles as delivered by
	// declarative management.
	declared bool
	// unsourced are profiles that InstallProfile delivered, so they have no
	// declarative source whatever declared says.
	unsourced map[string]bool
	// fetches makes the phone read the manifest at a DeclarativeManagement
	// command. It drops a profile that is no longer declared once the poll ends.
	fetches bool
	// refusesLists makes the phone answer ProfileList with an error.
	refusesLists bool
	// information is the phone's DeviceInformation answer; empty is an error.
	information []byte
	// zones holds each time zone the phone was sent. It refuses them all, as a
	// phone whose restriction forces automatic date and time does.
	zones   []string
	served  map[string]int
	service *profiles.Service
	owner   auth.Session
	cert    *x509.Certificate
}

const erasedPhoneOperatorActivation = "com.example.erased-keep-operator"

// profileOwners: the composer delivers an assignment it owns and the reconciler
// a direct one. A device holds one kind or the other.
var profileOwners = []string{"layer", "direct"}

func newErasedPhone(t *testing.T, owns string) *erasedPhone {
	t.Helper()
	return newADEPhone(t, owns, "")
}

// newADEPhone enrols the phone from the device assignment that replay holds, in
// Apple's response shape. An empty replay is an ordinary assignment.
func newADEPhone(t *testing.T, owns, replay string) *erasedPhone {
	t.Helper()
	graph := newOwnedCheckinGraph(t)
	graph.service.WithProfileHold(true)
	seeded := seedOwnedADEAssignmentWithReplay(t, graph, time.Now().Add(time.Hour), []string{"SERIAL"}, replay)
	seedOwnedIssuedBridge(t, graph, seeded, graph.f.cert)
	f := policyFixtureOn(t, graph)
	requireSignedStatus(f.ctx, t, graph.transport, adeAuthenticate(graph.f.channel), 200)
	requireSignedStatus(f.ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "enrolled"), false), 200)
	enrolment, ade := readADEBit(f.ctx, t, graph)
	if !ade {
		t.Fatal("ADE activation precondition: want ade=true")
	}
	phone := &erasedPhone{f: f, graph: graph, seeded: seeded, enrolment: enrolment, channel: graph.f.channel, installed: map[string]string{}, unsourced: map[string]bool{}, served: map[string]int{}, cert: graph.f.cert}
	service, store, _, worker, engine := checkoutDeclarativeServices(t, f, phone.channel)
	phone.store, phone.worker, phone.engine = store, worker, engine
	phone.exec(t, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='27.0' WHERE device_channel_id=$1`, phone.channel)
	phone.queue = mdmcommand.NewPostgresQueue(f.h.ApplicationPool(), phone.store.ObserveCommandResult).WithProfilePollGuard(func(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, id uuid.UUID, idle bool) error {
		if err := phone.store.GuardQueuedCommands(ctx, tx, scope, id, idle); err != nil {
			return err
		}
		return graph.service.ReleaseHeldDeviceConfigured(ctx, tx, scope, id, idle)
	})
	owner := reenrolmentOwner(t, f)
	phone.owner = owner
	phone.operator = enableDeclarativeWithOperatorActivation(t, f, owner, enrolment, erasedPhoneOperatorActivation)
	reportDeclarativeProfileCapabilities(t, f, phone.engine, enrolment, phone.channel, graph.f.cert)
	if owns == "direct" {
		// Without the layer adapter an upload makes a direct assignment.
		validator, err := profiles.NewValidator(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		if service, err = profiles.NewService(phone.store, validator); err != nil {
			t.Fatal(err)
		}
	}
	phone.service = service
	// A direct receipt covers the enrolment's whole direct set, so only the
	// newest one still authorises a delayed delivery.
	for index := range map[string]int{"layer": 4, "direct": 1}[owns] {
		identifier := fmt.Sprintf("com.example.erased.%d", index)
		raw := checkoutReplayProfile(t, identifier)
		if _, err := service.Upload(f.ctx, owner, enrolment.String(), raw, "erased-upload-"+identifier); err != nil {
			t.Fatal(err)
		}
		if owns == "layer" {
			settleLayerWorker(t, f, phone.worker, enrolment)
		}
		completeDeclarativeLayerProfile(t, f, phone.queue, phone.engine, enrolment, phone.channel, identifier, raw, graph.f.cert)
		phone.identities = append(phone.identities, identifier)
	}
	return phone
}

func (phone *erasedPhone) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := phone.f.h.MigrationPool().Exec(phone.f.ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (phone *erasedPhone) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := phone.f.h.MigrationPool().QueryRow(phone.f.ctx, sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// queueErase queues an EraseDevice and lets the phone acknowledge it.
func queueErase(t *testing.T, f *policyFixture, queue *mdmcommand.PostgresQueue, enrolment uuid.UUID) {
	t.Helper()
	command, commandUUID := uuid.New(), uuid.NewString()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "EraseDevice"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'EraseDevice',$3,now()+interval '1 day')`, []any{command, commandUUID, raw}},
		{`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,COALESCE((SELECT max(queue_position) FROM mdm_enrolment_queue WHERE enrolment_id=$2),0)+1,'queued')`, []any{uuid.New(), enrolment, command}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	empty := []byte(`<plist version="1.0"><dict/></plist>`)
	reply, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	for attempts := 0; err == nil && attempts < 32 && reply.Command != nil && reply.Command.UUID != commandUUID; attempts++ {
		reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Error", CommandUUID: reply.Command.UUID, Raw: empty})
	}
	if err != nil || reply.Command == nil || reply.Command.UUID != commandUUID {
		t.Fatalf("serve EraseDevice: %#v err=%v", reply, err)
	}
	if _, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: commandUUID, Raw: empty}); err != nil {
		t.Fatal(err)
	}
}

// reenrol sends the signed Authenticate and TokenUpdate of a new automated
// enrolment on the same record.
func (phone *erasedPhone) reenrol(t *testing.T, awaiting bool) (*protocol.Transport, *x509.Certificate) {
	t.Helper()
	transport, cert := issuedSignerTransport(t, phone.f.h, phone.graph.server)
	seedOwnedIssuedBridge(t, phone.graph, phone.seeded, cert)
	requireSignedStatus(phone.f.ctx, t, transport, map[string]any{"MessageType": "Authenticate", "UDID": phone.channel, "ProductName": "iPhone16,1", "OSVersion": "27.0"}, 200)
	requireSignedStatus(phone.f.ctx, t, transport, awaitingToken(t, raceToken(t, phone.channel, "erased"), awaiting), 200)
	if id, ade := readADEBit(phone.f.ctx, t, phone.graph); id != phone.enrolment || !ade {
		t.Fatalf("re-enrolment changed the record: same=%v ade=%v", id == phone.enrolment, ade)
	}
	phone.cert = cert
	return transport, cert
}

// background runs the composer and the profile reconciler as the daemon does.
func (phone *erasedPhone) background(t *testing.T) {
	t.Helper()
	if err := phone.worker.Tick(phone.f.ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 * len(phone.identities) {
		if err := phone.store.Reconcile(phone.f.ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// poll answers every queued command as the phone would, until the queue is
// empty. It installs and lists what it is sent.
func (phone *erasedPhone) poll(t *testing.T) {
	t.Helper()
	empty := []byte(`<plist version="1.0"><dict/></plist>`)
	var undeclared []string
	defer func() {
		for _, identifier := range undeclared {
			delete(phone.installed, identifier)
		}
	}()
	reply, err := phone.queue.ReportAndNext(phone.f.ctx, phone.enrolment, mdmcommand.Result{Status: "Idle"})
	for attempts := 0; err == nil && attempts < 64 && reply.Command != nil; attempts++ {
		result := mdmcommand.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID, Raw: empty}
		phone.served[reply.Command.RequestType]++
		switch reply.Command.RequestType {
		case "InstallProfile":
			var body struct {
				Command struct{ Payload []byte }
			}
			var profile struct{ PayloadIdentifier, PayloadUUID string }
			if err := plist.Unmarshal(reply.Body, &body); err != nil {
				t.Fatal(err)
			}
			if err := plist.Unmarshal(body.Command.Payload, &profile); err != nil {
				t.Fatal(err)
			}
			phone.installed[profile.PayloadIdentifier] = profile.PayloadUUID
			phone.unsourced[profile.PayloadIdentifier] = true
		case "ProfileList":
			if phone.refusesLists {
				result.Status = "Error"
				break
			}
			list := []any{}
			for identifier, payload := range phone.installed {
				item := map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": payload}
				if phone.declared && !phone.unsourced[identifier] {
					item["Source"] = "Declarative Device Management"
				}
				list = append(list, item)
			}
			if result.Raw, err = plist.Marshal(map[string]any{"ProfileList": list}); err != nil {
				t.Fatal(err)
			}
		case "DeclarativeManagement":
			if phone.fetches {
				undeclared = append(undeclared, phone.fetch(t)...)
			}
		case "DeviceConfigured":
		case "DeviceInformation":
			if len(phone.information) == 0 {
				result.Status = "Error"
				break
			}
			result.Raw = phone.information
		case "Settings":
			result.Raw = phone.refuseZone(t, reply.Body)
		default:
			result.Status = "Error"
		}
		reply, err = phone.queue.ReportAndNext(phone.f.ctx, phone.enrolment, result)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// refuseZone records the time zone it is sent and refuses it: the phone
// acknowledges the command and puts the error on the item.
func (phone *erasedPhone) refuseZone(t *testing.T, body []byte) []byte {
	t.Helper()
	var sent struct {
		Command struct {
			Settings []struct{ Item, TimeZone string }
		}
	}
	if err := plist.Unmarshal(body, &sent); err != nil || len(sent.Command.Settings) != 1 || sent.Command.Settings[0].Item != "TimeZone" {
		t.Fatalf("unexpected Settings command: %+v err=%v", sent, err)
	}
	phone.zones = append(phone.zones, sent.Command.Settings[0].TimeZone)
	raw, err := plist.Marshal(map[string]any{"Settings": []map[string]any{{"Item": "TimeZone", "Status": "Error", "ErrorChain": []map[string]any{{"ErrorCode": 28003, "ErrorDomain": "DMCSettingsErrorDomain"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// fetch reads the manifest as the phone and returns the profiles it holds from
// declarative management that are no longer declared.
func (phone *erasedPhone) fetch(t *testing.T) []string {
	t.Helper()
	served, err := phone.engine.Serve(phone.f.ctx, declarative.Request{EnrolmentID: phone.enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: phone.channel, DeviceChannelID: phone.channel, Type: "device"}, Endpoint: "declaration-items", SignerCertificateDER: phone.cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	var gone []string
	for _, identifier := range phone.identities {
		if phone.installed[identifier] != "" && !phone.unsourced[identifier] && !strings.Contains(string(served.Body), phone.configuration(t, identifier)+`"`) {
			gone = append(gone, identifier)
		}
	}
	return gone
}

// configuration is the declaration identifier that delivers a profile.
func (phone *erasedPhone) configuration(t *testing.T, identifier string) string {
	t.Helper()
	var assignment uuid.UUID
	if err := phone.f.h.MigrationPool().QueryRow(phone.f.ctx, `SELECT id FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier=$2`, phone.enrolment, identifier).Scan(&assignment); err != nil {
		t.Fatal(err)
	}
	return "com.brewmdm.profile." + assignment.String()
}

// applyDeclared makes the phone hold every profile from declarative management.
func (phone *erasedPhone) applyDeclared(t *testing.T) {
	t.Helper()
	rows, err := phone.f.h.MigrationPool().Query(phone.f.ctx, `SELECT DISTINCT ON (a.profile_identifier) a.profile_identifier,p.profile_uuid::text FROM mdm_profile_assignments a
JOIN mdm_profile_route_actions x ON x.assignment_id=a.id JOIN mdm_profiles p ON p.id=x.profile_id WHERE a.enrolment_id=$1`, phone.enrolment)
	if err != nil {
		t.Fatal(err)
	}
	var identifier, payload string
	if _, err := pgx.ForEachRow(rows, []any{&identifier, &payload}, func() error { phone.installed[identifier] = payload; return nil }); err != nil {
		t.Fatal(err)
	}
	phone.declared = true
}

// round runs the background work and one poll, with no wait between retries.
func (phone *erasedPhone) round(t *testing.T) {
	t.Helper()
	phone.background(t)
	phone.poll(t)
	phone.exec(t, `UPDATE mdm_profile_route_actions action SET retry_after=NULL FROM mdm_profile_assignments assignment WHERE assignment.id=action.assignment_id AND assignment.enrolment_id=$1`, phone.enrolment)
}

// remove takes every profile away from the phone as an administrator does.
func (phone *erasedPhone) remove(t *testing.T) {
	t.Helper()
	for _, identifier := range phone.identities {
		if _, err := phone.service.Remove(phone.f.ctx, phone.owner, phone.enrolment.String(), identifier, "erased-remove-"+identifier); err != nil {
			t.Fatal(err)
		}
	}
}

// requireRecovered checks the outcome the operator sees: every profile is back,
// declarative management restarted and nothing old is still withdrawing.
func (phone *erasedPhone) requireRecovered(t *testing.T) {
	t.Helper()
	for _, identifier := range phone.identities {
		if phone.installed[identifier] == "" {
			t.Errorf("profile %s was not delivered again", identifier)
		}
	}
	if n := phone.count(t, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1 AND transition_state='effective' AND effective_profile_id=desired_profile_id`, phone.enrolment); n != len(phone.identities) {
		t.Errorf("effective assignments=%d want %d: %s", n, len(phone.identities), phone.states(t))
	}
	if phone.served["DeclarativeManagement"] == 0 {
		t.Error("declarative management did not restart")
	}
	if phone.served["DeviceConfigured"] > 1 {
		t.Errorf("DeviceConfigured served %d times", phone.served["DeviceConfigured"])
	}
	if kept, _ := manifestHasIdentifier(t, phone.f, phone.enrolment, erasedPhoneOperatorActivation); !kept {
		t.Error("operator declaration left the manifest")
	}
}

func (phone *erasedPhone) states(t *testing.T) string {
	t.Helper()
	var states string
	if err := phone.f.h.MigrationPool().QueryRow(phone.f.ctx, `SELECT string_agg(owner||' '||transition_state||' '||desired_route||' '||route_reason,'; ' ORDER BY profile_identifier) FROM mdm_profile_assignments WHERE enrolment_id=$1`, phone.enrolment).Scan(&states); err != nil {
		t.Fatal(err)
	}
	return states
}

// #4535: an erased iPhone that enrols again by automated enrolment gets its
// profiles back, restarts declarative management and leaves Setup Assistant.
func TestErasedADEReenrolmentRedeliversProfiles(t *testing.T) {
	for _, owns := range profileOwners {
		t.Run(owns, func(t *testing.T) { checkErasedADEReenrolment(t, owns) })
	}
}

func checkErasedADEReenrolment(t *testing.T, owns string) {
	t.Helper()
	phone := newErasedPhone(t, owns)
	queueErase(t, phone.f, phone.queue, phone.enrolment)
	clear(phone.served)

	_, cert := phone.reenrol(t, true)
	if queued := deviceConfiguredQueue(phone.f.ctx, t, phone.graph); len(queued) != 0 {
		t.Errorf("released on effects from before the erase: %+v", queued)
	}
	for round := 0; round < 4 && phone.served["DeviceConfigured"] == 0; round++ {
		phone.background(t)
		phone.poll(t)
	}
	phone.requireRecovered(t)
	if phone.served["DeviceConfigured"] != 1 {
		t.Errorf("the phone is still held in Setup Assistant: served=%v states=%s", phone.served, phone.states(t))
	}
	// One list covers the installs queued with it, so the number does not follow
	// the number of profiles.
	if got := phone.served["ProfileList"]; got > 2 {
		t.Errorf("ProfileList served %d times for %d profiles, want at most 2", got, len(phone.identities))
	}
	if n := phone.count(t, `SELECT count(*) FROM mdm_profile_route_actions action JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id WHERE assignment.enrolment_id=$1 AND action.action LIKE 'withdrawal%'`, phone.enrolment); n != 0 {
		t.Errorf("withdrawal actions after an erase=%d", n)
	}
	if t.Failed() {
		return
	}
	// The phone fetches the declarations as its new identity, and its operator
	// declaration is among them.
	served, err := phone.engine.Serve(phone.f.ctx, declarative.Request{EnrolmentID: phone.enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: phone.channel, DeviceChannelID: phone.channel, Type: "device"}, Endpoint: "declaration-items", SignerCertificateDER: cert.Raw})
	if err != nil || !strings.Contains(string(served.Body), erasedPhoneOperatorActivation) {
		t.Fatalf("declaration items after the erase: %s err=%v", served.Body, err)
	}
	reportDeclarativeProfileCapabilities(t, phone.f, phone.engine, phone.enrolment, phone.channel, cert)
	phone.background(t)
	phone.background(t)
	if n := phone.count(t, `SELECT count(*) FROM mdm_profile_assignments a JOIN mdm_declaration_assignments d ON d.declaration_id=a.profile_declaration_id AND d.enrolment_id=a.enrolment_id WHERE a.enrolment_id=$1 AND a.desired_route='declarative'`, phone.enrolment); n != len(phone.identities) {
		t.Errorf("profiles declared again after the capability report=%d want %d: %s", n, len(phone.identities), phone.states(t))
	}
}

// A profile the phone refuses does not hold it: the refusal settles that
// profile, and a phone that never answers is released at the bound.
func TestErasedADEReenrolmentReleasesAtTheBound(t *testing.T) {
	phone := newErasedPhone(t, "layer")
	phone.reenrol(t, true)
	phone.background(t)
	pollHeldRelease(phone.f.ctx, t, phone.graph, phone.enrolment)
	requireDeviceConfigured(phone.f.ctx, t, phone.graph, 0, "profiles undelivered inside the bound")
	backdateHold(phone.f.ctx, t, phone.graph, phone.enrolment, mdmboundary.DeviceConfiguredHoldBound+time.Second)
	pollHeldRelease(phone.f.ctx, t, phone.graph, phone.enrolment)
	requireDeviceConfigured(phone.f.ctx, t, phone.graph, 1, "profiles undelivered past the bound")
}

// The phone re-enrolled before the server recognised an erase at check-in, so
// its assignments are withdrawing profiles that are gone. It recovers without
// an administrator, while it is still held and after the bound released it.
func TestStuckErasedDeviceRecoversByItself(t *testing.T) {
	for _, tc := range []struct {
		owns     string
		released bool
	}{{"layer", false}, {"layer", true}, {"direct", false}, {"direct", true}} {
		released := tc.released
		t.Run(fmt.Sprintf("%s released=%v", tc.owns, released), func(t *testing.T) {
			phone := newErasedPhone(t, tc.owns)
			// Without evidence of an erase the old checks run (AC5). That is the
			// state the earlier version left an erased phone in.
			transport, _ := phone.reenrol(t, false)
			phone.background(t)
			phone.poll(t)
			if n := phone.count(t, `SELECT count(*) FROM mdm_profile_route_actions action JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id AND assignment.generation=action.generation WHERE assignment.enrolment_id=$1 AND action.action='withdrawal_observation' AND action.state='refused' AND assignment.transition_state='declarative_withdrawal_observation_pending'`, phone.enrolment); n != len(phone.identities) {
				t.Fatalf("stuck assignments=%d want %d: %s", n, len(phone.identities), phone.states(t))
			}
			clear(phone.served)
			tx, err := phone.f.h.ApplicationPool().Begin(phone.f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(phone.f.ctx) }()
			if err := mdmboundary.RecordSetupAssistantState(phone.f.ctx, tx, phone.enrolment, true, time.Now()); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(phone.f.ctx); err != nil {
				t.Fatal(err)
			}
			if released {
				requireSignedStatus(phone.f.ctx, t, transport, awaitingToken(t, raceToken(t, phone.channel, "home"), false), 200)
			}
			for range 4 {
				phone.background(t)
				phone.poll(t)
			}
			phone.requireRecovered(t)
			if want := map[bool]int{false: 1, true: 0}[released]; phone.served["DeviceConfigured"] != want {
				t.Errorf("DeviceConfigured served %d times, want %d", phone.served["DeviceConfigured"], want)
			}
			var generations, before string
			const read = `SELECT string_agg(generation::text,',' ORDER BY id) FROM mdm_profile_assignments WHERE enrolment_id=$1`
			if err := phone.f.h.MigrationPool().QueryRow(phone.f.ctx, read, phone.enrolment).Scan(&before); err != nil {
				t.Fatal(err)
			}
			phone.background(t)
			if err := phone.f.h.MigrationPool().QueryRow(phone.f.ctx, read, phone.enrolment).Scan(&generations); err != nil || generations != before {
				t.Errorf("recovery ran twice: generations %s then %s err=%v", before, generations, err)
			}
		})
	}
}

// AC4 and AC5: without an erase the withdrawal checks stay, one ProfileList
// answers every waiting check, and a check that keeps failing stops.
func TestReenrolmentWithoutEraseBoundsWithdrawalObservations(t *testing.T) {
	phone := newErasedPhone(t, "layer")
	phone.reenrol(t, false)
	clear(phone.served)
	const rounds = 14
	for range rounds {
		phone.round(t)
	}
	if n := phone.count(t, `SELECT count(*) FROM mdm_profile_route_actions action JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id AND assignment.generation=action.generation WHERE assignment.enrolment_id=$1 AND action.action='withdrawal_observation' AND action.state='parked'`, phone.enrolment); n != len(phone.identities) {
		t.Errorf("parked withdrawal observations=%d want %d", n, len(phone.identities))
	}
	if got := phone.served["ProfileList"]; got == 0 || got > 11 {
		t.Errorf("ProfileList served %d times for %d profiles over %d rounds, want one shared list a try and at most 11", got, len(phone.identities), rounds)
	}
	if len(phone.installed) != 0 || phone.served["InstallProfile"] != 0 {
		t.Errorf("a re-enrolment without an erase installed over unproved profiles: %v", phone.served)
	}
}

// An administrator removed a profile that the phone does not list. The checks
// stop at their limit, but the profile must not stay declared: the phone could
// still apply it. The phone does so here, after more than ten answers.
func TestUnwantedProfileIsNotLeftDeclared(t *testing.T) {
	for _, owns := range profileOwners {
		t.Run(owns, func(t *testing.T) {
			phone := newErasedPhone(t, owns)
			phone.remove(t)
			clear(phone.served)
			const unlisted = 12
			for range unlisted {
				phone.round(t)
			}
			phone.requireUndeclared(t, unlisted)
			phone.applyDeclared(t)
			phone.fetches = true
			const listed = 4
			for range listed {
				phone.round(t)
			}
			if len(phone.installed) != 0 {
				t.Errorf("the phone kept removed profiles: %v", phone.installed)
			}
			if n := phone.count(t, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1 AND transition_state='absent' AND profile_declaration_id IS NULL`, phone.enrolment); n != len(phone.identities) {
				t.Errorf("finished removals=%d want %d: %s", n, len(phone.identities), phone.states(t))
			}
			if got := phone.served["ProfileList"]; got > unlisted+listed {
				t.Errorf("ProfileList served %d times for %d profiles over %d polls, want at most one a poll", got, len(phone.identities), unlisted+listed)
			}
		})
	}
	for name, answer := range map[string]func(*testing.T, *erasedPhone){
		"list refused": func(_ *testing.T, phone *erasedPhone) { phone.refusesLists = true },
		"listed without a source": func(t *testing.T, phone *erasedPhone) {
			phone.applyDeclared(t)
			phone.declared = false
		},
	} {
		t.Run(name, func(t *testing.T) {
			phone := newErasedPhone(t, "direct")
			phone.remove(t)
			answer(t, phone)
			const rounds = 12
			for range rounds {
				phone.round(t)
			}
			phone.requireUndeclared(t, rounds)
			if phone.served["RemoveProfile"] != 0 {
				t.Error("an unproved withdrawal removed a profile from the phone")
			}
		})
	}
}

// A phone that does not list a removed profile may have failed to install it,
// and it goes on applying the declaration and reporting it invalid. One absent
// answer is enough to stop declaring it.
func TestRemovedProfileThePhoneDoesNotListIsUndeclaredAtOnce(t *testing.T) {
	for _, owns := range profileOwners {
		t.Run(owns, func(t *testing.T) {
			phone := newErasedPhone(t, owns)
			phone.remove(t)
			clear(phone.served)
			phone.round(t)
			phone.requireUndeclared(t, 1)
			phone.fetches = true
			for range 3 {
				phone.round(t)
			}
			if n := phone.count(t, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1 AND transition_state='absent' AND profile_declaration_id IS NULL`, phone.enrolment); n != len(phone.identities) {
				t.Errorf("finished removals=%d want %d: %s", n, len(phone.identities), phone.states(t))
			}
			if phone.served["RemoveProfile"] != 0 {
				t.Error("an absent profile was sent RemoveProfile")
			}
		})
	}
}

func (phone *erasedPhone) requireUndeclared(t *testing.T, rounds int) {
	t.Helper()
	for _, identifier := range phone.identities {
		if declared, _ := manifestHasIdentifier(t, phone.f, phone.enrolment, phone.configuration(t, identifier)); declared {
			t.Errorf("removed profile %s is still declared after %d checks", identifier, rounds)
		}
	}
	if kept, _ := manifestHasIdentifier(t, phone.f, phone.enrolment, erasedPhoneOperatorActivation); !kept {
		t.Error("operator declaration left the manifest")
	}
}

// A re-enrolment without an erase clears the command that a withdrawal waits
// for, and the answers it has. Authenticate must accept that, and the withdrawal
// must still finish, whatever stage it had reached.
func TestReenrolmentResumesWithdrawals(t *testing.T) {
	for _, owns := range profileOwners {
		for _, stage := range []string{"withdrawal_observation", "withdrawal_sync", "withdrawal_probe"} {
			t.Run(owns+" "+stage, func(t *testing.T) {
				phone := newErasedPhone(t, owns)
				phone.applyDeclared(t)
				phone.reenrol(t, false)
				phone.background(t)
				phone.fetches = stage == "withdrawal_probe"
				// Each withdrawal changes the manifest, so the earlier ones synchronise
				// once more. The phone has not acted on the manifest yet.
				for range map[string]int{"withdrawal_sync": 1, "withdrawal_probe": 3}[stage] {
					phone.round(t)
					phone.applyDeclared(t)
				}
				if n := phone.count(t, `SELECT count(*) FROM mdm_profile_route_actions action JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id AND assignment.generation=action.generation WHERE assignment.enrolment_id=$1 AND action.action=$2 AND action.state<>'acknowledged'`, phone.enrolment, stage); n != len(phone.identities) {
					t.Fatalf("withdrawals at %s=%d want %d: %s", stage, n, len(phone.identities), phone.states(t))
				}
				phone.reenrol(t, false)
				if n := phone.count(t, `SELECT count(*) FROM mdm_profile_route_actions action JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id WHERE assignment.enrolment_id=$1 AND (action.pre_observation_result_id IS NOT NULL OR action.probe_result_id IS NOT NULL)`, phone.enrolment); n != 0 {
					t.Fatalf("withdrawal links kept to cleared answers=%d", n)
				}
				if stage == "withdrawal_probe" {
					// It read the manifest before it enrolled again and acts on it now.
					clear(phone.installed)
				}
				phone.fetches = true
				clear(phone.served)
				const rounds = 6
				for range rounds {
					phone.round(t)
				}
				if n := phone.count(t, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1 AND transition_state='effective' AND effective_profile_id=desired_profile_id AND effective_route='imperative'`, phone.enrolment); n != len(phone.identities) || len(phone.installed) != n {
					t.Errorf("withdrawals finished after the second re-enrolment=%d want %d: %s", n, len(phone.identities), phone.states(t))
				}
				if got := phone.served["ProfileList"]; got > 2*rounds {
					t.Errorf("ProfileList served %d times for %d profiles over %d polls", got, len(phone.identities), rounds)
				}
			})
		}
	}
}

// A managed migration waits in Setup Assistant too, but the phone keeps its
// data, so its profiles are still there and are not delivered again unproved.
func TestManagedMigrationIsNotAnErase(t *testing.T) {
	for _, owns := range profileOwners {
		t.Run(owns, func(t *testing.T) {
			phone := newADEPhone(t, owns, migrationPhoneReplay)
			phone.applyDeclared(t)
			phone.reenrol(t, true)
			if n := phone.count(t, `SELECT count(*) FROM mdm_ade_managed_migrations migration JOIN mdm_setup_assistant_states setup ON setup.enrolment_id=migration.enrolment_id AND setup.hold_authentication_generation=migration.authentication_generation AND setup.hold_started_at IS NOT NULL WHERE migration.enrolment_id=$1`, phone.enrolment); n != 1 {
				t.Fatalf("held managed migrations=%d want 1", n)
			}
			phone.background(t)
			if n := phone.count(t, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1 AND transition_state<>'absent' AND effective_profile_id=desired_profile_id AND effective_route='declarative' AND profile_declaration_id IS NOT NULL`, phone.enrolment); n != len(phone.identities) {
				t.Errorf("a managed migration lost its installed profiles: kept=%d want %d: %s", n, len(phone.identities), phone.states(t))
			}
			clear(phone.served)
			phone.poll(t)
			if phone.served["InstallProfile"] != 0 {
				t.Errorf("a managed migration installed over unproved profiles: %v", phone.served)
			}
		})
	}
}

// The server ordered the erase and the device acknowledged it, so its next
// Authenticate proves the erase without Setup Assistant or automated enrolment.
func TestAcknowledgedEraseForgetsEffectsAtAuthenticate(t *testing.T) {
	for name, erased := range map[string]bool{"erased": true, "not erased": false} {
		t.Run(name, func(t *testing.T) {
			f := newPolicyFixture(t)
			const channel, identifier = "fixture-acknowledged-erase", "com.example.acknowledged-erase"
			_, cert, enrolment := f.device(t, channel)
			service, store, _, worker, engine := checkoutDeclarativeServices(t, f, channel)
			owner := reenrolmentOwner(t, f)
			enableDeclarativeWithOperatorActivation(t, f, owner, enrolment, erasedPhoneOperatorActivation)
			reportDeclarativeProfileCapabilities(t, f, engine, enrolment, channel, cert)
			raw := checkoutReplayProfile(t, identifier)
			if _, err := service.Upload(f.ctx, owner, enrolment.String(), raw, "acknowledged-erase"); err != nil {
				t.Fatal(err)
			}
			settleLayerWorker(t, f, worker, enrolment)
			queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
			assignment, _, _ := completeDeclarativeLayerProfile(t, f, queue, engine, enrolment, channel, identifier, raw, cert)
			if erased {
				queueErase(t, f, queue, enrolment)
			}
			successor, _ := issuedSuccessorTransport(t, f.h, f.server, cert)
			requireSignedStatus(f.ctx, t, successor, raceAuthenticate(channel), 200)
			var gone bool
			if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT transition_state='absent' AND effective_profile_id IS NULL AND effective_route IS NULL AND profile_declaration_id IS NULL FROM mdm_profile_assignments WHERE id=$1`, assignment).Scan(&gone); err != nil || gone != erased {
				t.Fatalf("effect forgotten=%v want %v err=%v", gone, erased, err)
			}
			if inManifest, _ := manifestHasIdentifier(t, f, enrolment, "com.brewmdm.profile."+assignment.String()); inManifest == erased {
				t.Fatalf("old configuration in the manifest=%v", inManifest)
			}
			requireSignedStatus(f.ctx, t, successor, raceToken(t, channel, "successor"), 200)
			var syncs int
			if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='DeclarativeManagement'`, enrolment).Scan(&syncs); err != nil || (syncs == 1) != erased {
				t.Fatalf("DeclarativeManagement queued=%d erased=%v err=%v", syncs, erased, err)
			}
		})
	}
}
