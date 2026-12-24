package pkgcatalogue_test

import (
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
	"github.com/micromdm/plist"
)

// The setup progress read (#1592) is proved here, beside the catalogue and
// queue fixtures its software evidence comes from.
type setupFixture struct {
	deliveryFixture
	setup *setupprogress.Service
}

func newSetupFixture(t *testing.T) setupFixture {
	t.Helper()
	f := setupFixture{deliveryFixture: newDeliveryFixture(t)}
	setup, err := setupprogress.NewService(f.h.ApplicationPool(), f.service)
	if err != nil {
		t.Fatal(err)
	}
	f.setup = setup
	return f
}

func (f setupFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// read lists the four tasks, always in the same order.
func (f setupFixture) read(t *testing.T, e uuid.UUID) (setupprogress.Progress, map[string]setupprogress.Task) {
	t.Helper()
	progress, err := f.setup.ForEnrolment(f.ctx, f.auditor, e.String())
	if err != nil {
		t.Fatal(err)
	}
	names, tasks := []string{}, map[string]setupprogress.Task{}
	for _, task := range progress.Tasks {
		names = append(names, task.Task)
		tasks[task.Task] = task
	}
	if !reflect.DeepEqual(names, setupprogress.TaskNames()) {
		t.Fatalf("tasks = %v, want %v", names, setupprogress.TaskNames())
	}
	return progress, tasks
}

func (f setupFixture) want(t *testing.T, when string, e uuid.UUID, task, state, reason, next string) setupprogress.Task {
	t.Helper()
	_, tasks := f.read(t, e)
	got := tasks[task]
	if got.State != state || got.Reason != reason || got.NextStep != next {
		t.Fatalf("%s: %s = %s %s next %s, want %s %s next %s", when, task, got.State, got.Reason, got.NextStep, state, reason, next)
	}
	return got
}

// refuse reports an Error answer to the next command the Mac is sent.
func (f setupFixture) refuse(t *testing.T, e uuid.UUID) {
	t.Helper()
	commandUUID, _ := f.next(t, e)
	var channel string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": "Error", "UDID": channel})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Error", CommandUUID: commandUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}

// profile queues one InstallProfile command and returns its queue entry.
func (f setupFixture) profile(t *testing.T, e uuid.UUID) (uuid.UUID, uuid.UUID) {
	t.Helper()
	commandID, queueID := uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile','\x01',clock_timestamp()+interval '1 day')`, commandID, uuid.NewString())
	f.exec(t, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,(SELECT COALESCE(max(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'queued')`, queueID, e, commandID)
	return commandID, queueID
}

func (f setupFixture) profileAnswered(t *testing.T, e uuid.UUID, state, status string) {
	t.Helper()
	commandID, queueID := f.profile(t, e)
	f.exec(t, `UPDATE mdm_enrolment_queue SET state=$2,updated_at=clock_timestamp() WHERE id=$1`, queueID, state)
	f.exec(t, `INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,$4,'\x01')`, queueID, e, commandID, status)
}

// AC1, AC2 and AC5: a Mac managed through MDM only lists its four tasks without
// waiting for an agent, its enrolment completes nothing else, and its required
// software stays pending while queued and acknowledged until inventory reports
// the expected version.
func TestSetupProgressOfAMacManagedThroughMDMOnly(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e := f.mac(t, 8191)
	// Authenticate starts the generation; the first TokenUpdate records the
	// issued rights later. Keep the two clocks distinct without sleeping.
	progress, _ := f.read(t, e)
	if progress.GenerationStartedAt == nil {
		t.Fatal("the generation has no start time")
	}
	activatedAt := progress.GenerationStartedAt.Add(time.Microsecond)
	f.exec(t, `UPDATE mdm_issued_access_rights SET issued_at=$2 WHERE enrolment_id=$1`, e, activatedAt)
	enrolled := f.want(t, "after enrolment", e, setupprogress.TaskEnrolment, setupprogress.StateDone, setupprogress.ReasonEnrolled, setupprogress.NextNone)
	if enrolled.EvidencedAt == nil || !enrolled.EvidencedAt.Equal(activatedAt) {
		t.Fatalf("enrolment completion evidence = %v, want first TokenUpdate at %v", enrolled.EvidencedAt, activatedAt)
	}
	f.want(t, "with no agent", e, setupprogress.TaskAgent, setupprogress.StateNotRequired, setupprogress.ReasonAgentNotRequired, setupprogress.NextNone)
	f.want(t, "with nothing assigned", e, setupprogress.TaskPolicy, setupprogress.StateNotRequired, setupprogress.ReasonPolicyNotAssigned, setupprogress.NextNone)
	f.want(t, "with nothing assigned", e, setupprogress.TaskSoftware, setupprogress.StateNotRequired, setupprogress.ReasonSoftwareNotAssigned, setupprogress.NextNone)

	assign(t, f.deliveryFixture, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.want(t, "enrolled and assigned", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareInventory, setupprogress.NextRequestInventory)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	f.want(t, "proved missing", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareNotQueued, setupprogress.NextReviewCatalogue)
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("reconcile queued %d", result.Queued)
	}
	f.want(t, "queued", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareWaiting, setupprogress.NextWait)
	installUUID, _ := f.next(t, e)
	f.want(t, "sent", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareWaiting, setupprogress.NextWait)
	f.answer(t, e, installUUID, nil)
	acknowledged := f.want(t, "acknowledged", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareAcknowledged, setupprogress.NextWait)
	if software := acknowledged.Software; software == nil || software.Required != 1 || software.Observed != 0 || software.ObservedVersion != nil || software.ExpectedVersion == nil || *software.ExpectedVersion != "1.2.3" {
		t.Fatalf("acknowledged software = %+v", software)
	}
	verifyUUID, _ := f.next(t, e)
	f.answer(t, e, verifyUUID, apps(tool("1.2.3")))
	observed := f.want(t, "observed", e, setupprogress.TaskSoftware, setupprogress.StateDone, setupprogress.ReasonSoftwareObserved, setupprogress.NextNone)
	if software := observed.Software; observed.EvidencedAt == nil || observed.Source == nil || *observed.Source != setupprogress.SourceCatalogue || software == nil ||
		software.Name != toolItem.DisplayName || software.Observed != 1 || software.ObservedVersion == nil || *software.ObservedVersion != "1.2.3" {
		t.Fatalf("observed software = %+v %+v", observed, software)
	}
	// The observation outlives the inventory freshness window.
	f.exec(t, `UPDATE mdm_command_results SET received_at=received_at-interval '3 days' WHERE enrolment_id=$1`, e)
	f.exec(t, `UPDATE mdm_enrolment_queue SET updated_at=updated_at-interval '3 days' WHERE enrolment_id=$1`, e)
	f.exec(t, `UPDATE mdm_enterprise_application_deliveries SET verified_at=verified_at-interval '3 days' WHERE enrolment_id=$1`, e)
	f.want(t, "days later", e, setupprogress.TaskSoftware, setupprogress.StateDone, setupprogress.ReasonSoftwareObserved, setupprogress.NextNone)
}

// AC1 and AC3: the first policy acknowledgement of a Mac without an agent is
// the first profile it acknowledges; before that a profile it has not answered,
// one that expired and one it refused each read as themselves.
func TestSetupProgressSeparatesPolicyExpiryAndRefusal(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e := f.mac(t, 8191)
	commandID, _ := f.profile(t, e)
	f.want(t, "queued", e, setupprogress.TaskPolicy, setupprogress.StateWaiting, setupprogress.ReasonPolicyWaiting, setupprogress.NextWait)
	f.exec(t, `UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, commandID)
	f.want(t, "overdue", e, setupprogress.TaskPolicy, setupprogress.StateExpired, setupprogress.ReasonPolicyExpired, setupprogress.NextReviewConfiguration)
	if _, err := f.queue.ParkExpired(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.want(t, "parked as expired", e, setupprogress.TaskPolicy, setupprogress.StateExpired, setupprogress.ReasonPolicyExpired, setupprogress.NextReviewConfiguration)
	f.profileAnswered(t, e, "failed", "Error")
	f.want(t, "refused", e, setupprogress.TaskPolicy, setupprogress.StateFailed, setupprogress.ReasonPolicyRefused, setupprogress.NextReviewConfiguration)
	f.profileAnswered(t, e, "acknowledged", "Acknowledged")
	done := f.want(t, "acknowledged", e, setupprogress.TaskPolicy, setupprogress.StateDone, setupprogress.ReasonPolicyAcknowledged, setupprogress.NextNone)
	if done.EvidencedAt == nil || done.Source == nil || *done.Source != setupprogress.SourceManagement {
		t.Fatalf("acknowledged policy = %+v", done)
	}
	f.profileAnswered(t, e, "failed", "Error")
	f.want(t, "a later refusal", e, setupprogress.TaskPolicy, setupprogress.StateDone, setupprogress.ReasonPolicyAcknowledged, setupprogress.NextNone)
}

// AC3: a Mac the server has not heard from reads no-contact with the time of
// its last contact, and a refused install reads failed, each with its own step.
func TestSetupProgressSeparatesSilenceFromFailure(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e := f.mac(t, 8191)
	assign(t, f.deliveryFixture, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	f.reconcile(t)
	// Inventory answers record a command-channel connect separately from
	// check-in. Age both because setup progress reads the later timestamp.
	ageContact := func() {
		f.exec(t, `WITH aged AS (
 UPDATE mdm_enrolments SET last_seen_at=clock_timestamp()-interval '2 days' WHERE id=$1
 RETURNING id, last_seen_at
 )
 UPDATE mdm_enrolment_connects AS conn SET last_connect_at=aged.last_seen_at
 FROM aged WHERE conn.enrolment_id=aged.id`, e)
	}
	ageContact()
	f.want(t, "queued a moment ago", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareWaiting, setupprogress.NextWait)
	f.exec(t, `UPDATE mdm_enterprise_application_deliveries SET requested_at=clock_timestamp()-interval '2 hours' WHERE enrolment_id=$1`, e)
	silent := f.want(t, "queued two hours ago", e, setupprogress.TaskSoftware, setupprogress.StateNoContact, setupprogress.ReasonMacNotInContact, setupprogress.NextCheckConnection)
	progress, _ := f.read(t, e)
	if silent.EvidencedAt == nil || !silent.EvidencedAt.Equal(progress.LastContactAt) {
		t.Fatalf("no-contact evidence %v, want the last contact %v", silent.EvidencedAt, progress.LastContactAt)
	}
	f.exec(t, `UPDATE mdm_enrolments SET last_seen_at=clock_timestamp() WHERE id=$1`, e)
	f.want(t, "in contact again", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareWaiting, setupprogress.NextWait)
	f.refuse(t, e)
	ageContact()
	failed := f.want(t, "refused", e, setupprogress.TaskSoftware, setupprogress.StateFailed, setupprogress.ReasonSoftwareRefused, setupprogress.NextReviewCatalogue)
	if failed.EvidencedAt == nil {
		t.Fatal("a refusal has no evidence time")
	}
}

func TestSetupProgressRetainsObservationAfterRefusedCatalogueAttempt(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e := f.mac(t, 8191)
	assign(t, f.deliveryFixture, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("install not queued: %+v", result)
	}
	f.refuse(t, e)
	f.want(t, "no matching observation yet", e, setupprogress.TaskSoftware, setupprogress.StateFailed, setupprogress.ReasonSoftwareRefused, setupprogress.NextReviewCatalogue)
	if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 1 {
		t.Fatalf("reconcile after refusal = %+v; want only an inventory request", result)
	}
	f.answerInventory(t, e, apps(tool("1.2.3")))
	f.want(t, "fresh observation after refusal", e, setupprogress.TaskSoftware, setupprogress.StateDone, setupprogress.ReasonSoftwareObserved, setupprogress.NextNone)

	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// Age the observation and the attempt's clocks together, preserving their order.
	age := (limits.InventoryFreshness + time.Hour).Seconds()
	f.exec(t, `UPDATE mdm_command_results SET received_at=received_at-make_interval(secs=>$2) WHERE enrolment_id=$1`, e, age)
	f.exec(t, `UPDATE mdm_enrolment_queue SET updated_at=updated_at-make_interval(secs=>$2) WHERE enrolment_id=$1`, e, age)
	f.exec(t, `UPDATE mdm_enterprise_application_deliveries SET requested_at=requested_at-make_interval(secs=>$2) WHERE enrolment_id=$1`, e, age)
	if got := f.target(t, e); got.State != pkgcatalogue.StateNotVerified || got.LatestAttempt == nil || got.LatestAttempt.Outcome != "refused" {
		t.Fatalf("aged assignment status = %+v; want not-verified after refusal", got)
	}
	retained := f.want(t, "aged observation after refusal", e, setupprogress.TaskSoftware, setupprogress.StateDone, setupprogress.ReasonSoftwareObserved, setupprogress.NextNone)
	if retained.EvidencedAt == nil || retained.Software == nil || retained.Software.Observed != 1 || retained.Software.ObservedVersion == nil || *retained.Software.ObservedVersion != "1.2.3" {
		t.Fatalf("retained observation = %+v", retained)
	}

	// Move only the inventory answers to before the attempt, keeping the same
	// matching version as the latest answer. It must not establish success.
	f.exec(t, `UPDATE mdm_command_results AS r SET received_at=r.received_at-make_interval(secs=>$2)
 FROM mdm_commands AS c WHERE r.enrolment_id=$1 AND r.command_id=c.id AND c.request_type='InstalledApplicationList'`, e, age)
	before := f.want(t, "aged observation before refusal", e, setupprogress.TaskSoftware, setupprogress.StateFailed, setupprogress.ReasonSoftwareRefused, setupprogress.NextReviewCatalogue)
	if before.Software == nil || before.Software.Observed != 0 || before.Software.ObservedVersion == nil || *before.Software.ObservedVersion != "1.2.3" {
		t.Fatalf("pre-attempt observation = %+v", before)
	}
}

// With nothing assigned from the catalogue, a one-off signed package is the
// required item, and its trouble points at that delivery.
func TestSetupProgressReportsAOneOffPackage(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e := f.mac(t, 8191)
	oneOff, err := appinstall.NewService(f.h.ApplicationPool(), "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oneOff.Create(f.ctx, f.owner, appinstall.Input{
		EnrolmentID: e.String(), BundleIdentifier: "com.example.oneoff", ExpectedVersion: "4.0",
		Package: appinstall.Package{URL: packageOrigin + "/oneoff.pkg", SHA256: sha256.Sum256([]byte("one-off")), Size: 10},
	}); err != nil {
		t.Fatal(err)
	}
	waiting := f.want(t, "queued", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareWaiting, setupprogress.NextWait)
	if waiting.Source == nil || *waiting.Source != setupprogress.SourceDelivery || waiting.Software == nil || waiting.Software.BundleIdentifier != "com.example.oneoff" || *waiting.Software.ExpectedVersion != "4.0" {
		t.Fatalf("one-off software = %+v %+v", waiting, waiting.Software)
	}
	f.refuse(t, e)
	f.want(t, "refused", e, setupprogress.TaskSoftware, setupprogress.StateFailed, setupprogress.ReasonSoftwareRefused, setupprogress.NextReviewDelivery)
}

func TestSetupProgressShowsVerificationExpiryBeforeSweepAndReopensOnRetry(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e := f.mac(t, 8191)
	oneOff, err := appinstall.NewService(f.h.ApplicationPool(), "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	input := appinstall.Input{
		EnrolmentID: e.String(), BundleIdentifier: "com.example.tool", ExpectedVersion: "1.2.3",
		Package: appinstall.Package{URL: packageOrigin + "/oneoff.pkg", SHA256: sha256.Sum256([]byte("one-off")), Size: 10},
	}
	first, err := oneOff.Create(f.ctx, f.owner, input)
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, e, first.CommandUUID, nil)
	f.want(t, "acknowledged", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareAcknowledged, setupprogress.NextWait)

	// Move only the deadline across the clock, keeping the Mac in contact and
	// leaving the background sweep unrun. An acknowledgement is not inventory.
	var deadline time.Time
	if err := f.h.MigrationPool().QueryRow(f.ctx, `UPDATE mdm_enterprise_application_deliveries
 SET verification_deadline=clock_timestamp()-interval '1 second' WHERE id=$1 RETURNING verification_deadline`, first.ID).Scan(&deadline); err != nil {
		t.Fatal(err)
	}
	expired := func(when string) {
		t.Helper()
		got := f.want(t, when, e, setupprogress.TaskSoftware, setupprogress.StateExpired, setupprogress.ReasonSoftwareNotObserved, setupprogress.NextReviewDelivery)
		if got.EvidencedAt == nil || !got.EvidencedAt.Equal(deadline) {
			t.Fatalf("%s: expiry evidence = %v, want deadline %v", when, got.EvidencedAt, deadline)
		}
	}
	expired("deadline passed before the sweep")
	if count, err := appinstall.SweepVerificationDeadlines(f.ctx, f.h.ApplicationPool()); err != nil || count == 0 {
		t.Fatalf("sweep closed %d deliveries: %v", count, err)
	}
	expired("view reopened after the sweep")

	before, _ := f.read(t, e)
	if _, err := oneOff.Create(f.ctx, f.owner, input); err != nil {
		t.Fatal(err)
	}
	f.want(t, "view reopened after retry", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareWaiting, setupprogress.NextWait)
	after, _ := f.read(t, e)
	if before.Generation == nil || after.Generation == nil || *before.Generation != *after.Generation {
		t.Fatalf("retry changed generation from %v to %v", before.Generation, after.Generation)
	}
}

// AC4: reopening the view reads the same progress, and a wiped Mac that
// authenticates again starts a new generation in which nothing from before the
// wipe is done.
func TestSetupProgressStartsAgainAfterAWipe(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e := f.mac(t, 8191)
	assign(t, f.deliveryFixture, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps(tool("1.2.3")))
	f.profileAnswered(t, e, "acknowledged", "Acknowledged")
	f.want(t, "before the wipe", e, setupprogress.TaskSoftware, setupprogress.StateDone, setupprogress.ReasonSoftwareObserved, setupprogress.NextNone)
	f.want(t, "before the wipe", e, setupprogress.TaskPolicy, setupprogress.StateDone, setupprogress.ReasonPolicyAcknowledged, setupprogress.NextNone)
	before, _ := f.read(t, e)
	reopened, _ := f.read(t, e)
	reopened.ReadAt = before.ReadAt
	if !reflect.DeepEqual(before, reopened) {
		t.Fatalf("reopened progress differs: %+v then %+v", before, reopened)
	}

	// What an Authenticate does to the device channel.
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e)
	f.exec(t, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,last_seen_at=clock_timestamp() WHERE id=$1`, e)
	f.exec(t, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, e)
	f.exec(t, `DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`, e)
	certificate := sha256.Sum256([]byte("after the wipe"))
	f.exec(t, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) SELECT device_channel_id,$2::bytea FROM mdm_enrolments WHERE id=$1`, e, certificate[:])
	after, tasks := f.read(t, e)
	if after.EnrolmentID != before.EnrolmentID || before.Generation == nil || after.Generation == nil || *after.Generation == *before.Generation ||
		before.GenerationStartedAt == nil || after.GenerationStartedAt == nil || !after.GenerationStartedAt.After(*before.GenerationStartedAt) {
		t.Fatalf("after the wipe = %+v, want a new generation of the same enrolment", after)
	}
	for name, task := range tasks {
		if task.State == setupprogress.StateDone || task.State == setupprogress.StateFailed {
			t.Errorf("%s is %s %s before the Mac enrolled again", name, task.State, task.Reason)
		}
	}
	f.want(t, "authenticated", e, setupprogress.TaskEnrolment, setupprogress.StateWaiting, setupprogress.ReasonAwaitingActivation, setupprogress.NextWait)
	f.want(t, "authenticated", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonWaitingForEnrolment, setupprogress.NextWait)
	f.exec(t, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='topic',push_magic='magic',token_hex='bb' WHERE id=$1`, e)
	f.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e)
	f.want(t, "enrolled again", e, setupprogress.TaskEnrolment, setupprogress.StateDone, setupprogress.ReasonEnrolled, setupprogress.NextNone)
	f.want(t, "enrolled again", e, setupprogress.TaskPolicy, setupprogress.StateNotRequired, setupprogress.ReasonPolicyNotAssigned, setupprogress.NextNone)
	f.want(t, "enrolled again", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareInventory, setupprogress.NextRequestInventory)
}

// Endpoint liveness and a later match do not bind agent contact to the MDM
// generation. An ordinary assignment can still be confirmed by inventory.
func TestSetupProgressOfAMacThatNeedsTheAgent(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e, endpoint := f.mac(t, 8191), uuid.New()
	f.exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,last_seen_at,platform,homebrew_prefix) VALUES($1,'setup endpoint','test','active',$2,statement_timestamp(),statement_timestamp(),'macos','/opt/homebrew')`, endpoint, f.owner.UserID)
	evidence := `{"basis":"complete-current-tuple","tuple":"complete"}`
	digest := sha256.Sum256([]byte(evidence))
	f.exec(t, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 SELECT gen_random_uuid(),device_channel_id,$2::uuid,'high','high',$3::jsonb,$4::bytea,clock_timestamp() FROM mdm_enrolments WHERE id=$1`, e, endpoint, evidence, digest[:])
	wantUnknown := func(when, task, reason, next string) {
		t.Helper()
		got := f.want(t, when, e, task, setupprogress.StateUnknown, reason, next)
		if got.EvidencedAt != nil || got.Source != nil {
			t.Fatalf("%s: unproven %s has evidence: %+v", when, task, got)
		}
	}

	f.want(t, "suggested link", e, setupprogress.TaskAgent, setupprogress.StateNotRequired, setupprogress.ReasonAgentNotRequired, setupprogress.NextNone)
	f.exec(t, `UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified' WHERE agent_device_id=$1`, endpoint)
	wantUnknown("confirmed link without authoritative endpoint activity", setupprogress.TaskAgent, setupprogress.ReasonAgentGenerationUnproven, setupprogress.NextCheckAgent)

	// Seed endpoint liveness only, not a generation-bound contact witness.
	var activityAt time.Time
	if err := f.h.MigrationPool().QueryRow(f.ctx, `UPDATE managed_endpoints
 SET last_seen_at=statement_timestamp(), first_authoritative_activity_at=statement_timestamp()
 WHERE id=$1 RETURNING first_authoritative_activity_at`, endpoint).Scan(&activityAt); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE mdm_agent_device_correlations SET evaluated_at=$2::timestamptz-interval '1 microsecond' WHERE agent_device_id=$1`, endpoint, activityAt)
	wantUnknown("only an older match", setupprogress.TaskAgent, setupprogress.ReasonAgentGenerationUnproven, setupprogress.NextCheckAgent)
	f.exec(t, `UPDATE mdm_agent_device_correlations SET evaluated_at=$2 WHERE agent_device_id=$1`, endpoint, activityAt.Add(time.Microsecond))
	wantUnknown("match evaluated after endpoint activity", setupprogress.TaskAgent, setupprogress.ReasonAgentGenerationUnproven, setupprogress.NextCheckAgent)

	f.profileAnswered(t, e, "acknowledged", "Acknowledged")
	wantUnknown("only an MDM profile acknowledgement", setupprogress.TaskPolicy, setupprogress.ReasonPolicyGenerationUnproven, setupprogress.NextReviewPolicy)
	// Even a claimed event time inside this generation is agent-supplied.
	f.exec(t, `INSERT INTO policy_application_acknowledgements(acknowledgement_id,endpoint_id,effective_revision,outcome,reason,occurred_at_wire,occurred_at,received_at)
 VALUES(gen_random_uuid(),$1,1,'applied',NULL,$2,$3,clock_timestamp())`, endpoint, activityAt.Format(time.RFC3339Nano), activityAt)
	wantUnknown("policy without generation evidence", setupprogress.TaskPolicy, setupprogress.ReasonPolicyGenerationUnproven, setupprogress.NextReviewPolicy)

	assign(t, f.deliveryFixture, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.want(t, "assigned without observation", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareInventory, setupprogress.NextRequestInventory)
	f.reconcile(t)
	f.answerInventory(t, e, apps(tool("1.2.3")))
	observed := f.want(t, "expected inventory on this enrolment", e, setupprogress.TaskSoftware, setupprogress.StateDone, setupprogress.ReasonSoftwareObserved, setupprogress.NextNone)
	if observed.EvidencedAt == nil || observed.Source == nil || *observed.Source != setupprogress.SourceCatalogue || observed.Software == nil ||
		observed.Software.Required != 1 || observed.Software.Observed != 1 || observed.Software.BundleIdentifier != "com.example.tool" ||
		observed.Software.ExpectedVersion == nil || *observed.Software.ExpectedVersion != "1.2.3" ||
		observed.Software.ObservedVersion == nil || *observed.Software.ObservedVersion != "1.2.3" {
		t.Fatalf("observed software = %+v %+v", observed, observed.Software)
	}
	byEnrolment, _ := f.read(t, e)
	byDevice, err := f.setup.ForDevice(f.ctx, f.auditor, endpoint.String())
	if err != nil {
		t.Fatal(err)
	}
	byDevice.ReadAt = byEnrolment.ReadAt
	if !byEnrolment.AgentRequired || byEnrolment.AgentLastContactAt != nil || !reflect.DeepEqual(byEnrolment, byDevice) {
		t.Fatalf("by enrolment %+v, by device %+v", byEnrolment, byDevice)
	}

	certificate := sha256.Sum256([]byte("a later authentication"))
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e)
	f.exec(t, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, e)
	f.exec(t, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) SELECT device_channel_id,$2::bytea FROM mdm_enrolments WHERE id=$1`, e, certificate[:])
	// Refreshed endpoint liveness and a re-evaluated match still do not prove contact.
	f.exec(t, `UPDATE managed_endpoints SET last_seen_at=clock_timestamp() WHERE id=$1`, endpoint)
	f.exec(t, `UPDATE mdm_agent_device_correlations SET evaluated_at=clock_timestamp() WHERE agent_device_id=$1`, endpoint)
	wantUnknown("a new generation", setupprogress.TaskAgent, setupprogress.ReasonAgentGenerationUnproven, setupprogress.NextCheckAgent)
	wantUnknown("a new generation", setupprogress.TaskPolicy, setupprogress.ReasonPolicyGenerationUnproven, setupprogress.NextReviewPolicy)
	f.want(t, "no observation in the new generation", e, setupprogress.TaskSoftware, setupprogress.StateWaiting, setupprogress.ReasonSoftwareInventory, setupprogress.NextRequestInventory)
	if stale, _ := f.read(t, e); stale.AgentLastContactAt != nil {
		t.Fatalf("unproven agent contact = %v, want nil", stale.AgentLastContactAt)
	}
}

// A report received after re-authentication still does not identify the MDM
// generation that applied the policy. Check policy independently of arrival.
func TestSetupProgressDoesNotCreditALatePolicyAcknowledgement(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e, endpoint := f.mac(t, 8191), uuid.New()
	occurred := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	f.exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,first_authoritative_activity_at,platform,homebrew_prefix)
 VALUES($1,'setup endpoint','test','active',$2,$3,$3,'macos','/opt/homebrew')`, endpoint, f.owner.UserID, occurred)
	f.exec(t, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 SELECT gen_random_uuid(),device_channel_id,$2,'verified','verified','{}',sha256('{}'::bytea),clock_timestamp() FROM mdm_enrolments WHERE id=$1`, e, endpoint)

	certificate := sha256.Sum256([]byte("late acknowledgement fixture authentication"))
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e)
	f.exec(t, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, e)
	f.exec(t, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) SELECT device_channel_id,$2::bytea FROM mdm_enrolments WHERE id=$1`, e, certificate[:])
	f.exec(t, `UPDATE managed_endpoints SET last_seen_at=clock_timestamp() WHERE id=$1`, endpoint)
	f.exec(t, `INSERT INTO policy_application_acknowledgements(acknowledgement_id,endpoint_id,effective_revision,outcome,reason,occurred_at_wire,occurred_at,received_at)
 VALUES(gen_random_uuid(),$1,1,'applied',NULL,$2,$3,clock_timestamp())`, endpoint, occurred.Format(time.RFC3339), occurred)

	policy := f.want(t, "late policy acknowledgement", e, setupprogress.TaskPolicy, setupprogress.StateUnknown, setupprogress.ReasonPolicyGenerationUnproven, setupprogress.NextReviewPolicy)
	if policy.Source != nil || policy.EvidencedAt != nil {
		t.Fatalf("unproven agent policy = %+v", policy)
	}
}

func TestSetupProgressDoesNotChooseAnAmbiguousMatch(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	first, second, endpoint := f.mac(t, 8191), f.mac(t, 8191), uuid.New()
	f.exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,first_authoritative_activity_at,last_seen_at,platform,homebrew_prefix)
 VALUES($1,'setup endpoint','test','active',$2,statement_timestamp(),statement_timestamp(),statement_timestamp(),'macos','/opt/homebrew')`, endpoint, f.owner.UserID)
	f.exec(t, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 SELECT gen_random_uuid(),device_channel_id,$3,'high','high','{}',sha256('{}'::bytea),clock_timestamp() FROM mdm_enrolments WHERE id IN ($1,$2)`, first, second, endpoint)
	if got, err := f.setup.ForDevice(f.ctx, f.auditor, endpoint.String()); !errors.Is(err, setupprogress.ErrNotFound) {
		t.Fatalf("ambiguous match returned enrolment %q, err %v, want not found", got.EnrolmentID, err)
	}
	for _, id := range []uuid.UUID{first, second} {
		f.want(t, "ambiguous agent on the enrolment record", id, setupprogress.TaskAgent, setupprogress.StateFailed, setupprogress.ReasonAgentMatchConflict, setupprogress.NextReviewMatch)
	}
}

func TestSetupProgressWithoutGenerationWitnessIsUnknown(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e := f.mac(t, 8191)
	f.profileAnswered(t, e, "acknowledged", "Acknowledged")
	f.exec(t, `DELETE FROM mdm_activation_lock_authentications WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e)
	progress, tasks := f.read(t, e)
	if progress.Generation != nil || progress.GenerationStartedAt != nil {
		t.Fatalf("generation or start time set without the current Authenticate witness: %+v", progress)
	}
	for _, name := range []string{setupprogress.TaskEnrolment, setupprogress.TaskPolicy, setupprogress.TaskSoftware} {
		if got := tasks[name]; got.State != setupprogress.StateUnknown || got.EvidencedAt != nil {
			t.Errorf("%s = %+v, want unknown without evidence time", name, got)
		}
	}
}

// The read needs fleet.read on a live session and names only Mac enrolments.
func TestSetupProgressAuthorityAndScope(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e := f.mac(t, 8191)
	phone, channel := uuid.New(), "setup-phone-"+uuid.NewString()
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'ios','iPhone','iOS','26.0',gen_random_uuid())`, channel)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,$2,$2,'device',true,1,'topic','magic','cc')`, phone, channel)
	for name, test := range map[string]struct {
		session auth.Session
		id      string
		want    error
	}{
		"no session":        {auth.Session{}, e.String(), setupprogress.ErrForbidden},
		"unknown enrolment": {f.auditor, uuid.NewString(), setupprogress.ErrNotFound},
		"an iPhone":         {f.auditor, phone.String(), setupprogress.ErrNotFound},
		"not canonical":     {f.auditor, "not-an-id", setupprogress.ErrInvalid},
	} {
		if _, err := f.setup.ForEnrolment(f.ctx, test.session, test.id); !errors.Is(err, test.want) {
			t.Errorf("%s = %v, want %v", name, err, test.want)
		}
	}
	if _, err := f.setup.ForDevice(f.ctx, f.auditor, uuid.NewString()); !errors.Is(err, setupprogress.ErrNotFound) {
		t.Errorf("a device with no Mac enrolment = %v, want not found", err)
	}
	if _, err := f.setup.ForDevice(f.ctx, auth.Session{}, uuid.NewString()); !errors.Is(err, setupprogress.ErrForbidden) {
		t.Errorf("a device read with no session = %v, want forbidden before any lookup", err)
	}
	f.exec(t, `UPDATE users SET state='disabled' WHERE id=$1`, f.auditor.UserID)
	if _, err := f.setup.ForEnrolment(f.ctx, f.auditor, e.String()); !errors.Is(err, setupprogress.ErrForbidden) {
		t.Errorf("a disabled user = %v, want forbidden", err)
	}
	if _, err := setupprogress.NewService(nil, f.service); err == nil {
		t.Error("a service with no database was accepted")
	}
	limits, err := setupprogress.LimitsV1()
	if err != nil || limits.NoContact < time.Minute {
		t.Errorf("limits = %+v %v", limits, err)
	}
}
