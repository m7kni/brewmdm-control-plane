package migrationwave

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
)

// syntheticApple answers for Apple. Every device it is asked about is
// migrating to this service, and each activity gets the status set here, or a
// broken connection for 0. No request leaves the test.
type syntheticApple struct {
	material applebusiness.CredentialMaterial
	mu       sync.Mutex
	status   int
	posts    []string
}

func (a *syntheticApple) Resolve(context.Context, applebusiness.InstanceID, applebusiness.CredentialPath) (applebusiness.CredentialMaterial, error) {
	return a.material, nil
}

func (a *syntheticApple) RoundTrip(request *http.Request) (*http.Response, error) {
	status, body := http.StatusOK, ""
	device := strings.TrimPrefix(request.URL.Path, "/v1/orgDevices/")
	switch {
	case request.URL.Path == "/auth/oauth2/token":
		body = `{"access_token":"synthetic-token","token_type":"Bearer","scope":"business.api","expires_in":3600}`
	case request.URL.Path == "/v1/orgDeviceActivities":
		sent, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		a.mu.Lock()
		a.posts = append(a.posts, string(sent))
		status = a.status
		body = fmt.Sprintf(`{"data":{"type":"orgDeviceActivities","id":"activity-%d","attributes":{"status":"IN_PROGRESS"}}}`, len(a.posts))
		a.mu.Unlock()
		if status == 0 {
			return nil, errors.New("synthetic connection failure")
		}
	case strings.HasSuffix(device, "/relationships/assignedServer"):
		body = `{"data":{"type":"mdmServers","id":"` + fixtureServer + `"}}`
	default:
		body = `{"data":{"type":"orgDevices","id":"` + device + `","attributes":{"mdmMigrationStatus":"REQUESTED"}}}`
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: request}, nil
}

func (a *syntheticApple) answer(status int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status = status
}

func (a *syntheticApple) sent() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.posts)
}

// connect gives the fixture's service a synthetic Apple Business connection
// and everything a wave of Macs needs to be ready.
func (f *fixture) connect(t *testing.T) *syntheticApple {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	apple := &syntheticApple{status: http.StatusCreated, material: applebusiness.CredentialMaterial{
		Version: "v1", ClientID: "BUSINESSAPI.synthetic-wave", KeyID: "key-wave-1",
		PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), ExpiresAt: time.Now().Add(24 * time.Hour),
	}}
	client, err := applebusiness.NewClientWithTransport("https://control.example.test", "/synthetic/wave.json", apple, apple)
	if err != nil {
		t.Fatal(err)
	}
	activities, err := applebusiness.NewActivityService(client, f.h.ApplicationPool(), audit.NewPostgresAppender(), fixtureServer)
	if err != nil {
		t.Fatal(err)
	}
	f.service, err = NewService(f.h.ApplicationPool(), audit.NewPostgresAppender(), AppleBusiness{ServerID: fixtureServer, Connected: func(context.Context) bool { return true }, Activities: activities})
	if err != nil {
		t.Fatal(err)
	}
	f.seed(t, `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name)
VALUES('ade-token','postgres:mdm-ade-token',$1,now()+interval '200 days','synthetic hint',$2,'Synthetic ADE server')`, uuid.NewString(), fixtureADE)
	f.seed(t, `INSERT INTO mdm_ade_sync_receipts(receipt_id,attempt_id,server_id,credential_version,baseline_receipt_id,full_fetch,sync_started_at,sync_completed_at) VALUES($1,1,$2,'v1',$1,true,now(),now())`, uuid.New(), fixtureADE)
	f.seed(t, `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,push_topic,expires_at,account_hint) VALUES('push-certificate','synthetic','1','com.apple.mgmt.test',now()+interval '200 days','synthetic')`)
	f.seed(t, `INSERT INTO apple_business_sync_state(singleton,pass_generation,listing_complete_generation,listing_completed_at,linkage_server_id,linkage_complete_generation,linkage_completed_at) VALUES(true,5,5,now()-interval '1 hour',$1,5,now())`, fixtureServer)
	f.seed(t, `INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition) VALUES($1,'HOLDS','macos',26,0,'{"await_device_configured":true}')`, fixtureADE)
	f.seed(t, `INSERT INTO mdm_ade_profile_defaults(server_id,platform,profile_uuid) VALUES($1,'macos','HOLDS')`, fixtureADE)
	return apple
}

// free seeds devices a migration can be scheduled for, named in serial number
// order, and returns their serial numbers.
func (f *fixture) free(t *testing.T, number int) []string {
	t.Helper()
	serials := make([]string, number)
	for index := range serials {
		serials[index] = fmt.Sprintf("FREE%04d", index)
	}
	f.seed(t, `INSERT INTO apple_business_org_devices(org_device_id,serial_number,product_family,first_observed_at,listed_generation,listed_at,migration_capable,activation_lock_locked,detail_observed_at,detail_attempted_at)
SELECT 'org-'||serial,serial,'Mac',now()-interval '1 day',5,now()-interval '1 hour',true,false,now()-interval '2 hours',now()-interval '2 hours' FROM unnest($1::text[]) AS serial`, serials)
	return serials
}

func (f *fixture) scalar(t *testing.T, sql string, args ...any) string {
	t.Helper()
	var value string
	if err := f.h.MigrationPool().QueryRow(t.Context(), sql, args...).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func scheduleRequest() ActivityRequest {
	deadline := time.Now().Add(7 * 24 * time.Hour)
	return ActivityRequest{Type: ActivitySchedule, Deadline: &deadline, ConfirmedServer: fixtureServer, ExpectedRevision: 2}
}

func TestAWaveIsScheduledInBatchesThatNameEachDeviceOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	apple := f.connect(t)
	ctx := t.Context()
	owner := f.session(t, "owner")
	serials := f.free(t, 102)
	f.org(t, "HERE", 5, true, nil, nil)
	f.enrol(t, "MOVED", true, "")
	wave := f.wave(t, owner, "Pilot", append(serials, "HERE", "MOVED", "UNLISTED")...)
	request := scheduleRequest()

	before, err := f.service.Read(ctx, owner, wave.ID)
	if err != nil || before.Readiness.Schedulable.Available != 102 || before.Readiness.ServerID == nil || *before.Readiness.ServerID != fixtureServer {
		t.Fatalf("readiness before = %+v, %v; want 102 devices to schedule on %s", before.Readiness, err, fixtureServer)
	}
	others := []SkippedCount{{ObstacleNotInAppleBusiness, 1}, {ObstacleAssignedHere, 1}, {ObstacleAlreadyMoved, 1}}
	first, err := f.service.SubmitActivity(ctx, owner, wave.ID, request)
	if err != nil || first.Activity == nil || first.Activity.Outcome != applebusiness.ActivitySubmitted || first.Activity.ResolvedAt == nil || first.SubmittedDevices != 100 || first.RemainingDevices != 2 || !slices.Equal(first.Skipped, others) {
		t.Fatalf("first batch = %+v, %v; want 100 submitted, 2 remaining and %v", first, err, others)
	}
	withRequested := slices.Insert(slices.Clone(others), 1, SkippedCount{ObstacleAlreadyRequested, 100})
	second, err := f.service.SubmitActivity(ctx, owner, wave.ID, request)
	if err != nil || second.Activity == nil || second.SubmittedDevices != 2 || second.RemainingDevices != 0 || !slices.Equal(second.Skipped, withRequested) {
		t.Fatalf("second batch = %+v, %v; want the last 2 and %v", second, err, withRequested)
	}
	third, err := f.service.SubmitActivity(ctx, owner, wave.ID, request)
	if err != nil || third.Activity != nil || third.SubmittedDevices != 0 || third.RemainingDevices != 0 {
		t.Fatalf("third request = %+v, %v; want nothing to ask", third, err)
	}

	posts := apple.sent()
	if len(posts) != 2 {
		t.Fatalf("Apple was called %d times, want 2", len(posts))
	}
	for index, serial := range serials {
		if named := strings.Contains(posts[0], `"org-`+serial+`"`); named != (index < 100) || named == strings.Contains(posts[1], `"org-`+serial+`"`) {
			t.Errorf("%s is named in the first call: %t; want each device in one call", serial, named)
		}
	}
	if sent := request.Deadline.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05"); !strings.Contains(posts[0], sent) || !strings.Contains(posts[0], `"id":"`+fixtureServer+`"`) {
		t.Errorf("the call names neither the deadline nor the service: %s", posts[0])
	}
	if got := f.scalar(t, `SELECT string_agg(e.data->>'waveId'||' '||(e.data->>'deviceCount'),',' ORDER BY e.occurred_at) FROM audit_events e JOIN mdm_migration_wave_activities w ON w.activity_id=e.subject_id WHERE e.event_type='mdm.apple-business.activity-requested'`); got != wave.ID+" 100,"+wave.ID+" 2" {
		t.Errorf("audited requests = %q, want the wave with 100 and 2 devices", got)
	}
	after, err := f.service.Read(ctx, owner, wave.ID)
	if err != nil || after.Readiness.Schedulable.Available != 0 || after.Revision != 2 {
		t.Errorf("after = %+v at revision %d, %v; want nothing left to schedule and the same revision", after.Readiness.Schedulable, after.Revision, err)
	}
}

func TestConcurrentWaveRequestsNameDifferentDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	apple := f.connect(t)
	owner := f.session(t, "owner")
	other := f.session(t, "owner")
	wave := f.wave(t, owner, "Pilot", f.free(t, 102)...)
	request := scheduleRequest()
	var requests sync.WaitGroup
	results := make([]ActivityResult, 2)
	failures := make([]error, 2)
	for index, session := range []auth.Session{owner, other} {
		requests.Go(func() {
			results[index], failures[index] = f.service.SubmitActivity(t.Context(), session, wave.ID, request)
		})
	}
	requests.Wait()
	if err := errors.Join(failures...); err != nil {
		t.Fatal(err)
	}
	if results[0].SubmittedDevices+results[1].SubmittedDevices != 102 || len(apple.sent()) != 2 {
		t.Fatalf("results = %+v after %d calls, want 102 devices in two", results, len(apple.sent()))
	}
	if got := f.scalar(t, `SELECT count(*)||' '||count(DISTINCT org_device_id) FROM apple_business_activity_devices`); got != "102 102" {
		t.Fatalf("devices named and distinct = %s, want 102 102", got)
	}
}

// A refusal and an unknown outcome each put the devices in their own failed
// reason, and neither is sent again until Apple has been read for them.
func TestAnUnsuccessfulWaveRequestIsShownAndNotSentAgain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	apple := f.connect(t)
	ctx := t.Context()
	owner := f.session(t, "owner")
	f.org(t, "SYN1", 5, true, "REQUESTED", time.Now().Add(72*time.Hour))
	f.org(t, "SYN2", 5, true, "STARTED", nil)
	f.org(t, "SYN3", 5, false, nil, nil)
	wave := f.wave(t, owner, "Pilot", "SYN1", "SYN2", "SYN3")
	deadline := time.Now().Add(48 * time.Hour)
	reasons := func() string {
		t.Helper()
		page, err := f.service.Devices(ctx, owner, wave.ID, DeviceFilter{})
		if err != nil {
			t.Fatal(err)
		}
		var rows []string
		for _, device := range page.Devices {
			rows = append(rows, string(device.State)+" "+string(device.Reason))
		}
		return strings.Join(rows, ", ")
	}
	for index, test := range []struct {
		request ActivityRequest
		status  int
		outcome applebusiness.ActivityOutcome
		cause   string
		reason  string
	}{
		{ActivityRequest{Type: ActivityCancel}, http.StatusConflict, applebusiness.ActivityRefused, "conflict", "failed apple-refused-request"},
		{ActivityRequest{Type: ActivityChangeDeadline, Deadline: &deadline}, 0, applebusiness.ActivityUnknown, "upstream", "failed apple-request-unconfirmed"},
	} {
		apple.answer(test.status)
		test.request.ConfirmedServer, test.request.ExpectedRevision = fixtureServer, 2
		result, err := f.service.SubmitActivity(ctx, owner, wave.ID, test.request)
		if err != nil || result.Activity == nil || result.Activity.Outcome != test.outcome || result.Activity.Cause == nil || *result.Activity.Cause != test.cause || result.SubmittedDevices != 2 || !slices.Equal(result.Skipped, []SkippedCount{{ObstacleNoPendingMigration, 1}}) {
			t.Fatalf("%s = %+v, %v; want %s for 2 devices", test.request.Type, result, err, test.outcome)
		}
		if got, want := reasons(), test.reason+", "+test.reason+", waiting not-scheduled"; got != want {
			t.Errorf("after %s the devices are %q, want %q", test.request.Type, got, want)
		}
		again, err := f.service.SubmitActivity(ctx, owner, wave.ID, test.request)
		if err != nil || again.Activity != nil || len(apple.sent()) != index+1 {
			t.Fatalf("a repeated %s = %+v, %v after %d calls; want none sent again", test.request.Type, again, err, len(apple.sent()))
		}
		f.seed(t, `UPDATE apple_business_org_devices SET detail_observed_at=now(),detail_attempted_at=now()`)
	}
	apple.answer(http.StatusCreated)
	accepted, err := f.service.SubmitActivity(ctx, owner, wave.ID, ActivityRequest{Type: ActivityCancel, ConfirmedServer: fixtureServer, ExpectedRevision: 2})
	if err != nil || accepted.SubmittedDevices != 2 || accepted.Activity.Outcome != applebusiness.ActivitySubmitted || accepted.Activity.Deadline != nil {
		t.Fatalf("after a fresh read = %+v, %v; want the 2 devices accepted", accepted, err)
	}
}

func TestAWaveRequestIsRefusedBeforeAppleIsCalled(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	unconnected := f.service
	apple := f.connect(t)
	ctx := t.Context()
	owner := f.session(t, "owner")
	wave := f.wave(t, owner, "Pilot", f.free(t, 1)...)
	closed := f.wave(t, owner, "Past")
	if _, err := f.service.Close(ctx, owner, closed.ID); err != nil {
		t.Fatal(err)
	}
	at := func(lead time.Duration) *time.Time {
		deadline := time.Now().Add(lead)
		return &deadline
	}
	valid := scheduleRequest()
	with := func(change func(*ActivityRequest)) ActivityRequest {
		request := valid
		change(&request)
		return request
	}
	check := func(name string, service *Service, session auth.Session, id string, request ActivityRequest, want error) {
		t.Helper()
		if result, err := service.SubmitActivity(ctx, session, id, request); !errors.Is(err, want) {
			t.Errorf("%s = %+v, %v; want %v", name, result, err, want)
		}
	}
	check("less than a day of notice", f.service, owner, wave.ID, with(func(r *ActivityRequest) { r.Deadline = at(23 * time.Hour) }), ErrDeadline)
	check("a deadline in the past", f.service, owner, wave.ID, with(func(r *ActivityRequest) { r.Deadline = at(-time.Hour) }), ErrDeadline)
	check("more than 90 days", f.service, owner, wave.ID, with(func(r *ActivityRequest) { r.Deadline = at(91 * 24 * time.Hour) }), ErrDeadline)
	check("a new deadline too soon", f.service, owner, wave.ID, with(func(r *ActivityRequest) { r.Type, r.Deadline = ActivityChangeDeadline, at(23*time.Hour) }), ErrDeadline)
	check("no deadline", f.service, owner, wave.ID, with(func(r *ActivityRequest) { r.Deadline = nil }), ErrInvalid)
	check("a cancellation with a deadline", f.service, owner, wave.ID, with(func(r *ActivityRequest) { r.Type = ActivityCancel }), ErrInvalid)
	check("another activity", f.service, owner, wave.ID, with(func(r *ActivityRequest) { r.Type = "release" }), ErrInvalid)
	check("no confirmed service", f.service, owner, wave.ID, with(func(r *ActivityRequest) { r.ConfirmedServer = "" }), ErrInvalid)
	check("another service", f.service, owner, wave.ID, with(func(r *ActivityRequest) { r.ConfirmedServer = "server-2" }), ErrDestinationChanged)
	check("an old revision", f.service, owner, wave.ID, with(func(r *ActivityRequest) { r.ExpectedRevision = 1 }), ErrChanged)
	check("a closed wave", f.service, owner, closed.ID, valid, ErrClosed)
	check("a missing wave", f.service, owner, uuid.NewString(), valid, ErrNotFound)
	check("an Operator", f.service, f.session(t, "operator"), wave.ID, valid, ErrForbidden)
	check("no connection", unconnected, owner, wave.ID, valid, ErrNotConnected)
	f.seed(t, `UPDATE mdm_instance_credentials SET expires_at=now()-interval '1 day' WHERE credential_kind='push-certificate'`)
	check("an expired push certificate", f.service, owner, wave.ID, valid, ErrNotReady)

	if got := f.scalar(t, `SELECT count(*)::text FROM apple_business_activities`); got != "0" || len(apple.sent()) != 0 {
		t.Fatalf("%s activities were recorded and Apple was called %d times, want none", got, len(apple.sent()))
	}
	f.seed(t, `UPDATE mdm_instance_credentials SET expires_at=now()+interval '200 days' WHERE credential_kind='push-certificate'`)
	if result, err := f.service.SubmitActivity(ctx, f.session(t, "admin"), wave.ID, valid); err != nil || result.SubmittedDevices != 1 {
		t.Fatalf("the same request with nothing in its way = %+v, %v", result, err)
	}
}

func TestInterruptedWaveNeedsAnAppleReadAfterTheRequestSettled(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	apple := f.connect(t)
	owner := f.session(t, "owner")
	wave := f.wave(t, owner, "Pilot", f.free(t, 1)...)
	id := uuid.New()
	f.seed(t, `INSERT INTO apple_business_activities(id,activity_type,mdm_server_id,migration_deadline,device_count,requested_by_user_id,requested_at,outcome)
VALUES($1,'ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE',$2,now()+interval '7 days',1,$3,now()-interval '1 hour','pending')`, id, fixtureServer, owner.UserID)
	f.seed(t, `INSERT INTO apple_business_activity_devices(activity_id,org_device_id) SELECT $1,org_device_id FROM apple_business_org_devices`, id)
	f.seed(t, `INSERT INTO mdm_migration_wave_activities(activity_id,wave_id) VALUES($1,$2)`, id, wave.ID)
	// The last detail read raced a request which may still have been in flight.
	f.seed(t, `UPDATE apple_business_org_devices SET detail_observed_at=now()-interval '59 minutes',detail_attempted_at=now()-interval '59 minutes'`)
	requireUnconfirmed := func() {
		t.Helper()
		page, err := f.service.Devices(t.Context(), owner, wave.ID, DeviceFilter{})
		if err != nil || len(page.Devices) != 1 || page.Devices[0].Reason != ReasonAppleRequestUnconfirmed {
			t.Errorf("interrupted wave = %+v, %v; want unconfirmed", page, err)
		}
	}
	requireUnconfirmed()
	result, err := f.service.SubmitActivity(t.Context(), owner, wave.ID, scheduleRequest())
	if err != nil || result.Activity != nil || len(apple.sent()) != 0 || !slices.Equal(result.Skipped, []SkippedCount{{ObstacleAlreadyRequested, 1}}) {
		t.Fatalf("repeated request = %+v, %v; sent %d", result, err, len(apple.sent()))
	}
	f.seed(t, `UPDATE apple_business_sync_state SET pass_generation=6,listing_complete_generation=6`)
	requireUnconfirmed()
	f.seed(t, `UPDATE apple_business_org_devices SET listed_generation=6,detail_observed_at=now(),detail_attempted_at=now()`)
	apple.answer(http.StatusCreated)
	again, err := f.service.SubmitActivity(t.Context(), owner, wave.ID, scheduleRequest())
	if err != nil || again.SubmittedDevices != 1 || len(apple.sent()) != 1 {
		t.Fatalf("after reconciliation = %+v, %v; sent %d", again, err, len(apple.sent()))
	}
}
