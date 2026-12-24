package activationlock_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock/activationlocktest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
)

// enrolmentLock is an iPhone waiting in Setup Assistant with a current Apple
// Business binding, and a service whose provider is the ordered fake: it fails
// the test if Apple is called before the code and its audited admission commit.
type enrolmentLock struct {
	fixture
	generation, credential uuid.UUID
	fake                   *custodyOrderedProvider
	service                *activationlock.Service
	// beforeCall runs after admission and before the guard of the exchange.
	beforeCall func()
	// duringSession runs after the session exchange was allowed and before the
	// guard of the lock request itself.
	duringSession func()
}

func newEnrolmentLock(t *testing.T) *enrolmentLock {
	t.Helper()
	const serial = firstSerial
	f := &enrolmentLock{fixture: newFixture(t, "ios"), generation: uuid.New(), credential: uuid.New()}
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=$1,serial_number=$2 WHERE device_channel_id=$3`, f.generation, serial, f.device)
	activationlocktest.SeedServerBinding(t, f.h, f.enrolment, f.device, f.credential, serial, "fixture-business", "fixture-ade", "fixture-org-device")
	f.setting(t, "mdm.appleBusiness.binding", `"fixture-business@fixture"`)
	f.exec(t, `INSERT INTO mdm_setup_assistant_states(enrolment_id,awaiting_configuration,observed_at,hold_started_at,hold_authentication_generation) VALUES($1,true,clock_timestamp(),clock_timestamp(),$2)`, f.enrolment, f.generation)
	f.fake = &custodyOrderedProvider{t: t, status: ade.ActivationLockSucceeded, committed: func() bool {
		return f.count(t, `SELECT count(*) FROM mdm_activation_lock_server_attempts a JOIN audit_events e ON e.data->>'confirmationId'=a.confirmation_id::text AND e.event_type='mdm.activation-lock.server-code-admitted' WHERE e.subject_id=$1 AND a.outcome IS NULL`, f.enrolment) == 1
	}}
	f.service = f.fixture.service().WithServerProvider(func(ctx context.Context, version uuid.UUID, guard func(context.Context) error) (ade.ActivationLockAPI, func(), error) {
		if version != f.credential {
			t.Fatal("wrong credential generation")
		}
		if f.beforeCall != nil {
			f.beforeCall()
		}
		if err := guard(ctx); err != nil {
			return nil, nil, &ade.ExchangeGuardDeniedError{}
		}
		if f.duringSession != nil {
			f.duringSession()
			if err := guard(ctx); err != nil {
				return nil, nil, &ade.ExchangeGuardDeniedError{}
			}
		}
		return f.fake, func() {}, nil
	})
	return f
}

// setting saves a value as the next revision of its key.
func (f *enrolmentLock) setting(t *testing.T, key, value string) {
	t.Helper()
	f.exec(t, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,clock_timestamp())
 ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value,revision=runtime_settings.revision+1`, key, value, f.owner.UserID, f.owner.ID)
}

func (f *enrolmentLock) sweep(t *testing.T) {
	t.Helper()
	if err := f.service.LockWaitingEnrolments(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (f *enrolmentLock) require(t *testing.T, step, outcome string, requests int) {
	t.Helper()
	var got string
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT COALESCE(mdm_activation_lock_enrolment_outcome($1),'')`, f.enrolment).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != outcome || len(f.fake.requests) != requests {
		t.Fatalf("%s: outcome %q after %d Apple requests, want %q after %d", step, got, len(f.fake.requests), outcome, requests)
	}
}

// #4378: the setting ships off. On, a waiting iPhone gets one request, under
// the setting's own authority: neither the code nor the audit names a person.
func TestEnrolmentLockRequestsOnceUnderTheSettingAuthority(t *testing.T) {
	t.Parallel()
	f := newEnrolmentLock(t)
	f.sweep(t)
	f.require(t, "setting never saved", "", 0)
	f.setting(t, "mdm.ade.activationLock", "false")
	f.sweep(t)
	f.require(t, "setting saved off", "", 0)
	f.setting(t, "mdm.ade.activationLock", "true")
	f.require(t, "setting on", "pending", 0)
	f.sweep(t)
	f.require(t, "first pass", "enabled", 1)
	f.sweep(t)
	f.require(t, "second pass", "enabled", 1)
	if n := f.count(t, `SELECT count(*) FROM mdm_activation_lock_server_codes WHERE enrolment_id=$1 AND authority_kind='setting' AND setting_revision=2 AND owner_user_id IS NULL AND owner_session_id IS NULL AND owner_authority_sha256 IS NULL`, f.enrolment); n != 1 {
		t.Fatal("the code does not name the setting as its only authority")
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type IN ('mdm.activation-lock.server-code-admitted','mdm.activation-lock.server-code-settled') AND actor_user_id IS NULL AND data->'settingRevision'='2'::jsonb AND NOT data ?| ARRAY['sessionId','agentCredentialId','agentUseId']`, f.enrolment); n != 2 {
		t.Fatalf("%d of 2 audit facts name the setting and no person", n)
	}
	// The code opens through the ordinary audited reveal, and is the one Apple holds.
	revealed, err := f.service.ForServerReveal().RevealInWindow(t.Context(), f.owner, f.enrolment, "other")
	if err != nil {
		t.Fatal(err)
	}
	code, err := activationlock.ParseServerBypassCode([]byte(revealed.BypassCode))
	if err != nil {
		t.Fatal("the revealed code is not a server code")
	}
	defer code.Clear()
	if code.EscrowKey() != f.fake.requests[0].EscrowKey {
		t.Fatal("the revealed code is not the one Apple was sent")
	}
}

// An interrupted request is not retried by the setting. An Owner can confirm it
// again: same code, new attempt, and the enrolment's own outcome stands.
func TestEnrolmentLockUnknownOutcomeCanBeConfirmedByAnOwner(t *testing.T) {
	t.Parallel()
	f := newEnrolmentLock(t)
	f.setting(t, "mdm.ade.activationLock", "true")
	f.fake.err = errors.New("synthetic lost answer")
	f.sweep(t)
	f.require(t, "lost answer", "unknown", 1)
	state, err := f.service.Status(t.Context(), f.owner, f.enrolment)
	if err != nil || state.ServerCode == nil {
		t.Fatalf("status after the lost answer: %+v, %v", state, err)
	}
	f.fake.err = nil
	outcome, err := f.service.EnableServerLock(t.Context(), f.owner, f.enrolment, state.ServerCode.ConfirmationID)
	if err != nil || outcome != activationlock.ServerOutcomeEnabled {
		t.Fatalf("Owner confirmation: %s, %v", outcome, err)
	}
	f.require(t, "after the Owner", "unknown", 2)
	if f.fake.requests[0].EscrowKey != f.fake.requests[1].EscrowKey {
		t.Fatal("the Owner's confirmation used another code")
	}
}

func TestEnrolmentLockRecordsEveryOutcome(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		arrange  func(t *testing.T, f *enrolmentLock)
		outcome  string
		requests int
	}{
		"refused":     {func(_ *testing.T, f *enrolmentLock) { f.fake.status = ade.ActivationLockDeviceNotSupported }, "refused", 1},
		"lost answer": {func(_ *testing.T, f *enrolmentLock) { f.fake.err = errors.New("synthetic lost answer") }, "unknown", 1},
		"turned off after admission": {func(t *testing.T, f *enrolmentLock) {
			f.beforeCall = func() { f.setting(t, "mdm.ade.activationLock", "false") }
		}, "unavailable", 0},
		// Apple had the request before the guard stopped its repeat.
		"turned off after Apple was asked": {func(_ *testing.T, f *enrolmentLock) { f.fake.err = &ade.ExchangeGuardDeniedError{Sent: true} }, "unknown", 1},
		"no Apple Business connection": {func(t *testing.T, f *enrolmentLock) {
			f.exec(t, `DELETE FROM runtime_settings WHERE key='mdm.appleBusiness.binding'`)
		}, "unavailable", 0},
		"code held from an earlier enrolment": {func(t *testing.T, f *enrolmentLock) {
			f.sweep(t)
			f.fake.requests = nil
			next := uuid.New()
			f.exec(t, `UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id=$2`, next, f.device)
			// A new Authenticate clears the bit until the device's bridge is activated again.
			f.exec(t, `UPDATE mdm_enrolments SET ade=true WHERE id=$1`, f.enrolment)
			f.exec(t, `UPDATE mdm_setup_assistant_states SET hold_authentication_generation=$1 WHERE enrolment_id=$2`, next, f.enrolment)
		}, "unavailable", 0},
		// These can still change before the hold limit, so nothing is settled.
		"not listed by Apple Business yet": {func(t *testing.T, f *enrolmentLock) {
			f.exec(t, `UPDATE apple_business_org_devices SET linked_server_id='fixture-other'`)
		}, "pending", 0},
		"supervision not reported yet": {func(t *testing.T, f *enrolmentLock) {
			f.exec(t, `UPDATE mdm_enrolments SET supervised=NULL WHERE id=$1`, f.enrolment)
		}, "pending", 0},
		"Mac": {func(t *testing.T, f *enrolmentLock) {
			f.exec(t, `UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS' WHERE device_channel_id=$1`, f.device)
		}, "", 0},
		"setting saved again after admission": {func(t *testing.T, f *enrolmentLock) {
			f.beforeCall = func() { f.setting(t, "mdm.ade.activationLock", "true") }
		}, "enabled", 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEnrolmentLock(t)
			f.setting(t, "mdm.ade.activationLock", "true")
			tc.arrange(t, f)
			f.sweep(t)
			f.require(t, "first pass", tc.outcome, tc.requests)
			f.sweep(t)
			f.require(t, "second pass", tc.outcome, tc.requests)
		})
	}
}

// addWaitingDevice adds another iPhone that waits in Setup Assistant and that
// Apple Business lists. It started waiting after every earlier one.
func (f *enrolmentLock) addWaitingDevice(t *testing.T, serial string) uuid.UUID {
	t.Helper()
	enrolment, generation, channel := uuid.New(), uuid.New(), "albypass-"+uuid.NewString()
	digest := sha256.Sum256([]byte(serial))
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation,serial_number) VALUES($1,'ios','iPhone','iOS','26.1',$2,$3)`, channel, generation, serial)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, enrolment, channel)
	f.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment)
	f.exec(t, `INSERT INTO apple_business_org_devices(org_device_id,serial_number,product_family,first_observed_at,listed_generation,listed_at,linked_server_id,linked_generation,linked_at)
 VALUES($1,$2,'iPhone',now(),1,now(),'fixture-business',1,now())`, "org-"+serial, serial)
	if err := pgx.BeginFunc(t.Context(), f.h.AdminPool(), func(tx pgx.Tx) error {
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`SET LOCAL session_replication_role = replica`, nil},
			{`INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline)
 VALUES($1,'fixture-ade','postgres:mdm-ade-token',$2,'SYNTHETICPROFILE',$3,$4,'brewmdm.ade.machineinfo.signed-claim-lineage.v1',$1,$1,$1,'{}'::jsonb,8191,now(),now()+interval '15 minutes')`, []any{digest[:], f.credential, serial, channel}},
			{`INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,updated_at)
 VALUES($1,'fixture-ade',$2,$3,1,'active',$1,$1,$3,$4,now())`, []any{digest[:], serial, channel, enrolment}},
			{`UPDATE mdm_enrolments SET ade=true WHERE id=$1`, []any{enrolment}},
		} {
			if _, err := tx.Exec(t.Context(), statement.sql, statement.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO mdm_setup_assistant_states(enrolment_id,awaiting_configuration,observed_at,hold_started_at,hold_authentication_generation) VALUES($1,true,clock_timestamp(),clock_timestamp(),$2)`, enrolment, generation)
	return enrolment
}

// slowApple holds the answer for some serial numbers until the request ends or
// the test releases it, and answers the others at once.
type slowApple struct {
	slow     []string
	answer   chan struct{}
	mu       sync.Mutex
	requests []string
}

func (p *slowApple) ActivationLock(ctx context.Context, r ade.ActivationLockRequest) (ade.ActivationLockResult, error) {
	p.mu.Lock()
	p.requests = append(p.requests, r.Serial)
	p.mu.Unlock()
	if slices.Contains(p.slow, r.Serial) {
		select {
		case <-ctx.Done():
			return ade.ActivationLockResult{}, ctx.Err()
		case <-p.answer:
		}
	}
	return ade.ActivationLockResult{Status: ade.ActivationLockSucceeded}, nil
}

func (p *slowApple) asked(serial string) (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, request := range p.requests {
		if request == serial {
			n++
		}
	}
	return n
}

// waitAsked reports whether Apple was asked about the device within ten
// seconds: far less than one request may take, and more than one search.
func (p *slowApple) waitAsked(serial string) bool {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if p.asked(serial) > 0 {
			return true
		}
	}
	return false
}

func newSlowApple(t *testing.T, slow ...string) (*enrolmentLock, *slowApple) {
	t.Helper()
	f := newEnrolmentLock(t)
	f.setting(t, "mdm.ade.activationLock", "true")
	apple := &slowApple{slow: slow, answer: make(chan struct{})}
	f.service = f.fixture.service().WithServerProvider(func(ctx context.Context, _ uuid.UUID, guard func(context.Context) error) (ade.ActivationLockAPI, func(), error) {
		if err := guard(ctx); err != nil {
			return nil, nil, &ade.ExchangeGuardDeniedError{}
		}
		return apple, func() {}, nil
	})
	return f, apple
}

const firstSerial = "SYNTHETIC-ENROLMENT-LOCK"

// Each device has only its own hold limit. An answer that does not come must
// not use up the time of the devices behind it, whether they already waited or
// arrive while Apple is still being asked.
func TestEnrolmentLockSlowRequestsLeaveOthersTheirWindow(t *testing.T) {
	t.Parallel()
	f, apple := newSlowApple(t, firstSerial, "SYNTHETIC-SLOW-2")
	f.addWaitingDevice(t, "SYNTHETIC-SLOW-2")
	f.addWaitingDevice(t, "SYNTHETIC-WAITING")
	pass := make(chan error, 1)
	go func() { pass <- f.service.LockWaitingEnrolments(t.Context()) }()
	if !apple.waitAsked("SYNTHETIC-WAITING") {
		t.Fatal("a waiting device got no request while Apple had not answered for the devices before it")
	}
	f.addWaitingDevice(t, "SYNTHETIC-LATE")
	if !apple.waitAsked("SYNTHETIC-LATE") {
		t.Fatal("a device that arrived later got no request while Apple had not answered for the devices before it")
	}
	// A search made meanwhile, by this pass or another, repeats none of them.
	if err := f.service.LockWaitingEnrolments(t.Context()); err != nil {
		t.Fatal(err)
	}
	close(apple.answer)
	if err := <-pass; err != nil {
		t.Fatal(err)
	}
	for _, serial := range []string{firstSerial, "SYNTHETIC-SLOW-2", "SYNTHETIC-WAITING", "SYNTHETIC-LATE"} {
		if n := apple.asked(serial); n != 1 {
			t.Errorf("%s: %d requests, want 1", serial, n)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_activation_lock_server_attempts WHERE outcome='enabled'`); n != 4 {
		t.Errorf("%d enabled attempts, want 4", n)
	}
}

// Shutdown cancels the requests, and the pass ends only when each of them has
// recorded that its answer was lost.
func TestEnrolmentLockShutdownSettlesEveryRequest(t *testing.T) {
	t.Parallel()
	f, apple := newSlowApple(t, firstSerial, "SYNTHETIC-SLOW-2")
	f.addWaitingDevice(t, "SYNTHETIC-SLOW-2")
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	pass := make(chan error, 1)
	go func() { pass <- f.service.LockWaitingEnrolments(ctx) }()
	if !apple.waitAsked(firstSerial) || !apple.waitAsked("SYNTHETIC-SLOW-2") {
		t.Fatal("the two devices were not asked for side by side")
	}
	stop()
	select {
	case err := <-pass:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the cancelled pass returned %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the pass did not end after its context was cancelled")
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_activation_lock_server_attempts WHERE outcome='unknown'`); n != 2 {
		t.Fatalf("%d of 2 cancelled requests were settled when the pass ended", n)
	}
}

// Turning the setting off after the admission stops the request before Apple
// sees it. The record says so. The code is kept, so an Owner can still confirm.
func TestEnrolmentLockTurnedOffBeforeTheRequestSentNothing(t *testing.T) {
	t.Parallel()
	f := newEnrolmentLock(t)
	f.setting(t, "mdm.ade.activationLock", "true")
	f.beforeCall = func() { f.setting(t, "mdm.ade.activationLock", "false") }
	f.sweep(t)
	f.require(t, "turned off after admission", "unavailable", 0)
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.activation-lock.server-code-settled' AND data->>'outcome'='unknown' AND data->>'cause'='not-sent'`, f.enrolment); n != 1 {
		t.Fatal("the audit does not say that nothing was sent")
	}
	f.beforeCall = nil
	state, err := f.service.Status(t.Context(), f.owner, f.enrolment)
	if err != nil || state.ServerCode == nil {
		t.Fatalf("status after the request was stopped: %+v, %v", state, err)
	}
	if outcome, err := f.service.EnableServerLock(t.Context(), f.owner, f.enrolment, state.ServerCode.ConfirmationID); err != nil || outcome != activationlock.ServerOutcomeEnabled {
		t.Fatalf("Owner confirmation: %s, %v", outcome, err)
	}
	f.require(t, "after the Owner", "unavailable", 1)
}

// release queues DeviceConfigured as the held-release sweep does.
func (f *enrolmentLock) release(t *testing.T) {
	t.Helper()
	if err := checkin.NewHeldReleaseSweeper(f.h.ApplicationPool(), true, false).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='DeviceConfigured' AND q.state='queued'`, f.enrolment); n != 1 {
		t.Fatalf("release queued %d DeviceConfigured commands, want 1", n)
	}
}

// Only a TokenUpdate clears awaiting_configuration, so a device released long
// ago can still carry it. Turning the setting on must not lock such a device.
func TestEnrolmentLockLeavesReleasedDevicesAlone(t *testing.T) {
	t.Parallel()
	answer := func(t *testing.T, f *enrolmentLock, state string) {
		t.Helper()
		f.exec(t, `UPDATE mdm_enrolment_queue SET state=$2::text,parked_at=CASE WHEN $2::text='parked' THEN clock_timestamp() END,park_reason=CASE WHEN $2::text='parked' THEN 'expired' END WHERE enrolment_id=$1`, f.enrolment, state)
	}
	for name, release := range map[string]func(t *testing.T, f *enrolmentLock){
		"release queued and not sent": func(t *testing.T, f *enrolmentLock) { f.release(t) },
		"release acknowledged": func(t *testing.T, f *enrolmentLock) {
			f.release(t)
			answer(t, f, "acknowledged")
		},
		"release that expired": func(t *testing.T, f *enrolmentLock) {
			f.release(t)
			answer(t, f, "parked")
		},
		"managed migration released": func(t *testing.T, f *enrolmentLock) {
			f.exec(t, `INSERT INTO mdm_ade_managed_migrations(challenge_sha256,authentication_generation,apple_deadline,enrolment_id,activated_at)
 SELECT challenge_sha256,$2,clock_timestamp(),$1,clock_timestamp()-interval '20 minutes' FROM mdm_ade_enrolment_bridges WHERE actual_enrolment_id=$1`, f.enrolment, f.generation)
			f.exec(t, `UPDATE mdm_setup_assistant_states SET hold_started_at=clock_timestamp()-interval '20 minutes' WHERE enrolment_id=$1`, f.enrolment)
			f.release(t)
		},
		// A server from before this change leaves the queue entry only.
		"released by an older server": func(t *testing.T, f *enrolmentLock) {
			f.exec(t, `WITH command AS (INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,created_at)
 VALUES(gen_random_uuid(),gen_random_uuid()::text,'DeviceConfigured','x',clock_timestamp()-interval '89 days',clock_timestamp()-interval '90 days') RETURNING id)
 INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT gen_random_uuid(),$1,id,1,'acknowledged' FROM command`, f.enrolment)
		},
		"never released, last seen waiting two days ago": func(t *testing.T, f *enrolmentLock) {
			f.exec(t, `UPDATE mdm_setup_assistant_states SET hold_started_at=clock_timestamp()-interval '2 days' WHERE enrolment_id=$1`, f.enrolment)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEnrolmentLock(t)
			release(t, f)
			f.setting(t, "mdm.ade.activationLock", "true")
			f.sweep(t)
			f.require(t, "first pass", "", 0)
		})
	}
}

// The hold limit can release a device while Apple is still opening the session.
// The lock request must then not follow it.
func TestEnrolmentLockDoesNotFollowAReleasedDevice(t *testing.T) {
	t.Parallel()
	f := newEnrolmentLock(t)
	f.setting(t, "mdm.ade.activationLock", "true")
	f.duringSession = func() {
		f.exec(t, `UPDATE mdm_setup_assistant_states SET hold_started_at=clock_timestamp()-interval '31 minutes' WHERE enrolment_id=$1`, f.enrolment)
		f.release(t)
	}
	f.sweep(t)
	f.require(t, "released during the session", "unavailable", 0)
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.activation-lock.server-code-settled' AND data->>'cause'='not-sent'`, f.enrolment); n != 1 {
		t.Fatal("the audit does not say that nothing was sent")
	}
	f.sweep(t)
	f.require(t, "the next search", "unavailable", 0)
}

// A failure that belongs to one device is reported as such, so the runner keeps
// its cadence for the others.
func TestEnrolmentLockNamesADeviceFailure(t *testing.T) {
	t.Parallel()
	f := newEnrolmentLock(t)
	f.setting(t, "mdm.ade.activationLock", "true")
	const admit = ` EXECUTE ON FUNCTION mdm_activation_lock_server_code_admit_by_setting(uuid,uuid,uuid,text,uuid,uuid,text,bigint,bytea,bytea,bytea) `
	f.exec(t, "REVOKE"+admit+"FROM brewmdm_app")
	t.Cleanup(func() { f.exec(t, "GRANT"+admit+"TO brewmdm_app") })
	if err := f.service.LockWaitingEnrolments(t.Context()); !errors.Is(err, activationlock.ErrEnrolmentLockDevice) {
		t.Fatalf("a refused admission: %v, want a device failure", err)
	}
	f.require(t, "after the failure", "pending", 0)
	// The next search comes seconds later. It leaves the device alone.
	if err := f.service.LockWaitingEnrolments(t.Context()); err != nil {
		t.Fatalf("the failed device was tried again at once: %v", err)
	}
	f.exec(t, "GRANT"+admit+"TO brewmdm_app")
	f.sweep(t)
	f.require(t, "before the device is due", "pending", 0)
	f.service.SetEnrolmentLockClockForTest(func() time.Time { return time.Now().Add(time.Minute) })
	f.sweep(t)
	f.require(t, "when the device is due", "enabled", 1)
}

// The database decides the admission, whatever this process believes. Both
// authorities are refused for the same stale bindings. The setting also needs
// its current revision, and a device whose hold is still undecided.
func TestEnrolmentLockAdmissionTakesTheOwnerBindingChecks(t *testing.T) {
	t.Parallel()
	f := newEnrolmentLock(t)
	f.setting(t, "mdm.ade.activationLock", "true")
	ctx, app := t.Context(), f.h.ApplicationPool()
	var binding activationlock.ServerBinding
	if err := pgx.BeginFunc(ctx, app, func(tx pgx.Tx) (err error) {
		binding, err = activationlock.ReadServerBinding(ctx, tx, f.enrolment, "fixture-business")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	code, err := activationlock.NewServerBypassCode(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer code.Clear()
	id := uuid.New()
	sealed, err := activationlock.SealServerCode(ctx, f.manager, id, code)
	if err != nil {
		t.Fatal(err)
	}
	owner := activationlock.ServerAdmission{CodeID: id, ConfirmationID: uuid.New(), EnrolmentID: f.enrolment, LinkageServerID: "fixture-business",
		Binding: binding, OwnerUserID: uuid.New(), OwnerSessionID: uuid.New(), Sealed: sealed}
	setting := owner
	setting.OwnerUserID, setting.OwnerSessionID, setting.SettingRevision = uuid.Nil, uuid.Nil, 1
	rollback := errors.New("roll the admission back")
	// admit reports what the database answered and keeps nothing.
	admit := func(a activationlock.ServerAdmission, prepare string) error {
		t.Helper()
		var admitted error
		err := pgx.BeginFunc(ctx, f.h.MigrationPool(), func(tx pgx.Tx) error {
			if prepare != "" {
				if _, err := tx.Exec(ctx, prepare); err != nil {
					t.Fatalf("%s: %v", prepare, err)
				}
			}
			_, admitted = activationlock.AdmitServerCode(ctx, tx, a)
			return rollback
		})
		if !errors.Is(err, rollback) {
			t.Fatal(err)
		}
		return admitted
	}
	for name, change := range map[string]struct {
		mutate  func(*activationlock.ServerAdmission)
		prepare string
	}{
		"generation":         {mutate: func(a *activationlock.ServerAdmission) { a.Binding.AuthenticationGeneration = uuid.New() }},
		"credential version": {mutate: func(a *activationlock.ServerAdmission) { a.Binding.ADECredentialVersion = uuid.New() }},
		"serial":             {mutate: func(a *activationlock.ServerAdmission) { a.Binding.Serial = "SYNTHETIC-OTHER" }},
		"business server":    {mutate: func(a *activationlock.ServerAdmission) { a.LinkageServerID = "fixture-other" }},
		"unlinked":           {prepare: `UPDATE apple_business_org_devices SET linked_server_id='fixture-other'`},
		"Mac family":         {prepare: `UPDATE apple_business_org_devices SET product_family='Mac'`},
		"stale listing":      {prepare: `UPDATE apple_business_sync_state SET pass_generation=2,listing_complete_generation=2`},
		"unsupervised":       {prepare: `UPDATE mdm_enrolments SET supervised=false`},
		"not automated":      {prepare: `UPDATE mdm_enrolments SET ade=false`},
	} {
		for authority, a := range map[string]activationlock.ServerAdmission{"owner": owner, "setting": setting} {
			if change.mutate != nil {
				change.mutate(&a)
			}
			if err := admit(a, change.prepare); !errors.Is(err, activationlock.ErrServerBindingStale) {
				t.Errorf("%s: %s admission: %v, want a stale binding refusal", name, authority, err)
			}
		}
	}
	for name, prepare := range map[string]string{
		"setting off":          `UPDATE runtime_settings SET value='false'::jsonb WHERE key='mdm.ade.activationLock'`,
		"setting saved again":  `UPDATE runtime_settings SET revision=revision+1 WHERE key='mdm.ade.activationLock'`,
		"setting never saved":  `DELETE FROM runtime_settings WHERE key='mdm.ade.activationLock'`,
		"left Setup Assistant": `UPDATE mdm_setup_assistant_states SET awaiting_configuration=false`,
		"earlier enrolment":    `UPDATE mdm_setup_assistant_states SET hold_authentication_generation=gen_random_uuid()`,
		"hold closed":          `UPDATE mdm_setup_assistant_states SET activation_lock_closed_generation=hold_authentication_generation`,
		"hold a day old":       `UPDATE mdm_setup_assistant_states SET hold_started_at=clock_timestamp()-interval '25 hours'`,
		"release queued": `WITH command AS (INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES(gen_random_uuid(),gen_random_uuid()::text,'DeviceConfigured','x',clock_timestamp()+interval '1 day') RETURNING id)
 INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT gen_random_uuid(),e.id,command.id,1,'queued' FROM command,mdm_enrolments e`,
		"migration released": `INSERT INTO mdm_ade_managed_migrations(challenge_sha256,authentication_generation,apple_deadline,enrolment_id,activated_at,release_outcome,release_command_uuid,released_at)
 SELECT b.challenge_sha256,s.hold_authentication_generation,now(),s.enrolment_id,now(),'ready',gen_random_uuid(),now() FROM mdm_setup_assistant_states s JOIN mdm_ade_enrolment_bridges b ON b.actual_enrolment_id=s.enrolment_id`,
	} {
		if err := admit(setting, prepare); !errors.Is(err, activationlock.ErrServerBindingStale) {
			t.Errorf("%s: setting admission: %v, want a refusal", name, err)
		}
		if err := admit(owner, prepare); err != nil {
			t.Errorf("%s: the setting's rule refused an owner: %v", name, err)
		}
	}
	mixed := setting
	mixed.OwnerUserID = uuid.New()
	if err := admit(mixed, ""); !errors.Is(err, activationlock.ErrInvalid) {
		t.Errorf("an admission naming both authorities: %v", err)
	}
	if err := admit(setting, ""); err != nil {
		t.Fatalf("control: the unchanged admission was refused: %v", err)
	}
}
