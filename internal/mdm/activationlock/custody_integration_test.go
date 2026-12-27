package activationlock_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// bypassSentinel is shaped like Apple's dash-grouped code and is searched for
// in every durable and observable copy after a round trip.
const bypassSentinel = "SNTL7-ALBYP-ASS0-C0DE-NOT0-LEAK" //nolint:gosec // Test sentinel, not a credential.

type fixture struct {
	h         *testdb.Harness
	manager   *brewcrypto.InstanceDEKManager
	owner     auth.Session
	enrolment uuid.UUID
	device    string
}

type revealUser struct {
	session auth.Session
}

func digest32(domain string, id uuid.UUID) []byte {
	sum := sha256.Sum256(append([]byte(domain), id[:]...))
	return sum[:]
}

// addUser creates an active user with a live general session signed in through
// the provider.
func (f fixture) addUser(t *testing.T, role string) revealUser {
	t.Helper()
	user, session := uuid.New(), uuid.New()
	f.exec(t, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
	f.exec(t, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, user, digest32("token", session), digest32("csrf", session))
	testdb.SignIn(context.Background(), t, f.h.MigrationPool(), session)
	return revealUser{session: auth.Session{ID: session.String(), UserID: user.String(), Scope: auth.GeneralSession}}
}

func (f fixture) service() *activationlock.Service {
	return activationlock.NewService(f.h.ApplicationPool(), f.manager, audit.NewPostgresAppender())
}

// reveal reads the code back on the user's shared step-up window.
func (f fixture) reveal(t *testing.T, service *activationlock.Service, user revealUser, reason string) (activationlock.Reveal, error) {
	t.Helper()
	return service.RevealInWindow(context.Background(), user.session, f.enrolment, reason)
}

func newFixture(t *testing.T, platform string) fixture {
	t.Helper()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	var instance string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x47}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	f := fixture{h: h, manager: manager, enrolment: uuid.New(), device: "albypass-" + uuid.NewString()}
	f.owner = f.addUser(t, "owner").session
	family, osName := "iPhone", "iOS"
	if platform == "macos" {
		family, osName = "Mac", "macOS"
	}
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,$2,$3,$4,'26.1')`, f.device, platform, family, osName)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, f.enrolment, f.device)
	f.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, f.enrolment)
	return f
}

func (f fixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := f.h.MigrationPool().QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f fixture) generation(t *testing.T) string {
	t.Helper()
	var generation string
	if err := f.h.MigrationPool().QueryRow(context.Background(), `SELECT authentication_generation::text FROM mdm_devices WHERE device_channel_id=$1`, f.device).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	return generation
}

func (f fixture) custody(t *testing.T) string {
	t.Helper()
	var state string
	if err := f.h.MigrationPool().QueryRow(context.Background(), `SELECT state FROM mdm_activation_lock_custody WHERE device_channel_id=$1`, f.device).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

// deliver hands the queued fetch to the device and answers it with raw.
func (f fixture) deliver(t *testing.T, queue *mdmcommand.PostgresQueue, code string) string {
	t.Helper()
	ctx := context.Background()
	reply, err := queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.RequestType != activationlock.RequestType {
		t.Fatalf("fetch not delivered: reply=%+v err=%v", reply, err)
	}
	answer := map[string]any{"CommandUUID": reply.Command.UUID, "Status": "Acknowledged", "UDID": f.device, "ActivationLockBypassCode": code}
	raw, err := plist.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{CommandUUID: reply.Command.UUID, Status: "Acknowledged", Raw: raw}); err != nil {
		t.Fatal(err)
	}
	return reply.Command.UUID
}

func TestSweepFetchesWithinWindowAndNeverDuplicatesAnOpenFetch(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx := context.Background()
	now := time.Now().UTC()
	result, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now)
	if err != nil || result.Watched != 1 || result.Requested != 1 || result.Missed != 0 {
		t.Fatalf("first sweep=%+v err=%v", result, err)
	}
	if f.custody(t) != "pending" {
		t.Fatal("custody is not pending")
	}
	var expires time.Time
	var windowEnds time.Time
	if err = f.h.MigrationPool().QueryRow(ctx, `SELECT m.expires_at,c.window_ends_at FROM mdm_commands m JOIN mdm_activation_lock_custody c ON c.last_command_id=m.id WHERE m.request_type='ActivationLockBypassCode'`).Scan(&expires, &windowEnds); err != nil {
		t.Fatal(err)
	}
	if !expires.Equal(windowEnds) {
		t.Fatalf("iPhone fetch outlives its window: expires=%s window=%s", expires, windowEnds)
	}
	// An open fetch, and a recent closed one, are not repeated.
	again, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now.Add(7*time.Hour))
	if err != nil || again.Requested != 0 || again.Watched != 0 {
		t.Fatalf("open fetch duplicated: %+v err=%v", again, err)
	}
	f.exec(t, `UPDATE mdm_enrolment_queue SET state='failed'`)
	if r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now.Add(time.Hour)); err != nil || r.Requested != 0 {
		t.Fatalf("retry before interval: %+v err=%v", r, err)
	}
	if r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now.Add(activationlock.RetryInterval+time.Minute)); err != nil || r.Requested != 1 {
		t.Fatalf("retry after interval: %+v err=%v", r, err)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_commands WHERE request_type='ActivationLockBypassCode'`); n != 2 {
		t.Fatalf("fetch commands=%d", n)
	}
}

func TestSweepSkipsIneligibleTargets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, sql string }{
		{"unsupervised", `UPDATE mdm_enrolments SET supervised=false`},
		{"unknown supervision", `UPDATE mdm_enrolments SET supervised=NULL`},
		{"User Enrollment", `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device'`},
		{"disabled", `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL`},
		{"checked out", `UPDATE mdm_enrolments SET checked_out=true`},
		{"old macOS", `UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS',os_version='10.14'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "ios")
			f.exec(t, tc.sql)
			result, err := activationlock.Sweep(context.Background(), f.h.ApplicationPool(), time.Now().UTC())
			if err != nil || result != (activationlock.SweepResult{}) {
				t.Fatalf("ineligible target swept: %+v err=%v", result, err)
			}
			if n := f.count(t, `SELECT count(*) FROM mdm_activation_lock_custody`) + f.count(t, `SELECT count(*) FROM mdm_commands`); n != 0 {
				t.Fatalf("ineligible target has %d custody or command rows", n)
			}
		})
	}
}

// The alarm fires exactly once when the retrieval window closes without an
// escrowed code, under a controlled clock, and reaches the notification
// bridge as an audit fact that carries no code.
func TestMissedWindowAlarmsOnceUnderControlledClock(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx := context.Background()
	now := time.Now().UTC()
	if r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now); err != nil || r.Missed != 0 {
		t.Fatalf("open window alarmed: %+v err=%v", r, err)
	}
	if r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now.Add(activationlock.RetrievalWindow-time.Hour)); err != nil || r.Missed != 0 {
		t.Fatalf("alarm before window end: %+v err=%v", r, err)
	}
	late := now.Add(activationlock.RetrievalWindow + time.Hour)
	r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), late)
	if err != nil || r.Missed != 1 || r.Requested != 0 {
		t.Fatalf("missed window did not alarm once: %+v err=%v", r, err)
	}
	if f.custody(t) != "missed" {
		t.Fatal("custody not missed")
	}
	var actor *uuid.UUID
	var subject uuid.UUID
	var data string
	if err = f.h.MigrationPool().QueryRow(ctx, `SELECT actor_user_id,subject_id,data::text FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-missed'`).Scan(&actor, &subject, &data); err != nil {
		t.Fatal(err)
	}
	if actor != nil || subject != f.enrolment || !strings.Contains(data, `"platform": "ios"`) || !strings.Contains(data, "windowEndsAt") {
		t.Fatalf("alarm audit actor=%v subject=%s data=%s", actor, subject, data)
	}
	if n := f.count(t, `SELECT count(*) FROM outbox_events WHERE payload::text LIKE '%'||(SELECT id::text FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-missed')||'%'`); n != 1 {
		t.Fatalf("alarm did not wake the audit notification bridge: outbox=%d", n)
	}
	for _, later := range []time.Duration{2 * time.Hour, 72 * time.Hour} {
		if r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), late.Add(later)); err != nil || r.Missed != 0 || r.Requested != 0 {
			t.Fatalf("alarm repeated or iPhone fetched after window: %+v err=%v", r, err)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-missed'`); n != 1 {
		t.Fatalf("alarms=%d", n)
	}
}

// A Mac first seen past its window is baselined without an alarm and is still
// asked: a Mac's code is not documented to expire.
func TestMacFirstSeenPastWindowIsBaselinedAndStillAsked(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "macos")
	ctx := context.Background()
	late := time.Now().UTC().Add(activationlock.RetrievalWindow + time.Hour)
	r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), late)
	if err != nil || r.Baselined != 1 || r.Missed != 0 || r.Requested != 1 {
		t.Fatalf("Mac sweep=%+v err=%v", r, err)
	}
}

// A Mac is asked with exponential backoff and stops in the
// single terminal state exhausted after MacMaxAttempts unanswered fetches.
func TestMacBackoffScheduleAndTerminalState(t *testing.T) {
	t.Parallel()
	want := []time.Duration{0, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour, 48 * time.Hour, 96 * time.Hour, 168 * time.Hour, 168 * time.Hour, 168 * time.Hour}
	for attempts, delay := range want {
		if got := activationlock.MacRetryDelay(attempts); got != delay {
			t.Fatalf("MacRetryDelay(%d)=%s want %s", attempts, got, delay)
		}
	}
	f := newFixture(t, "macos")
	ctx := context.Background()
	clock := time.Now().UTC()
	var asked []time.Time
	for pass := 0; pass < 1000 && len(asked) <= activationlock.MacMaxAttempts; pass++ {
		r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), clock)
		if err != nil {
			t.Fatal(err)
		}
		if r.Requested == 1 {
			asked = append(asked, clock)
			f.exec(t, `UPDATE mdm_enrolment_queue SET state='failed'`)
		}
		if r.Exhausted == 1 {
			break
		}
		clock = clock.Add(time.Hour)
	}
	if len(asked) != activationlock.MacMaxAttempts {
		t.Fatalf("Mac asked %d times, want %d", len(asked), activationlock.MacMaxAttempts)
	}
	for i := 1; i < len(asked); i++ {
		gap := asked[i].Sub(asked[i-1])
		if gap < activationlock.MacRetryDelay(i) || gap > activationlock.MacRetryDelay(i)+time.Hour {
			t.Fatalf("gap before attempt %d = %s, want %s", i+1, gap, activationlock.MacRetryDelay(i))
		}
	}
	var state string
	if err := f.h.MigrationPool().QueryRow(ctx, `SELECT state FROM mdm_activation_lock_custody`).Scan(&state); err != nil || state != "exhausted" {
		t.Fatalf("terminal state=%q err=%v", state, err)
	}
	if r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), clock.Add(30*24*time.Hour)); err != nil || r.Requested != 0 {
		t.Fatalf("exhausted Mac asked again: %+v err=%v", r, err)
	}
	// A new Authenticate restarts an exhausted Mac: it begins a new enrolment,
	// which can have a new code.
	if _, err := mdmdb.New(f.h.ApplicationPool()).RotateMDMAuthenticationGeneration(ctx, f.device); err != nil {
		t.Fatal(err)
	}
	if r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), clock.Add(31*24*time.Hour)); err != nil || r.Requested != 1 || r.Missed != 0 || r.Baselined != 0 {
		t.Fatalf("exhausted Mac not restarted by a new Authenticate: %+v err=%v", r, err)
	}
	if state := f.custody(t); state != "pending" {
		t.Fatalf("restarted Mac custody=%q", state)
	}
	if n := f.count(t, `SELECT fetch_attempts FROM mdm_activation_lock_custody`); n != 1 {
		t.Fatalf("restarted Mac attempts=%d", n)
	}
}

func TestEscrowRevealRoundTripLeaksNothing(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx := context.Background()
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithActivationLockCustody(f.manager)
	commandUUID := f.deliver(t, queue, bypassSentinel)
	if f.custody(t) != "escrowed" {
		t.Fatal("custody not escrowed")
	}
	if r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), time.Now().UTC().Add(activationlock.RetrievalWindow+time.Hour)); err != nil || r.Missed != 0 || r.Requested != 0 {
		t.Fatalf("escrowed device alarmed or refetched: %+v err=%v", r, err)
	}
	// The code exists only as ciphertext: no result copy, audit row, outbox
	// payload, receipt or custody column holds it.
	sentinel := []byte(bypassSentinel)
	for _, query := range []string{
		`SELECT raw_payload FROM mdm_command_results`,
		`SELECT raw_payload FROM mdm_command_result_history`,
		`SELECT convert_to(data::text,'UTF8') FROM audit_events`,
		`SELECT convert_to(payload::text,'UTF8') FROM outbox_events`,
		`SELECT ciphertext FROM mdm_activation_lock_bypass_escrow`,
		`SELECT convert_to(row_to_json(c)::text,'UTF8') FROM mdm_activation_lock_custody c`,
	} {
		rows, err := f.h.MigrationPool().Query(ctx, query)
		if err != nil {
			t.Fatal(query, err)
		}
		for rows.Next() {
			var value []byte
			if err := rows.Scan(&value); err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(value, sentinel) || bytes.Contains(value, []byte("ALBYP")) {
				rows.Close()
				t.Fatalf("bypass code leaked through %q", query)
			}
		}
		rows.Close()
	}
	var redacted []byte
	if err := f.h.MigrationPool().QueryRow(ctx, `SELECT raw_payload FROM mdm_command_results`).Scan(&redacted); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(redacted, []byte("activation-lock.bypass-code")) || bytes.Contains(redacted, []byte("<key>ActivationLockBypassCode</key>")) {
		t.Fatalf("result copy not redacted: %s", redacted)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-escrowed' AND actor_user_id IS NULL AND subject_id=$1 AND data->>'commandUuid'=$2`, f.enrolment, commandUUID); n != 1 {
		t.Fatalf("escrow audit=%d", n)
	}

	service := f.service()
	owner := revealUser{session: f.owner}
	revealed, err := f.reveal(t, service, owner, "device_recovery")
	if err != nil || revealed.BypassCode != bypassSentinel || revealed.EnrolmentID != f.enrolment || !revealed.EscrowCurrent {
		t.Fatalf("reveal=%+v err=%v", revealed, err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-revealed' AND actor_user_id::text=$1 AND subject_id=$2 AND data->>'reasonCode'='device_recovery' AND data->>'stepUp'='step-up-window' AND data->'escrowGeneration'='null'::jsonb AND data->'escrowCurrent'='true'::jsonb`, f.owner.UserID, f.enrolment); n != 1 {
		t.Fatalf("reveal audit=%d", n)
	}
	for _, reason := range []string{"", "because", bypassSentinel, "Device_Recovery"} {
		if got, err := service.RevealInWindow(ctx, f.owner, f.enrolment, reason); !errors.Is(err, activationlock.ErrInvalid) || got.BypassCode != "" {
			t.Fatalf("reveal with reason %q: %+v err=%v", reason, got, err)
		}
	}
	// Custody outlives the enrolment: a checked-out, disabled device on a
	// retired channel can still be unlocked.
	f.exec(t, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,checked_out=true`)
	if again, err := f.reveal(t, service, owner, "user_locked_out"); err != nil || again.BypassCode != bypassSentinel {
		t.Fatalf("reveal after unenrolment=%+v err=%v", again, err)
	}

	// A different non-empty code replaces the old one; an empty answer never
	// clears custody.
	f.exec(t, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='com.apple.mgmt.test',push_magic='magic',token_hex='aa',checked_out=false`)
	f.exec(t, `UPDATE mdm_activation_lock_custody SET state='pending',last_requested_at=NULL,last_command_id=NULL`)
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	f.deliver(t, queue, "")
	if again, err := f.reveal(t, service, owner, "device_recovery"); err != nil || again.BypassCode != bypassSentinel {
		t.Fatalf("empty answer cleared custody: %+v err=%v", again, err)
	}
}

func TestPolicyRequiresEscrowBeforeAllowingUserActivationLock(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx := context.Background()
	service := activationlock.NewService(f.h.ApplicationPool(), f.manager, audit.NewPostgresAppender())
	if _, err := service.SetPolicy(ctx, f.owner, f.enrolment, true, "albypass-policy-0001"); !errors.Is(err, activationlock.ErrConflict) {
		t.Fatalf("allowed without escrow: %v", err)
	}
	disallow, err := service.SetPolicy(ctx, f.owner, f.enrolment, false, "albypass-policy-0002")
	if err != nil || disallow.State != "queued" || disallow.AllowedWhileSupervised {
		t.Fatalf("disallow=%+v err=%v", disallow, err)
	}
	f.exec(t, `UPDATE mdm_enrolment_queue SET state='acknowledged'`)
	if _, err = activationlock.Sweep(ctx, f.h.ApplicationPool(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithActivationLockCustody(f.manager)
	f.deliver(t, queue, bypassSentinel)
	allow, err := service.SetPolicy(ctx, f.owner, f.enrolment, true, "albypass-policy-0003")
	if err != nil || !allow.AllowedWhileSupervised {
		t.Fatalf("allow=%+v err=%v", allow, err)
	}
	var wire []byte
	if err = f.h.MigrationPool().QueryRow(ctx, `SELECT raw_payload FROM mdm_commands WHERE command_uuid=$1 AND requested_by_user_id=$2 AND request_authority='secret-owner'`, allow.CommandUUID.String(), f.owner.UserID).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Command struct {
			RequestType string
			Settings    []struct {
				Item       string
				MDMOptions map[string]any
			}
		}
	}
	if err = plist.Unmarshal(wire, &payload); err != nil || payload.Command.RequestType != "Settings" || len(payload.Command.Settings) != 1 || payload.Command.Settings[0].Item != "MDMOptions" || payload.Command.Settings[0].MDMOptions["ActivationLockAllowedWhileSupervised"] != true || len(payload.Command.Settings[0].MDMOptions) != 1 {
		t.Fatalf("policy wire=%+v err=%v", payload, err)
	}
	if replay, err := service.SetPolicy(ctx, f.owner, f.enrolment, true, "albypass-policy-0003"); err != nil || replay != allow {
		t.Fatalf("replay=%+v err=%v", replay, err)
	}
	if _, err = service.SetPolicy(ctx, f.owner, f.enrolment, false, "albypass-policy-0003"); !errors.Is(err, activationlock.ErrConflict) {
		t.Fatalf("changed replay: %v", err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.policy-requested'`); n != 2 {
		t.Fatalf("policy audits=%d", n)
	}
	f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day'`)
	if _, err = service.SetPolicy(ctx, f.owner, f.enrolment, false, "albypass-policy-0004"); !errors.Is(err, activationlock.ErrForbidden) {
		t.Fatalf("stale policy change: %v", err)
	}
	f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp(); UPDATE mdm_enrolments SET supervised=false`)
	if _, err = service.SetPolicy(ctx, f.owner, f.enrolment, false, "albypass-policy-0005"); !errors.Is(err, activationlock.ErrIneligible) {
		t.Fatalf("unsupervised policy change: %v", err)
	}
}

// More refused candidates than sixteen pages, all older than the eligible device,
// must not starve it: the scans page across the fleet.
func TestSweepIsNotStarvedByRefusedCandidates(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	f.exec(t, `UPDATE mdm_enrolments SET created_at=clock_timestamp()`)
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version)
SELECT 'refused-'||n,'macos','Mac','macOS','10.14' FROM generate_series(1,4400) n`)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally,created_at)
SELECT gen_random_uuid(),'refused-'||n,'refused-'||n,'device',true,true,'com.apple.mgmt.test','magic','aa',1,clock_timestamp()-interval '1 hour' FROM generate_series(1,4400) n`)
	result, err := activationlock.Sweep(context.Background(), f.h.ApplicationPool(), time.Now().UTC())
	if err != nil || result.Watched != 1 || result.Requested != 1 {
		t.Fatalf("eligible device starved: %+v err=%v", result, err)
	}
}

// A personal Settings command changes policy. The system owns the bypass
// fetch and the code remains in custody throughout a policy change.
func TestClosedPolicyPreservesBypassCode(t *testing.T) {
	for _, expiry := range []bool{false, true} {
		f := newFixture(t, "ios")
		other := f.addUser(t, "owner")
		ctx := t.Context()
		sweep := func() {
			t.Helper()
			if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
		}
		sweep()
		q := mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithActivationLockCustody(f.manager)
		fetch := f.deliver(t, q, bypassSentinel)
		if f.count(t, `SELECT count(*) FROM mdm_commands WHERE command_uuid=$1 AND requested_by_user_id IS NULL AND agent_use_id IS NULL`, fetch) != 1 {
			t.Fatal("personal fetch")
		}
		svc := f.service()
		r, err := svc.SetPolicy(ctx, f.owner, f.enrolment, true, "activation-policy-1")
		if err != nil {
			t.Fatal(err)
		}
		idle := func() *mdmcommand.QueueCommand {
			t.Helper()
			reply, err := q.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil {
				t.Fatal(err)
			}
			return reply.Command
		}
		if idle() == nil {
			t.Fatal("missing policy")
		}
		f.exec(t, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, f.owner.UserID)
		if idle() != nil {
			t.Fatal("repeat")
		}
		sweep()
		if _, err = svc.SetPolicy(ctx, other.session, f.enrolment, false, "activation-policy-2"); err != nil {
			t.Fatal(err)
		}
		if expiry {
			f.exec(t, `UPDATE mdm_commands SET expires_at=now()-interval '1 minute' WHERE command_uuid=$1`, r.CommandUUID.String())
			if _, err = q.ParkExpired(ctx); err != nil {
				t.Fatal(err)
			}
		} else {
			wire := r.CommandUUID.String()
			raw, err := plist.Marshal(map[string]any{"CommandUUID": wire, "Status": "Acknowledged", "UDID": f.device})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = q.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{CommandUUID: wire, Status: "Acknowledged", Raw: raw}); err != nil {
				t.Fatal(err)
			}
		}
		if f.custody(t) != "escrowed" {
			t.Fatal("policy changed bypass custody")
		}
	}
}
