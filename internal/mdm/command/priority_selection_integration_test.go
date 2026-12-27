//go:build !no_testdb

package command

import (
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/plist"
)

// priorityFixture drives one enrolment on an iPhone, where a DeviceLock with no
// sealed body is deliverable as queued.
type priorityFixture struct {
	t     *testing.T
	ctx   context.Context
	queue *PostgresQueue
	id    uuid.UUID
	exec  func(sql string, args ...any)
	count func(sql string, args ...any) int
	state func(commandUUID string) (string, int)
}

func newPriorityFixture(ctx context.Context, t *testing.T, seed func(deviceID string) (uuid.UUID, *PostgresQueue, priorityDB), deviceID string) *priorityFixture {
	t.Helper()
	id, queue, db := seed(deviceID)
	fixture := &priorityFixture{t: t, ctx: ctx, queue: queue, id: id}
	fixture.exec = func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	fixture.count = func(sql string, args ...any) int {
		t.Helper()
		var count int
		if err := db.QueryRow(ctx, sql, args...).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	fixture.state = func(commandUUID string) (string, int) {
		t.Helper()
		var state string
		var attempts int
		if err := db.QueryRow(ctx, `SELECT q.state,q.attempts FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.command_uuid=$2`, id, commandUUID).Scan(&state, &attempts); err != nil {
			t.Fatal(err)
		}
		return state, attempts
	}
	fixture.exec(`UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='26.0' WHERE device_channel_id=$1`, deviceID)
	return fixture
}

func (f *priorityFixture) enqueue(requestType string) string {
	f.t.Helper()
	commandUUID := uuid.NewString()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": requestType}})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.queue.Enqueue(f.ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: f.id, UUID: commandUUID, RequestType: requestType, Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		f.t.Fatalf("enqueue %s: %v", requestType, err)
	}
	return commandUUID
}

func (f *priorityFixture) pollExpect(want string) {
	f.t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, f.id, Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.UUID != want {
		f.t.Fatalf("idle poll offered %s, error = %v; want command %s", describeOffered(reply), err, want)
	}
}

func (f *priorityFixture) deferCommand(commandUUID string) {
	f.t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, f.id, Result{Status: "NotNow", CommandUUID: commandUUID, Raw: f.result(commandUUID, "NotNow")})
	if err != nil || !reply.EndSession || reply.Command != nil || len(reply.Body) != 0 {
		f.t.Fatalf("NotNow reply offered %s, end session %t, %d body bytes, error = %v; want a zero-byte session end", describeOffered(reply), reply.EndSession, len(reply.Body), err)
	}
}

func (f *priorityFixture) acknowledgeExpect(commandUUID, want string) {
	f.t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, f.id, Result{Status: "Acknowledged", CommandUUID: commandUUID, Raw: f.result(commandUUID, "Acknowledged")})
	if err != nil || reply.Command == nil || reply.Command.UUID != want {
		f.t.Fatalf("after acknowledgement offered %s, error = %v; want command %s", describeOffered(reply), err, want)
	}
}

func (f *priorityFixture) result(commandUUID, status string) []byte {
	f.t.Helper()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": status, "UDID": "priority-device"})
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func (f *priorityFixture) clearWake() {
	f.t.Helper()
	f.exec(`DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1`, f.id)
}

func (f *priorityFixture) wakes() int {
	f.t.Helper()
	return f.count(`SELECT count(*) FROM mdm_push_dispatch WHERE enrolment_id=$1`, f.id)
}

// priorityDB is the application pool the fixture uses.
type priorityDB = *pgxpool.Pool

func startPriorityHarness(ctx context.Context, t *testing.T) func(string) (uuid.UUID, *PostgresQueue, priorityDB) {
	t.Helper()
	h := startCommandSchema(t)
	return func(deviceID string) (uuid.UUID, *PostgresQueue, priorityDB) {
		t.Helper()
		return seedQueueEnrolment(ctx, t, h, deviceID), NewPostgresQueue(h.ApplicationPool()), h.ApplicationPool()
	}
}

// The set is a decision about irreversible commands, so it is pinned exactly:
// a test that only exercised members could not notice an extra one.
func TestPriorityRequestTypesAreExactlyLockEraseAndLostMode(t *testing.T) {
	got := slices.Sorted(slices.Values(priorityRequestTypes))
	want := []string{"DeviceLock", "EnableLostMode", "EraseDevice"}
	if !slices.Equal(got, want) {
		t.Fatalf("priority request types = %v, want %v", got, want)
	}
}

func TestPriorityCommandPassesDeferredHead(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	seed := startPriorityHarness(ctx, t)
	for _, requestType := range []string{"EraseDevice", "DeviceLock", "EnableLostMode"} {
		for _, queuedBeforeNotNow := range []bool{false, true} {
			name := requestType + "/queued after NotNow"
			if queuedBeforeNotNow {
				name = requestType + "/queued before NotNow"
			}
			t.Run(name, func(t *testing.T) {
				device := "priority-pass-" + requestType
				if queuedBeforeNotNow {
					device += "-before"
				}
				f := newPriorityFixture(ctx, t, seed, device)
				head := f.enqueue("DeviceInformation")
				f.pollExpect(head)
				var urgent string
				if queuedBeforeNotNow {
					urgent = f.enqueue(requestType)
				}
				f.clearWake()
				f.deferCommand(head)
				if queuedBeforeNotNow {
					// NotNow ended the session: the urgent command was not sent in
					// it, and its wake survives so the device polls again for it.
					if state, attempts := f.state(urgent); state != "queued" || attempts != 0 {
						t.Fatalf("urgent command after NotNow: state %q, attempts %d", state, attempts)
					}
					if got := f.wakes(); got != 1 {
						t.Fatalf("push wake count after NotNow = %d, want 1", got)
					}
				} else {
					urgent = f.enqueue(requestType)
				}
				f.pollExpect(urgent)
				if state, attempts := f.state(head); state != "queued" || attempts != 1 {
					t.Fatalf("deferred head while urgent is out: state %q, attempts %d", state, attempts)
				}
				f.acknowledgeExpect(urgent, head)
			})
		}
	}
}

// An outstanding command stays ahead of a priority command queued after it was
// sent, so a retry or concurrent Idle poll never opens a second one.
func TestPriorityCommandDoesNotPassAnInflightCommand(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	seed := startPriorityHarness(ctx, t)
	for _, requestType := range []string{"EraseDevice", "DeviceLock", "EnableLostMode"} {
		t.Run(requestType, func(t *testing.T) {
			f := newPriorityFixture(ctx, t, seed, "priority-inflight-"+requestType)
			sent := f.enqueue("DeviceInformation")
			f.pollExpect(sent)
			urgent := f.enqueue(requestType)
			f.pollExpect(sent)
			if state, attempts := f.state(urgent); state != "queued" || attempts != 0 {
				t.Fatalf("urgent command beside an outstanding one: state %q, attempts %d", state, attempts)
			}
			f.acknowledgeExpect(sent, urgent)
		})
	}
}

func TestPrioritySelectionKeepsOrdinaryOrder(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	seed := startPriorityHarness(ctx, t)
	t.Run("two ordinary commands stay in enqueue order", func(t *testing.T) {
		f := newPriorityFixture(ctx, t, seed, "priority-fifo")
		first, second := f.enqueue("DeviceInformation"), f.enqueue("SecurityInfo")
		f.pollExpect(first)
		f.deferCommand(first)
		f.pollExpect(first)
		reply, err := f.queue.ReportAndNext(ctx, f.id, Result{Status: "Acknowledged", CommandUUID: first, Raw: f.result(first, "Acknowledged")})
		if err != nil || reply.Command == nil || reply.Command.UUID != second {
			t.Fatalf("after first offered %s, error = %v; want %s", describeOffered(reply), err, second)
		}
	})
	for _, requestType := range []string{"DisableLostMode", "DeviceLocation", "PlayLostModeSound"} {
		t.Run(requestType+" does not pass a deferred head", func(t *testing.T) {
			f := newPriorityFixture(ctx, t, seed, "priority-ordinary-"+requestType)
			head := f.enqueue("DeviceInformation")
			f.pollExpect(head)
			f.deferCommand(head)
			f.enqueue(requestType)
			f.pollExpect(head)
		})
	}
	t.Run("priority commands keep enqueue order among themselves", func(t *testing.T) {
		f := newPriorityFixture(ctx, t, seed, "priority-among")
		head := f.enqueue("DeviceInformation")
		f.pollExpect(head)
		f.deferCommand(head)
		lock, erase := f.enqueue("DeviceLock"), f.enqueue("EraseDevice")
		f.pollExpect(lock)
		f.acknowledgeExpect(lock, erase)
	})
}

// Enable after Disable is the one pair in the set whose order changes the
// outcome: delivered the other way round, the device ends out of Lost Mode
// although the owner's last instruction put it in.
func TestEnableLostModeDoesNotPassOlderDisable(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	seed := startPriorityHarness(ctx, t)
	t.Run("selection", func(t *testing.T) {
		f := newPriorityFixture(ctx, t, seed, "priority-disable-enable")
		disable := f.enqueue("DisableLostMode")
		f.pollExpect(disable)
		f.deferCommand(disable)
		enable := f.enqueue("EnableLostMode")
		f.pollExpect(disable)
		f.acknowledgeExpect(disable, enable)
	})
	t.Run("an Enable older than the Disable still passes a deferred head", func(t *testing.T) {
		f := newPriorityFixture(ctx, t, seed, "priority-enable-disable")
		head := f.enqueue("DeviceInformation")
		f.pollExpect(head)
		f.deferCommand(head)
		enable := f.enqueue("EnableLostMode")
		disable := f.enqueue("DisableLostMode")
		f.pollExpect(enable)
		f.acknowledgeExpect(enable, head)
		f.acknowledgeExpect(head, disable)
	})
	t.Run("a deferred Disable leaves no wake for the Enable held behind it", func(t *testing.T) {
		f := newPriorityFixture(ctx, t, seed, "priority-disable-wake")
		disable := f.enqueue("DisableLostMode")
		f.pollExpect(disable)
		f.enqueue("EnableLostMode")
		f.clearWake()
		f.deferCommand(disable)
		if got := f.wakes(); got != 0 {
			t.Fatalf("push wake count = %d, want 0", got)
		}
	})
}

func TestDeferredPriorityCommandLeavesNoWake(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	seed := startPriorityHarness(ctx, t)
	f := newPriorityFixture(ctx, t, seed, "priority-deferred-wake")
	erase := f.enqueue("EraseDevice")
	f.pollExpect(erase)
	f.enqueue("DeviceInformation")
	f.clearWake()
	f.deferCommand(erase)
	if got := f.wakes(); got != 0 {
		t.Fatalf("push wake count = %d, want 0: the deferred Erase still leads", got)
	}
}

// A release that outlived the profile hold bound must not wait behind a
// profile command the device keeps deferring: the hold's advertised bound would
// otherwise stretch to that command's lifetime. Inside the bound, or without a
// current hold, DeviceConfigured keeps its place so setup commands go first.
func TestOverdueDeviceConfiguredPassesDeferredHead(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	seed := startPriorityHarness(ctx, t)
	overdue := time.Now().Add(-(mdmboundary.DeviceConfiguredHoldBound + time.Minute))
	recent := time.Now().Add(-time.Minute)
	for _, tc := range []struct {
		name       string
		startedAt  time.Time
		awaiting   bool
		generation string
		passes     bool
	}{
		{"hold past the bound", overdue, true, "d.authentication_generation", true},
		{"hold inside the bound", recent, true, "d.authentication_generation", false},
		{"no longer awaiting", overdue, false, "d.authentication_generation", false},
		{"hold from an earlier authentication generation", overdue, true, "gen_random_uuid()", false},
	} {
		for _, queuedBeforeNotNow := range []bool{false, true} {
			name := tc.name + "/queued after NotNow"
			if queuedBeforeNotNow {
				name = tc.name + "/queued before NotNow"
			}
			t.Run(name, func(t *testing.T) {
				device := "overdue-release-" + uuid.NewString()
				f := newPriorityFixture(ctx, t, seed, device)
				f.exec(`INSERT INTO mdm_setup_assistant_states(enrolment_id,awaiting_configuration,observed_at,hold_started_at,hold_authentication_generation)
					SELECT e.id,$2,now(),$3,`+tc.generation+`
					FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id WHERE e.id=$1`, f.id, tc.awaiting, tc.startedAt)
				head := f.enqueue("InstallProfile")
				f.pollExpect(head)
				var release string
				if queuedBeforeNotNow {
					release = f.enqueue("DeviceConfigured")
				}
				f.clearWake()
				f.deferCommand(head)
				if queuedBeforeNotNow && tc.passes {
					if got := f.wakes(); got != 1 {
						t.Fatalf("push wake count after NotNow = %d, want 1: the overdue release is waiting to pass the deferred head", got)
					}
				}
				if !queuedBeforeNotNow {
					release = f.enqueue("DeviceConfigured")
				}
				if tc.passes {
					f.pollExpect(release)
					f.acknowledgeExpect(release, head)
					return
				}
				f.pollExpect(head)
			})
		}
	}
}

func TestPersonalCommandChecksEachEnrolmentAgainstTheOperatorGrant(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startCommandSchema(t)
	seed := func(name string) (uuid.UUID, *PostgresQueue, priorityDB) {
		return seedQueueEnrolment(ctx, t, h, name), NewPostgresQueue(h.ApplicationPool()), h.ApplicationPool()
	}
	lab := newPriorityFixture(ctx, t, seed, "lab")
	office := newPriorityFixture(ctx, t, seed, "office")
	owner, actor := uuid.New(), uuid.New()
	lab.exec(`WITH people AS (INSERT INTO users(id,state) VALUES ($1,'active'),($2,'active') RETURNING id)
	 INSERT INTO access_assignments(user_id,role,role_source,limited) SELECT id,CASE WHEN id=$1 THEN 'owner' ELSE 'operator' END,'local',false FROM people`, owner, actor)
	testdb.EnsureIdentity(ctx, t, h.ApplicationPool(), actor)
	testdb.EnrolmentAccessGroup(t, h, owner.String(), actor.String(), lab.id.String())
	lab.exec(`INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES($1,'auditor','local',false)`, actor)
	for _, f := range []*priorityFixture{lab, office} {
		wire := uuid.NewString()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": wire, "Command": map[string]any{"RequestType": "DeviceInformation"}})
		if err != nil {
			t.Fatal(err)
		}
		if err = f.queue.Enqueue(ctx, commandorigin.Personal(actor, uuid.NullUUID{}, authz.MDMRemoteOperations), QueueCommand{EnrolmentID: f.id, UUID: wire, RequestType: "DeviceInformation", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if f == lab {
			f.pollExpect(wire)
			continue
		}
		reply, err := f.queue.ReportAndNext(ctx, f.id, Result{Status: "Idle"})
		if err != nil || reply.Command != nil {
			t.Fatalf("outside lab: %s, %v", describeOffered(reply), err)
		}
		if state, attempts := f.state(wire); state != "cancelled" || attempts != 0 {
			t.Fatalf("office command: %s, attempts %d", state, attempts)
		}
	}
}

func TestSystemCommandHasNoRequester(t *testing.T) {
	ctx := t.Context()
	f := newPriorityFixture(ctx, t, startPriorityHarness(ctx, t), "system-inventory")
	id := f.enqueue("DeviceInformation")
	if f.count(`SELECT count(*) FROM mdm_commands WHERE command_uuid=$1 AND requested_by_user_id IS NULL AND request_authority IS NULL`, id) != 1 {
		t.Fatal("system query acquired a requester")
	}
	f.pollExpect(id)
	f.deferCommand(id)
	f.pollExpect(id)
}
