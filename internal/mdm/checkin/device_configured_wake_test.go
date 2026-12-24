package checkin

import (
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

func TestADEReleaseWakeRestoredAfterNotNow(t *testing.T) {
	t.Parallel()
	f := newADEWakeFixture(t, "InstallProfile")
	f.wakes(1)
	f.deferHead()
	f.wakes(0)
	f.sweep()
	f.wakes(0)
	f.overdue()
	f.sweep()
	f.wakes(1)
	f.sweep()
	f.wakes(1)
	requireDeviceConfigured(f.ctx, t, f.graph, 1, "wake restored without queueing another release")
	var state, status string
	var attempts int
	err := f.graph.f.pool.QueryRow(f.ctx, `SELECT q.state,q.attempts,r.status FROM mdm_enrolment_queue q
JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_command_results r ON r.queue_id=q.id
WHERE q.enrolment_id=$1 AND c.command_uuid=$2`, f.id, f.head).Scan(&state, &attempts, &status)
	if err != nil || state != "queued" || attempts != 1 || status != "NotNow" {
		t.Fatalf("deferred profile: state=%s attempts=%d status=%s err=%v", state, attempts, status, err)
	}
	f.offer(f.release, "DeviceConfigured")
	if reply := f.report("NotNow", f.release); !reply.EndSession {
		t.Fatal("the release did not defer")
	}
	f.wakes(0)
	f.sweep()
	f.wakes(0)
}

func TestADEReleaseWakeFences(t *testing.T) {
	t.Parallel()
	t.Run("older-priority-and-live-in-flight-head", func(t *testing.T) {
		f := newADEWakeFixture(t, "DeviceLock")
		f.deferHead()
		f.wakes(0)
		f.overdue()
		f.sweep()
		f.wakes(0)
		f.offer(f.head, "DeviceLock")
		f.sweep()
		f.wakes(0)
		f.expireHead()
		f.sweep()
		f.wakes(1)
		f.offer(f.release, "DeviceConfigured")
	})
	t.Run("non-priority-in-flight-head", func(t *testing.T) {
		f := newADEWakeFixture(t, "InstallProfile")
		f.deferHead()
		f.wakes(0)
		f.offer(f.head, "InstallProfile") // still pre-bound; takes it back in flight
		f.overdue()
		f.sweep()
		f.wakes(0)
		f.expireHead()
		f.sweep()
		f.wakes(1)
		f.offer(f.release, "DeviceConfigured")
	})
	t.Run("signed-awaiting-clear", func(t *testing.T) {
		f := newADEWakeFixture(t, "InstallProfile")
		f.deferHead()
		f.wakes(0)
		requireSignedStatus(f.ctx, t, f.graph.transport, awaitingToken(t, raceToken(t, f.graph.f.channel, "configured"), false), 200)
		if awaiting, observed := setupAssistantState(f.ctx, t, f.graph); !observed || awaiting {
			t.Fatal("fixture did not clear awaiting evidence")
		}
		// The TokenUpdate schedules its own wake. Replay on the same queued
		// head clears it without a new transition or a new repair opportunity.
		f.wakes(1)
		f.deferHead()
		f.wakes(0)
		f.overdue()
		f.sweep()
		f.wakes(0)
	})
	t.Run("missing-witness-and-replay", func(t *testing.T) {
		f := newADEWakeFixture(t, "DeviceLock")
		f.overdue()
		f.deferHead() // outside the bound: no eligible deletion witness
		f.wakes(0)
		// Supply ordinary work and re-enter the bound. This time NotNow
		// actually deletes a wake but the command is already queued.
		f.enqueue("InstallProfile")
		backdateHold(f.ctx, t, f.graph, f.id, time.Minute)
		f.wakes(1)
		f.deferHead()
		f.wakes(0)
		f.overdue()
		f.expireHead()
		f.sweep()
		f.wakes(0)
		requireDeviceConfigured(f.ctx, t, f.graph, 1, "no backfill of an unwitnessed wake loss")
		f.offer(f.release, "DeviceConfigured")
	})
	t.Run("automatic-release-disabled", func(t *testing.T) {
		f := newADEWakeFixture(t, "InstallProfile")
		f.deferHead()
		f.overdue()
		off := NewHeldReleaseSweeper(f.graph.f.h.ApplicationPool(), false, false)
		if err := off.Sweep(f.ctx); err != nil {
			t.Fatal(err)
		}
		f.wakes(0)
		f.sweep()
		f.wakes(1)
	})
}

func TestADEReleaseWakeDiscoveryCannotCrossAuthenticate(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	graph := newOwnedCheckinGraph(t)
	graph.service.WithProfileHold(false)
	seeded := seedOwnedIssuedADE(t, graph)
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "enrolled"), false), 200)
	id, ade := readADEBit(ctx, t, graph)
	if !ade {
		t.Fatal("fixture did not activate ADE")
	}
	f := prepareADEWakeFixture(ctx, t, graph, id, "InstallProfile")
	f.deferHead()
	f.wakes(0)
	f.overdue()
	// Hold the exact discovery result, before the sweep opens its locked
	// transaction. Authenticate then clears the old queue and rotates auth.
	stale := f.discoverRepair()
	transport, certificate := issuedSignerTransport(t, graph.f.h, graph.server)
	seedOwnedIssuedBridge(t, graph, seeded, certificate)
	requireSignedStatus(ctx, t, transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	if err := f.sweeper.releaseOne(ctx, stale); err != nil {
		t.Fatal(err)
	}
	f.wakes(0)
	requireDeviceConfigured(ctx, t, graph, 0, "Authenticate cleared the old release")

	graph.transport, graph.f.cert = transport, certificate
	requireSignedStatus(ctx, t, transport, awaitingToken(t, raceToken(t, graph.f.channel, "successor"), false), 200)
	if current, ade := readADEBit(ctx, t, graph); !ade || current != id {
		t.Fatalf("fixture replacement changed enrolment or did not activate ADE: same=%v ade=%v", current == id, ade)
	}
	replacement := prepareADEWakeFixture(ctx, t, graph, id, "InstallProfile")
	replacement.deferHead()
	replacement.overdue()
	fresh := replacement.discoverRepair()
	if fresh.repair.Generation == stale.repair.Generation || fresh.repair.QueueID == stale.repair.QueueID {
		t.Fatal("replacement must have a different generation and queue UUID")
	}
	if err := f.sweeper.releaseOne(ctx, stale); err != nil {
		t.Fatal(err)
	}
	replacement.wakes(0)
	replacement.sweep()
	replacement.wakes(1)
	replacement.offer(replacement.release, "DeviceConfigured")
}

type adeWakeFixture struct {
	t             *testing.T
	ctx           context.Context
	graph         *ownedCheckinGraph
	queue         *command.PostgresQueue
	sweeper       *HeldReleaseSweeper
	id            uuid.UUID
	head, release string
}

func newADEWakeFixture(t *testing.T, headType string) *adeWakeFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	var platformSQL string
	if headType == "DeviceLock" {
		// An iPad can receive the synthetic lock without a sealed Mac PIN.
		platformSQL = profileHoldPlatforms["iPad"]
	}
	graph, id := newProfileHoldGraph(ctx, t, platformSQL, false)
	return prepareADEWakeFixture(ctx, t, graph, id, headType)
}

func prepareADEWakeFixture(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, id uuid.UUID, headType string) *adeWakeFixture {
	t.Helper()
	pool := graph.f.h.ApplicationPool()
	f := &adeWakeFixture{t: t, ctx: ctx, graph: graph, id: id, sweeper: NewHeldReleaseSweeper(pool, true, false),
		queue: command.NewPostgresQueue(pool).WithRequireIssuedIdentity(true).WithProfilePollGuard(graph.service.ReleaseHeldDeviceConfigured)}
	// Settle the activation command before inserting even a priority head.
	info := f.report("Idle", "")
	if info.Command == nil || info.Command.RequestType != "DeviceInformation" {
		t.Fatal("fixture did not offer the initial DeviceInformation")
	}
	if next := f.report("Acknowledged", info.Command.UUID); next.Command != nil {
		t.Fatal("fixture left work ahead of the test commands")
	}
	f.head = f.enqueue(headType)
	f.offer(f.head, headType)
	// With no assigned profiles the real signed TokenUpdate queues a release
	// behind the already in-flight command, inside the current hold bound.
	sendAwaiting(ctx, t, graph, "awaiting")
	if err := pool.QueryRow(ctx, `SELECT c.command_uuid FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
WHERE q.enrolment_id=$1 AND c.request_type='DeviceConfigured' AND q.state='queued' AND q.attempts=0`, id).Scan(&f.release); err != nil {
		t.Fatalf("fixture did not queue an unoffered DeviceConfigured: %v", err)
	}
	return f
}

func (f *adeWakeFixture) enqueue(requestType string) string {
	f.t.Helper()
	id := uuid.NewString()
	body, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": requestType}})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.queue.Enqueue(f.ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: f.id, UUID: id, RequestType: requestType, Raw: body, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *adeWakeFixture) report(status, id string) command.Reply {
	f.t.Helper()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Status": status, "UDID": f.graph.f.channel})
	if err != nil {
		f.t.Fatal(err)
	}
	reply, err := f.queue.ReportAndNextWithCertificate(f.ctx, f.id, f.graph.f.cert, &mdm.Enrollment{UDID: f.graph.f.channel}, command.Result{Status: status, CommandUUID: id, Raw: raw})
	if err != nil {
		f.t.Fatal(err)
	}
	return reply
}

func (f *adeWakeFixture) deferHead() {
	f.t.Helper()
	if reply := f.report("NotNow", f.head); !reply.EndSession || reply.Command != nil || len(reply.Body) != 0 {
		f.t.Fatal("NotNow did not end the session")
	}
}

func (f *adeWakeFixture) offer(id, requestType string) {
	f.t.Helper()
	if reply := f.report("Idle", ""); reply.Command == nil || reply.Command.UUID != id || reply.Command.RequestType != requestType {
		f.t.Fatalf("poll did not offer %s (%s)", requestType, id)
	}
}

func (f *adeWakeFixture) wakes(want int) {
	f.t.Helper()
	var got int
	err := f.graph.f.pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_push_dispatch WHERE enrolment_id=$1`, f.id).Scan(&got)
	if err != nil || got != want {
		f.t.Fatalf("dispatch count=%d want=%d err=%v", got, want, err)
	}
}

func (f *adeWakeFixture) sweep() {
	f.t.Helper()
	if err := f.sweeper.Sweep(f.ctx); err != nil {
		f.t.Fatal(err)
	}
}

func (f *adeWakeFixture) discoverRepair() heldReleaseCandidate {
	f.t.Helper()
	candidates, err := f.sweeper.candidates(f.ctx, nil, 1)
	if err != nil || len(candidates) != 1 || candidates[0].repair.QueueID == uuid.Nil || candidates[0].repair.Generation == uuid.Nil {
		f.t.Fatalf("expected exact pending repair discovery: %v, err=%v", candidates, err)
	}
	return candidates[0]
}

func (f *adeWakeFixture) expireHead() {
	f.t.Helper()
	tag, err := f.graph.f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_commands SET expires_at=clock_timestamp() WHERE command_uuid=$1`, f.head)
	if err != nil || tag.RowsAffected() != 1 {
		f.t.Fatalf("expire head: rows=%d err=%v", tag.RowsAffected(), err)
	}
}

func (f *adeWakeFixture) overdue() {
	f.t.Helper()
	backdateHold(f.ctx, f.t, f.graph, f.id, mdmboundary.DeviceConfiguredHoldBound+time.Minute)
}
