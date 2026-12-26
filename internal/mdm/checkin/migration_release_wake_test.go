package checkin

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestADEReleaseWakeUsesCommittedMigrationTimeout(t *testing.T) {
	t.Parallel()
	for _, migration := range []bool{true, false} {
		name := "ordinary-ade"
		if migration {
			name = "migration-timeout"
		}
		t.Run(name, func(t *testing.T) {
			f := newMigrationReleaseWakeFixture(t, migration)
			if !migration {
				// The same hold age is still inside the ordinary ADE bound.
				f.requireNoReleaseWakeCandidate()
				f.sweep()
				f.wakes(0)
				f.offer(f.head, "InstallProfile")
				f.deferHead()
				backdateHold(f.ctx, t, f.graph, f.id, mdmboundary.DeviceConfiguredHoldBound)
			}

			// On the migration arm this discovery is below the ordinary bound,
			// even after raising the setting that led to the committed timeout.
			hint := f.discoverRepair()
			if hint.enrolment != f.id || hint.repair != f.releaseWitness(false) {
				t.Fatalf("discovery did not identify the exact release: %+v", hint)
			}
			f.sweep()
			f.wakes(1)
			f.releaseWitness(true)

			// Remove only the dispatch in the fixture, without offering the
			// release or recording a push receipt. Neither a fresh sweep nor
			// a stale hint may restore a second wake for the spent witness.
			pool := f.graph.f.h.ApplicationPool()
			tag, err := pool.Exec(f.ctx, `DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1`, f.id)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("remove restored fixture dispatch: rows=%d err=%v", tag.RowsAffected(), err)
			}
			if err := f.sweeper.releaseOne(f.ctx, hint); err != nil {
				t.Fatal(err)
			}
			f.wakes(0)
			f.requireNoReleaseWakeCandidate()
			f.sweep()
			f.wakes(0)
			f.offer(f.release, "DeviceConfigured")
			if migration {
				assertMigrationRelease(f.ctx, t, f.graph, f.id, uuid.Nil, "incomplete", f.release)
			} else {
				requireDeviceConfigured(f.ctx, t, f.graph, 1, "ordinary release reused at its hold bound")
			}
		})
	}
}

func newMigrationReleaseWakeFixture(t *testing.T, migration bool) *adeWakeFixture {
	t.Helper()
	graph := newOwnedCheckinGraph(t)
	graph.service.WithProfileHold(false)
	ctx := graph.f.ctx
	pool := graph.f.h.ApplicationPool()
	replay := migrationPhoneReplay
	if !migration {
		replay = strings.ReplaceAll(replay, `,"mdm_migration_deadline":"2026-12-01T00:00:00Z"`, "")
	} else {
		// Pin the per-test value, not the shipped default. This is a persisted
		// setting precondition, not a test of the Owner settings API.
		_, err := pool.Exec(ctx, `WITH owner AS (
			INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id), assigned AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM owner
		) INSERT INTO runtime_settings(key, value, revision, updated_by_user_id, updated_by_session_id, updated_at)
		SELECT $2, '5'::jsonb, 1, id, $3, clock_timestamp() FROM owner`, uuid.New(), runtimesettings.ADEMigrationHoldMinutes.Key(), uuid.New())
		if err != nil {
			t.Fatal(err)
		}
	}
	assignment := seedOwnedADEAssignmentWithReplay(t, graph, time.Now().Add(time.Hour), []string{"SERIAL"}, replay)
	seedOwnedIssuedBridge(t, graph, assignment, graph.f.cert)
	channel := graph.f.channel
	requireSignedStatus(ctx, t, graph.transport, map[string]any{
		"MessageType": "Authenticate", "UDID": channel, "SerialNumber": "SERIAL", "ProductName": "iPhone17,1", "OSVersion": "27.0",
	}, http.StatusOK)
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, channel, "enrolled"), false), http.StatusOK)
	id, ade := readADEBit(ctx, t, graph)
	if !ade {
		t.Fatal("fixture did not activate ADE")
	}
	f := &adeWakeFixture{t: t, ctx: ctx, graph: graph, id: id, sweeper: NewHeldReleaseSweeper(pool, true, false),
		queue: command.NewPostgresQueue(pool).WithRequireIssuedIdentity(true).WithProfilePollGuard(graph.service.ReleaseHeldDeviceConfigured)}
	info := f.report("Idle", "")
	if info.Command == nil || info.Command.RequestType != "DeviceInformation" || f.report("Acknowledged", info.Command.UUID).Command != nil {
		t.Fatal("fixture did not settle activation work")
	}
	profile := f.enqueue("InstallProfile")
	f.head = profile
	f.offer(profile, "InstallProfile")
	f.deferHead()

	// Leave an older priority command in flight while the release is queued.
	// Its NotNow must delete a real wake and arm a witness; the lower-priority
	// profile alone cannot cause that loss once the timed-out release leads.
	f.head = f.enqueue("DeviceLock")
	f.offer(f.head, "DeviceLock")
	sendAwaiting(ctx, t, graph, "awaiting")
	backdateHold(ctx, t, graph, id, 6*time.Minute)
	if migration {
		assertMigrationRelease(ctx, t, graph, id, uuid.Nil, "", "")
		f.sweep()
		f.release = assertMigrationRelease(ctx, t, graph, id, uuid.Nil, "incomplete", "")
		_, err := pool.Exec(ctx, `UPDATE runtime_settings SET value='60'::jsonb, revision=revision+1 WHERE key=$1`, runtimesettings.ADEMigrationHoldMinutes.Key())
		if err != nil {
			t.Fatal(err)
		}
	} else {
		err := pool.QueryRow(ctx, `SELECT c.command_uuid FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
			WHERE q.enrolment_id=$1 AND c.request_type='DeviceConfigured' AND q.state='queued' AND q.attempts=0
			AND NOT EXISTS (SELECT 1 FROM mdm_ade_managed_migrations m WHERE m.enrolment_id=q.enrolment_id)`, id).Scan(&f.release)
		if err != nil {
			t.Fatalf("fixture did not queue ordinary DeviceConfigured: %v", err)
		}
	}
	f.wakes(1)
	f.deferHead()
	f.wakes(0)
	f.releaseWitness(false)
	f.expireHead()
	f.head = profile
	return f
}

func (f *adeWakeFixture) requireNoReleaseWakeCandidate() {
	f.t.Helper()
	if candidates, err := f.sweeper.candidates(f.ctx, nil, heldReleaseSweepLimit); err != nil || len(candidates) != 0 {
		f.t.Fatalf("expected no release wake candidate: %v, err=%v", candidates, err)
	}
}

func (f *adeWakeFixture) releaseWitness(wantSpent bool) command.ADEReleaseWake {
	f.t.Helper()
	var hint command.ADEReleaseWake
	var spent bool
	err := f.graph.f.pool.QueryRow(f.ctx, `SELECT r.queue_id,r.authentication_generation,r.spent
		FROM mdm_ade_release_wake_repairs r JOIN mdm_enrolment_queue q ON q.id=r.queue_id
		JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_enrolments e ON e.id=q.enrolment_id
		JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=r.authentication_generation
		WHERE e.id=$1 AND c.command_uuid=$2 AND q.state='queued' AND q.attempts=0`, f.id, f.release).Scan(&hint.QueueID, &hint.Generation, &spent)
	if err != nil || spent != wantSpent {
		f.t.Fatalf("unoffered release witness spent=%v, want %v: %v", spent, wantSpent, err)
	}
	return hint
}
