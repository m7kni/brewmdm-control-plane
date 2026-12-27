package checkin

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// The automatic release turned off (the mdm.ade.automaticRelease runtime
// setting) holds an ADE Mac at Setup Assistant:
// the TokenUpdate still records what the Mac reported, which the Owner release
// and the console read, and queues no DeviceConfigured. The Owner release
// accepts a Mac when its latest report says awaiting and no release is queued,
// in flight or acknowledged (remoteops.Service.Enqueue reads exactly these two
// facts), so a held Mac is releasable. Turning the switch back on is the only
// difference between this test and the automatic release.
func TestTokenUpdateHoldsDeviceConfiguredWhenAutomaticReleaseIsOff(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph := newOwnedCheckinGraph(t)
	graph.service.WithAutomaticRelease(false)
	seedOwnedIssuedADE(t, graph)
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting"), true), 200)
	enrolment, bit := readADEBit(ctx, t, graph)
	if !bit || adeBridgeState(ctx, t, graph) != "active" {
		t.Fatal("ADE activation precondition: want ade=true on an active bridge")
	}
	requireDeviceConfigured(ctx, t, graph, 0, "held activating TokenUpdate")
	if awaiting, ok := setupAssistantState(ctx, t, graph); !ok || !awaiting {
		t.Fatalf("held TokenUpdate recorded awaiting=%v ok=%v, want the Setup Assistant state recorded as awaiting", awaiting, ok)
	}
	// A replayed awaiting TokenUpdate adds nothing either.
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting-replay"), true), 200)
	requireDeviceConfigured(ctx, t, graph, 0, "held replayed TokenUpdate")

	// The two facts the Owner release reads: awaiting, and no release held.
	tx, err := graph.f.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queue, err := mdmboundary.ReadDeviceConfiguredQueue(ctx, tx, enrolment)
	if err != nil || queue.Held || queue.Entries != 0 {
		t.Fatalf("queue=%+v err=%v, want nothing held for the Owner release", queue, err)
	}
	setup, err := mdmboundary.ReadSetupAssistantState(ctx, tx, enrolment)
	if err != nil || !setup.Observed || !setup.AwaitingConfiguration {
		t.Fatalf("setup state=%+v err=%v, want an observed awaiting Mac", setup, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	// The hold records the latest report too: a Mac that finished setup is
	// no longer awaiting.
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "configured"), false), 200)
	if awaiting, ok := setupAssistantState(ctx, t, graph); !ok || awaiting {
		t.Fatalf("held TokenUpdate recorded awaiting=%v ok=%v, want not awaiting", awaiting, ok)
	}
	requireDeviceConfigured(ctx, t, graph, 0, "held configured TokenUpdate")

	// Control: with the switch on, fresh awaiting evidence queues the release,
	// so the switch alone caused the absence above.
	graph.service.WithAutomaticRelease(true)
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting-again"), true), 200)
	requireDeviceConfigured(ctx, t, graph, 1, "automatic release restored")
}

// profileHoldPlatforms: the hold is the same for a Mac and an iPad (#279).
var profileHoldPlatforms = map[string]string{
	"macOS": "",
	"iPad":  "UPDATE mdm_devices SET platform='ios',model_family='iPad',operating_system='iOS',os_version='27.0' WHERE device_channel_id=$1",
}

// newProfileHoldGraph enrols an ADE device that is not yet awaiting, so a test
// can assign profiles before the awaiting TokenUpdate.
func newProfileHoldGraph(ctx context.Context, t *testing.T, platformSQL string, layered bool) (*ownedCheckinGraph, uuid.UUID) {
	t.Helper()
	graph := newOwnedCheckinGraph(t)
	graph.service.WithProfileHold(layered)
	seedOwnedIssuedADE(t, graph)
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "enrolled"), false), 200)
	enrolment, bit := readADEBit(ctx, t, graph)
	if !bit {
		t.Fatal("ADE activation precondition: want ade=true")
	}
	if platformSQL != "" {
		if _, err := graph.f.h.MigrationPool().Exec(ctx, platformSQL, graph.f.channel); err != nil {
			t.Fatal(err)
		}
	}
	return graph, enrolment
}

func sendAwaiting(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, label string) {
	t.Helper()
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, label), true), 200)
}

// assignHoldProfile adds one desired, not yet delivered profile.
func assignHoldProfile(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID, identifier string) (assignment, profile uuid.UUID) {
	t.Helper()
	assignment, profile = uuid.New(), uuid.New()
	raw := []byte("profile:" + identifier)
	digest := sha256.Sum256(raw)
	if _, err := graph.f.h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$3,$4,$5,ARRAY['com.apple.test'],'raw_upload')`, profile, identifier, uuid.New(), raw, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := graph.f.h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
		VALUES($1,$2,$3,$4,true,'imperative','imperative_below_product_floor',$5,1,'imperative_install_pending')`, assignment, enrolment, identifier, profile, digest[:]); err != nil {
		t.Fatal(err)
	}
	return assignment, profile
}

func setHoldProfileState(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, assignment uuid.UUID, state string) {
	t.Helper()
	if _, err := graph.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET transition_state=$2 WHERE id=$1`, assignment, state); err != nil {
		t.Fatal(err)
	}
}

// recordHoldInstall gives the assignment an install action whose one command
// ended in queueState, with the action left in actionState.
func recordHoldInstall(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment, assignment, profile uuid.UUID, actionState, queueState string) {
	t.Helper()
	pool := graph.f.h.MigrationPool()
	action, command, queue := uuid.New(), uuid.New(), uuid.New()
	commandUUID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,state) VALUES($1,$2,1,'install',$3,$4)`, action, assignment, profile, actionState); err != nil {
		t.Fatal(err)
	}
	queries := mdmdb.New(pool)
	if err := queries.EnqueueMDMCommand(ctx, mdmdb.EnqueueMDMCommandParams{CommandID: pgconv.UUID(command), CommandUuid: commandUUID, RequestType: "InstallProfile", RawPayload: []byte("<plist/>"), ExpiresAt: pgconv.Timestamptz(time.Now().Add(time.Hour).UTC())}); err != nil {
		t.Fatal(err)
	}
	id := pgtype.UUID{Bytes: enrolment, Valid: true}
	position, err := queries.NextMDMQueuePosition(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err = queries.EnqueueMDMCommandForEnrolment(ctx, mdmdb.EnqueueMDMCommandForEnrolmentParams{QueueID: pgconv.UUID(queue), EnrolmentID: id, CommandID: pgconv.UUID(command), QueuePosition: int64(position)}); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_profile_command_ownership(queue_id,assignment_id,generation,action_id,profile_id,command_uuid) VALUES($1,$2,1,$3,$4,$5)`, queue, assignment, action, profile, commandUUID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `UPDATE mdm_enrolment_queue SET state=$2,updated_at=clock_timestamp() WHERE id=$1`, queue, queueState); err != nil {
		t.Fatal(err)
	}
}

// pollHeldRelease runs the guard the command queue runs on every poll.
func pollHeldRelease(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID) {
	t.Helper()
	tx, err := graph.f.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if err != nil {
		t.Fatal(err)
	}
	if err = graph.service.ReleaseHeldDeviceConfigured(ctx, tx, scope, enrolment, true); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func backdateHold(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID, age time.Duration) {
	t.Helper()
	tag, err := graph.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_setup_assistant_states SET hold_started_at=clock_timestamp()-make_interval(secs=>$2) WHERE enrolment_id=$1`, enrolment, age.Seconds())
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("backdate hold: rows=%d err=%v", tag.RowsAffected(), err)
	}
}

type releaseTimeoutEvent struct {
	SchemaVersion      int      `json:"schemaVersion"`
	HoldStartedAt      string   `json:"holdStartedAt"`
	UnmetProfiles      []string `json:"unmetProfiles"`
	UnmetProfileCount  int      `json:"unmetProfileCount"`
	CompositionPending bool     `json:"compositionPending"`
}

func releaseTimeoutEvents(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID) []releaseTimeoutEvent {
	t.Helper()
	rows, err := graph.f.h.MigrationPool().Query(ctx, `SELECT data FROM audit_events WHERE event_type='mdm.ade.release-timed-out' AND subject_id=$1 AND actor_user_id IS NULL ORDER BY occurred_at`, enrolment)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var events []releaseTimeoutEvent
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var event releaseTimeoutEvent
		if err := json.Unmarshal(raw, &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

// #279: DeviceConfigured waits for every assigned profile, on a Mac and an
// iPad, and the poll that finds them settled queues it.
func TestADEReleaseWaitsForAssignedProfiles(t *testing.T) {
	t.Parallel()
	for platform, platformSQL := range profileHoldPlatforms {
		t.Run(platform, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph, enrolment := newProfileHoldGraph(ctx, t, platformSQL, false)
			first, _ := assignHoldProfile(ctx, t, graph, enrolment, "com.example.hold.first")
			second, _ := assignHoldProfile(ctx, t, graph, enrolment, "com.example.hold.second")
			sendAwaiting(ctx, t, graph, "awaiting")
			requireDeviceConfigured(ctx, t, graph, 0, "two profiles unacknowledged")
			if awaiting, ok := setupAssistantState(ctx, t, graph); !ok || !awaiting {
				t.Fatalf("held TokenUpdate recorded awaiting=%v ok=%v", awaiting, ok)
			}
			pollHeldRelease(ctx, t, graph, enrolment)
			requireDeviceConfigured(ctx, t, graph, 0, "poll with two profiles unacknowledged")
			setHoldProfileState(ctx, t, graph, first, "effective")
			pollHeldRelease(ctx, t, graph, enrolment)
			requireDeviceConfigured(ctx, t, graph, 0, "poll with one profile unacknowledged")
			setHoldProfileState(ctx, t, graph, second, "effective")
			pollHeldRelease(ctx, t, graph, enrolment)
			requireDeviceConfigured(ctx, t, graph, 1, "every profile settled")
			if events := releaseTimeoutEvents(ctx, t, graph, enrolment); len(events) != 0 {
				t.Fatalf("settled release recorded a timeout: %+v", events)
			}
		})
	}
}

// An acknowledged install or a device refusal settles a profile; a command
// still in flight does not. The sweep covers a device that has gone Idle.
func TestADEReleaseSettledByAcknowledgementOrRefusal(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		action, queue string
		settled       bool
	}{
		"acknowledged install":       {"acknowledged", "acknowledged", true},
		"device refused":             {"pending", "failed", true},
		"parked after refusals":      {"parked", "failed", true},
		"install still in flight":    {"pending", "in_flight", false},
		"install queued not yet run": {"pending", "queued", false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph, enrolment := newProfileHoldGraph(ctx, t, "", false)
			assignment, profile := assignHoldProfile(ctx, t, graph, enrolment, "com.example.hold.answer")
			sendAwaiting(ctx, t, graph, "awaiting")
			requireDeviceConfigured(ctx, t, graph, 0, "before the answer")
			recordHoldInstall(ctx, t, graph, enrolment, assignment, profile, tc.action, tc.queue)
			sweeper := NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, false)
			if err := sweeper.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
			want := 0
			if tc.settled {
				want = 1
			}
			requireDeviceConfigured(ctx, t, graph, want, "after the sweep")
		})
	}
}

// The bound releases anyway and names what was unmet, once. A repeated
// TokenUpdate does not move the clock.
func TestADEReleaseTimesOutNamingUnmetProfiles(t *testing.T) {
	t.Parallel()
	for platform, platformSQL := range profileHoldPlatforms {
		t.Run(platform, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph, enrolment := newProfileHoldGraph(ctx, t, platformSQL, false)
			met, _ := assignHoldProfile(ctx, t, graph, enrolment, "com.example.hold.met")
			assignHoldProfile(ctx, t, graph, enrolment, "com.example.hold.unmet")
			setHoldProfileState(ctx, t, graph, met, "effective")
			sendAwaiting(ctx, t, graph, "awaiting")
			sweeper := NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, false)

			backdateHold(ctx, t, graph, enrolment, 29*time.Minute)
			sendAwaiting(ctx, t, graph, "awaiting-replay")
			var age float64
			if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT extract(epoch FROM clock_timestamp()-hold_started_at) FROM mdm_setup_assistant_states WHERE enrolment_id=$1`, enrolment).Scan(&age); err != nil {
				t.Fatal(err)
			}
			if age < (28 * time.Minute).Seconds() {
				t.Fatalf("a repeated TokenUpdate moved the hold clock: age %.0fs", age)
			}
			if err := sweeper.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
			requireDeviceConfigured(ctx, t, graph, 0, "inside the bound")

			backdateHold(ctx, t, graph, enrolment, 31*time.Minute)
			if err := sweeper.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
			requireDeviceConfigured(ctx, t, graph, 1, "past the bound")
			events := releaseTimeoutEvents(ctx, t, graph, enrolment)
			if len(events) != 1 || !slices.Equal(events[0].UnmetProfiles, []string{"com.example.hold.unmet"}) || events[0].UnmetProfileCount != 1 || events[0].CompositionPending || events[0].SchemaVersion != 1 || events[0].HoldStartedAt == "" {
				t.Fatalf("timeout events = %+v, want one naming only the unmet profile", events)
			}
			if err := sweeper.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
			pollHeldRelease(ctx, t, graph, enrolment)
			requireDeviceConfigured(ctx, t, graph, 1, "after the release")
			if events := releaseTimeoutEvents(ctx, t, graph, enrolment); len(events) != 1 {
				t.Fatalf("timeout recorded %d times", len(events))
			}
		})
	}
}

// With the composer running, an enrolment it has not evaluated has an unknown
// assigned set, so an empty set must not release it.
func TestADEReleaseWaitsForFirstComposition(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, enrolment := newProfileHoldGraph(ctx, t, "", true)
	sendAwaiting(ctx, t, graph, "awaiting")
	requireDeviceConfigured(ctx, t, graph, 0, "composer has not evaluated")
	sweeper := NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, true)
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	requireDeviceConfigured(ctx, t, graph, 0, "sweep before composition")
	if _, err := graph.f.h.MigrationPool().Exec(ctx, `INSERT INTO mdm_layer_device_state(enrolment_id,dirty_seq,evaluated_seq) VALUES($1,2,1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	requireDeviceConfigured(ctx, t, graph, 0, "composition dirty")
	if _, err := graph.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_layer_device_state SET evaluated_seq=2 WHERE enrolment_id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	requireDeviceConfigured(ctx, t, graph, 1, "composition evaluated with nothing assigned")
}

// A composer that never evaluates still cannot strand the device.
func TestADEReleaseTimesOutOnPendingComposition(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, enrolment := newProfileHoldGraph(ctx, t, "", true)
	sendAwaiting(ctx, t, graph, "awaiting")
	backdateHold(ctx, t, graph, enrolment, 31*time.Minute)
	if err := NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, true).Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	requireDeviceConfigured(ctx, t, graph, 1, "past the bound")
	events := releaseTimeoutEvents(ctx, t, graph, enrolment)
	if len(events) != 1 || !events[0].CompositionPending || len(events[0].UnmetProfiles) != 0 || events[0].UnmetProfileCount != 0 {
		t.Fatalf("timeout events = %+v, want one naming the pending composition", events)
	}
}

// The automatic release turned off still queues nothing, settled or
// timed out, on a Mac and an iPad.
func TestADEProfileHoldRespectsAutomaticReleaseOff(t *testing.T) {
	t.Parallel()
	for platform, platformSQL := range profileHoldPlatforms {
		t.Run(platform, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph := newOwnedCheckinGraph(t)
			graph.service.WithAutomaticRelease(false)
			graph.service.WithProfileHold(false)
			seedOwnedIssuedADE(t, graph)
			requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
			requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "enrolled"), false), 200)
			enrolment, _ := readADEBit(ctx, t, graph)
			if platformSQL != "" {
				if _, err := graph.f.h.MigrationPool().Exec(ctx, platformSQL, graph.f.channel); err != nil {
					t.Fatal(err)
				}
			}
			sendAwaiting(ctx, t, graph, "awaiting")
			backdateHold(ctx, t, graph, enrolment, 31*time.Minute)
			pollHeldRelease(ctx, t, graph, enrolment)
			if sweeper := NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), false, false); sweeper != nil {
				t.Fatal("a sweeper exists with the automatic release off")
			}
			var none *HeldReleaseSweeper
			if err := none.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
			requireDeviceConfigured(ctx, t, graph, 0, "automatic release off")
			if events := releaseTimeoutEvents(ctx, t, graph, enrolment); len(events) != 0 {
				t.Fatalf("switched-off hold recorded %+v", events)
			}
		})
	}
}

// A stale hold from before a wipe must not release a device that has
// authenticated again but not yet reported, and a fresh report starts a new
// clock.
func TestADEReleaseHoldRestartsOnNewAuthentication(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph := newOwnedCheckinGraph(t)
	graph.service.WithProfileHold(false)
	seeded := seedOwnedIssuedADE(t, graph)
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "enrolled"), false), 200)
	enrolment, bit := readADEBit(ctx, t, graph)
	if !bit {
		t.Fatal("ADE activation precondition: want ade=true")
	}
	assignHoldProfile(ctx, t, graph, enrolment, "com.example.hold.wiped")
	sendAwaiting(ctx, t, graph, "awaiting")
	backdateHold(ctx, t, graph, enrolment, 31*time.Minute)

	successor, certificate := issuedSignerTransport(t, graph.f.h, graph.server)
	seedOwnedIssuedBridge(t, graph, seeded, certificate)
	requireSignedStatus(ctx, t, successor, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	sweeper := NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, false)
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	requireDeviceConfigured(ctx, t, graph, 0, "stale hold after a new Authenticate")

	requireSignedStatus(ctx, t, successor, awaitingToken(t, raceToken(t, graph.f.channel, "successor"), true), 200)
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	requireDeviceConfigured(ctx, t, graph, 0, "fresh hold inside the bound")
	var age float64
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT extract(epoch FROM clock_timestamp()-hold_started_at) FROM mdm_setup_assistant_states WHERE enrolment_id=$1`, enrolment).Scan(&age); err != nil {
		t.Fatal(err)
	}
	if age > time.Minute.Seconds() {
		t.Fatalf("new authentication kept the old hold clock: age %.0fs", age)
	}
}

// A profile identifier of 1024 multi-byte characters is stored (varchar counts
// characters) and exceeds 1024 bytes; the timeout audit must still record it
// and the device must still be released.
func TestADEReleaseTimesOutWithAMultiByteProfileIdentifier(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, enrolment := newProfileHoldGraph(ctx, t, "", false)
	identifier := strings.Repeat("é", 1024)
	assignHoldProfile(ctx, t, graph, enrolment, identifier)
	sendAwaiting(ctx, t, graph, "awaiting")
	backdateHold(ctx, t, graph, enrolment, 31*time.Minute)
	if err := NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, false).Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	requireDeviceConfigured(ctx, t, graph, 1, "past the bound")
	events := releaseTimeoutEvents(ctx, t, graph, enrolment)
	if len(events) != 1 || !slices.Equal(events[0].UnmetProfiles, []string{identifier}) {
		t.Fatalf("timeout events = %+v, want one naming the long identifier", events)
	}
}

// The sweep query pages in sweep order: a cursor past the only hold lists
// nothing, so a later page continues instead of repeating the first.
func TestHeldReleaseSweeperCandidatesPageByCursor(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, enrolment := newProfileHoldGraph(ctx, t, "", false)
	assignHoldProfile(ctx, t, graph, enrolment, "com.example.hold.page")
	sendAwaiting(ctx, t, graph, "awaiting")
	sweeper := NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, false)
	first, err := sweeper.candidates(ctx, nil, 1)
	if err != nil || len(first) != 1 || first[0].enrolment != enrolment || first[0].startedAt.IsZero() {
		t.Fatalf("first page = %+v, %v; want the held enrolment", first, err)
	}
	next, err := sweeper.candidates(ctx, &first[0], 1)
	if err != nil || len(next) != 0 {
		t.Fatalf("page after the cursor = %+v, %v; want none", next, err)
	}
}

// Enrolments that stay held (profiles unmet, inside the bound) fill whole
// pages; a later enrolment past them must still be reached in the same sweep.
func TestSweepHeldReleasesReachesCandidatesBeyondTheFirstPage(t *testing.T) {
	const limit = 4
	base := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	all := make([]heldReleaseCandidate, 0, 3*limit+1)
	for i := range 3*limit + 1 {
		all = append(all, heldReleaseCandidate{enrolment: uuid.New(), startedAt: base.Add(time.Duration(i) * time.Second)})
	}
	pages := 0
	page := func(_ context.Context, after *heldReleaseCandidate, size int) ([]heldReleaseCandidate, error) {
		if size != limit {
			t.Fatalf("page size %d, want %d", size, limit)
		}
		pages++
		start := 0
		if after != nil {
			start = slices.IndexFunc(all, func(c heldReleaseCandidate) bool { return c.enrolment == after.enrolment }) + 1
		}
		end := min(start+size, len(all))
		return all[start:end], nil
	}
	var released []uuid.UUID
	failing := all[1].enrolment
	err := sweepHeldReleases(t.Context(), limit, page, func(_ context.Context, candidate heldReleaseCandidate) error {
		released = append(released, candidate.enrolment)
		if candidate.enrolment == failing {
			return errors.New("one release failed")
		}
		return nil
	})
	if err == nil {
		t.Fatal("a failed release was not reported")
	}
	if len(released) != len(all) {
		t.Fatalf("released %d of %d candidates over %d pages", len(released), len(all), pages)
	}
	for i, candidate := range all {
		if released[i] != candidate.enrolment {
			t.Fatalf("candidate %d released out of order", i)
		}
	}
}

func TestHeldReleasePacesOnlyAFailedEnrolment(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, enrolment := newProfileHoldGraph(ctx, t, "", false)
	assignHoldProfile(ctx, t, graph, enrolment, "com.example.hold.retry")
	sendAwaiting(ctx, t, graph, "awaiting")
	backdateHold(ctx, t, graph, enrolment, 31*time.Minute)
	migration := graph.f.h.MigrationPool()
	if _, err := migration.Exec(ctx, `CREATE FUNCTION fail_release() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN RAISE EXCEPTION 'injected failure'; END $$;
	CREATE TRIGGER fail_release BEFORE INSERT ON mdm_commands FOR EACH ROW WHEN (NEW.request_type='DeviceConfigured') EXECUTE FUNCTION fail_release()`); err != nil {
		t.Fatal(err)
	}
	sweeper := NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, false)
	for range 2 {
		if err := sweeper.Sweep(ctx); err == nil {
			t.Fatal("failed release went unreported")
		}
	}
	if _, err := migration.Exec(ctx, `DROP TRIGGER fail_release ON mdm_commands`); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{0, 1} {
		if err := sweeper.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		requireDeviceConfigured(ctx, t, graph, want, []string{"during backoff", "after backoff"}[i])
	}
}
