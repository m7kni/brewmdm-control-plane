package checkin

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// BMC-0133.09: an ADE device waits in Setup Assistant until the server sends
// DeviceConfigured. Each case drives real signed Authenticate and TokenUpdate
// check-ins through the production owned TokenUpdate path.

// awaitingToken is token as the device sends it from Setup Assistant, with
// AwaitingConfiguration set. nanomdm's TokenUpdate has no such field, so the
// signed body is built from the encoded message.
func awaitingToken(t *testing.T, token *mdm.TokenUpdate, awaiting bool) map[string]any {
	t.Helper()
	raw, err := plist.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err = plist.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["AwaitingConfiguration"] = awaiting
	return fields
}

type queuedDeviceConfigured struct {
	state       string
	requestType string
	payloadType string
	commandUUID string
}

func deviceConfiguredQueue(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) []queuedDeviceConfigured {
	t.Helper()
	rows, err := graph.f.h.MigrationPool().Query(ctx, `SELECT q.state,c.request_type,c.raw_payload,c.command_uuid FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_enrolments e ON e.id=q.enrolment_id WHERE e.device_channel_id=$1 AND (c.request_type='DeviceConfigured' OR position('DeviceConfigured' IN convert_from(c.raw_payload,'UTF8'))>0) ORDER BY q.queue_position`, graph.f.channel)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []queuedDeviceConfigured
	for rows.Next() {
		var entry queuedDeviceConfigured
		var payload []byte
		if err = rows.Scan(&entry.state, &entry.requestType, &payload, &entry.commandUUID); err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			CommandUUID string
			Command     struct{ RequestType string }
		}
		if err = plist.Unmarshal(payload, &decoded); err != nil {
			t.Fatalf("DeviceConfigured payload is not a plist: %v", err)
		}
		if decoded.CommandUUID != entry.commandUUID {
			t.Fatalf("payload CommandUUID %q does not match the queued command %q", decoded.CommandUUID, entry.commandUUID)
		}
		entry.payloadType = decoded.Command.RequestType
		out = append(out, entry)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func requireDeviceConfigured(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, want int, when string) {
	t.Helper()
	got := deviceConfiguredQueue(ctx, t, graph)
	if len(got) != want {
		t.Fatalf("%s: %d DeviceConfigured commands queued, want %d: %+v", when, len(got), want, got)
	}
	for _, entry := range got {
		if entry.requestType != "DeviceConfigured" || entry.payloadType != "DeviceConfigured" {
			t.Fatalf("%s: queued %+v, want a DeviceConfigured command", when, entry)
		}
	}
}

// An ADE enrolment awaiting configuration gets exactly one DeviceConfigured
// from the TokenUpdate that activates it, queued for delivery; a replayed
// TokenUpdate, still awaiting, adds none.
func TestADEAwaitingConfigurationQueuesOneDeviceConfigured(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph := newOwnedCheckinGraph(t)
	seedOwnedIssuedADE(t, graph)
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	requireDeviceConfigured(ctx, t, graph, 0, "after Authenticate")
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting"), true), 200)
	if _, bit := readADEBit(ctx, t, graph); !bit || adeBridgeState(ctx, t, graph) != "active" {
		t.Fatal("ADE activation precondition: want ade=true on an active bridge")
	}
	requireDeviceConfigured(ctx, t, graph, 1, "after the activating TokenUpdate")
	if state := deviceConfiguredQueue(ctx, t, graph)[0].state; state != "queued" {
		t.Fatalf("DeviceConfigured state %q, want queued", state)
	}
	for _, marker := range []string{"awaiting", "awaiting-replay"} {
		requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, marker), true), 200)
	}
	requireDeviceConfigured(ctx, t, graph, 1, "after replayed TokenUpdates")
}

// An ADE enrolment that is not awaiting configuration (already through Setup
// Assistant, or a profile renewal) never gets DeviceConfigured.
func TestADENotAwaitingConfigurationQueuesNoDeviceConfigured(t *testing.T) {
	t.Parallel()
	for _, explicit := range []bool{true, false} {
		name := map[bool]string{true: "explicit-false", false: "absent"}[explicit]
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph := newOwnedCheckinGraph(t)
			seedOwnedIssuedADE(t, graph)
			requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
			var message any = raceToken(t, graph.f.channel, "configured")
			if explicit {
				message = awaitingToken(t, raceToken(t, graph.f.channel, "configured"), false)
			}
			requireSignedStatus(ctx, t, graph.transport, message, 200)
			if _, bit := readADEBit(ctx, t, graph); !bit {
				t.Fatal("ADE activation precondition: want ade=true")
			}
			requireDeviceConfigured(ctx, t, graph, 0, "configured ADE enrolment")
		})
	}
}

// A manual (non-ADE) enrolment never gets DeviceConfigured, even when its
// TokenUpdate claims to await configuration.
func TestManualEnrolmentAwaitingConfigurationQueuesNoDeviceConfigured(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph := newOwnedCheckinGraph(t)
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(graph.f.channel), 200)
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "manual"), true), 200)
	if id, bit := readADEBit(ctx, t, graph); bit || id == uuid.Nil {
		t.Fatal("manual enrolment precondition: want a committed enrolment with ade=false")
	}
	requireDeviceConfigured(ctx, t, graph, 0, "manual enrolment")
}

// A user channel or an unidentified enrolment never reaches the release
// producer's database path. The ADE user acknowledgement cannot release Setup
// Assistant, even if the message carries AwaitingConfiguration.
func TestDeviceConfiguredRefusesUserChannelBeforeStorage(t *testing.T) {
	raw, err := plist.Marshal(map[string]any{"MessageType": "TokenUpdate", "AwaitingConfiguration": true})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		enrolment uuid.UUID
		device    bool
	}{"user-channel": {uuid.New(), false}, "nil-enrolment": {uuid.Nil, true}} {
		if queued, err := queueDeviceConfiguredTx(t.Context(), nil, tc.enrolment, tc.device, raw); queued || err != nil {
			t.Errorf("%s: queued=%v err=%v, want nothing queued", name, queued, err)
		}
	}
}

// A superseding ADE enrolment of the same device is released once more: its
// Authenticate clears the queue, the superseded signer's replay queues nothing
// and the successor's activating TokenUpdate queues its own DeviceConfigured.
func TestADESupersedingEnrolmentQueuesItsOwnDeviceConfigured(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph := newOwnedCheckinGraph(t)
	seeded := seedOwnedIssuedADE(t, graph)
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "first"), true), 200)
	requireDeviceConfigured(ctx, t, graph, 1, "first epoch")
	successor, certificate := issuedSignerTransport(t, graph.f.h, graph.server)
	seedOwnedIssuedBridge(t, graph, seeded, certificate)
	requireSignedStatus(ctx, t, successor, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	requireDeviceConfigured(ctx, t, graph, 0, "successor Authenticate cleared the queue")
	if reply := runSignedCheckin(ctx, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "superseded"), true)); reply.err != nil {
		t.Fatal(reply.err)
	}
	requireDeviceConfigured(ctx, t, graph, 0, "superseded signer replay")
	requireSignedStatus(ctx, t, successor, awaitingToken(t, raceToken(t, graph.f.channel, "successor"), true), 200)
	if !channelADE(ctx, t, graph) || bridgeStateFor(ctx, t, graph, certificate) != "active" {
		t.Fatal("successor activation precondition")
	}
	requireDeviceConfigured(ctx, t, graph, 1, "successor epoch")
}

func TestTokenUpdateAwaitingConfigurationParse(t *testing.T) {
	encode := func(fields map[string]any) []byte {
		raw, err := plist.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for name, tc := range map[string]struct {
		raw  []byte
		want bool
	}{
		"true":      {encode(map[string]any{"MessageType": "TokenUpdate", "AwaitingConfiguration": true}), true},
		"false":     {encode(map[string]any{"MessageType": "TokenUpdate", "AwaitingConfiguration": false}), false},
		"absent":    {encode(map[string]any{"MessageType": "TokenUpdate"}), false},
		"string":    {encode(map[string]any{"MessageType": "TokenUpdate", "AwaitingConfiguration": "true"}), false},
		"empty":     {nil, false},
		"malformed": {[]byte("<plist"), false},
	} {
		if got := tokenUpdateAwaitingConfiguration(tc.raw); got != tc.want {
			t.Errorf("%s: got %v want %v", name, got, tc.want)
		}
	}
}

// setDeviceConfiguredState moves every DeviceConfigured queue entry of the
// enrolment to state, as the queue machinery would: parked carries reason.
func setDeviceConfiguredState(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, state string) {
	t.Helper()
	parkDeviceConfigured(ctx, t, graph, state, "expired")
}

func parkDeviceConfigured(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, state, reason string) {
	t.Helper()
	tag, err := graph.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_queue q SET state=$2,
		parked_at=CASE WHEN $2='parked' THEN clock_timestamp() END,
		park_reason=CASE WHEN $2='parked' THEN $3 END,
		updated_at=clock_timestamp()
		FROM mdm_commands c, mdm_enrolments e
		WHERE c.id=q.command_id AND e.id=q.enrolment_id AND e.device_channel_id=$1 AND c.request_type='DeviceConfigured'`, graph.f.channel, state, reason)
	if err != nil || tag.RowsAffected() == 0 {
		t.Fatalf("set DeviceConfigured state %s: rows=%d err=%v", state, tag.RowsAffected(), err)
	}
}

// setupAssistantState reads the recorded AwaitingConfiguration of the device
// channel's enrolment; ok is false when none is recorded.
func setupAssistantState(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) (awaiting, ok bool) {
	t.Helper()
	err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT s.awaiting_configuration FROM mdm_setup_assistant_states s JOIN mdm_enrolments e ON e.id=s.enrolment_id WHERE e.device_channel_id=$1`, graph.f.channel).Scan(&awaiting)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return awaiting, true
}

// activateAwaitingADE drives the real Authenticate and activating TokenUpdate
// and returns the enrolment, which then holds exactly one queued
// DeviceConfigured.
func activateAwaitingADE(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) uuid.UUID {
	t.Helper()
	seedOwnedIssuedADE(t, graph)
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting"), true), 200)
	id, bit := readADEBit(ctx, t, graph)
	if !bit || id == uuid.Nil {
		t.Fatal("ADE activation precondition: want ade=true")
	}
	requireDeviceConfigured(ctx, t, graph, 1, "after the activating TokenUpdate")
	return id
}

// BMC-0133.12: a DeviceConfigured that expired (parked) or that the device
// refused (failed) no longer blocks the release. Fresh signed
// awaiting-configuration evidence in the same enrolment epoch queues a
// replacement; the dead entry stays as history.
func TestADEDeviceConfiguredReArmsAfterParkedOrFailed(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"parked", "failed"} {
		t.Run(state, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph := newOwnedCheckinGraph(t)
			activateAwaitingADE(ctx, t, graph)
			setDeviceConfiguredState(ctx, t, graph, state)
			requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting-again"), true), 200)
			got := deviceConfiguredQueue(ctx, t, graph)
			if len(got) != 2 || got[0].state != state || got[1].state != "queued" || got[0].commandUUID == got[1].commandUUID {
				t.Fatalf("after fresh awaiting evidence: %+v, want the %s entry then one new queued DeviceConfigured", got, state)
			}
			// The replacement dedupes like the first: a replay adds none.
			requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting-replay"), true), 200)
			requireDeviceConfigured(ctx, t, graph, 2, "replay after re-arm")
		})
	}
}

// A DeviceConfigured that is still queued, in flight or acknowledged keeps
// deduping: fresh awaiting evidence queues no second release.
func TestADEDeviceConfiguredDedupesLiveOrAcknowledged(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"queued", "in_flight", "acknowledged"} {
		t.Run(state, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph := newOwnedCheckinGraph(t)
			activateAwaitingADE(ctx, t, graph)
			if state != "queued" {
				setDeviceConfiguredState(ctx, t, graph, state)
			}
			requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting-again"), true), 200)
			got := deviceConfiguredQueue(ctx, t, graph)
			if len(got) != 1 || got[0].state != state {
				t.Fatalf("after fresh awaiting evidence: %+v, want only the %s entry", got, state)
			}
		})
	}
}

// A parked DeviceConfigured is not re-armed by a TokenUpdate that does not
// report AwaitingConfiguration.
func TestADEDeviceConfiguredParkedNeedsAwaitingEvidence(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph := newOwnedCheckinGraph(t)
	activateAwaitingADE(ctx, t, graph)
	if awaiting, ok := setupAssistantState(ctx, t, graph); !ok || !awaiting {
		t.Fatalf("activating TokenUpdate recorded awaiting=%v ok=%v, want awaiting", awaiting, ok)
	}
	setDeviceConfiguredState(ctx, t, graph, "parked")
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "configured"), false), 200)
	if awaiting, ok := setupAssistantState(ctx, t, graph); !ok || awaiting {
		t.Fatalf("configured TokenUpdate recorded awaiting=%v ok=%v, want not awaiting", awaiting, ok)
	}
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, graph.f.channel, "absent"), 200)
	got := deviceConfiguredQueue(ctx, t, graph)
	if len(got) != 1 || got[0].state != "parked" {
		t.Fatalf("not-awaiting TokenUpdates re-armed DeviceConfigured: %+v", got)
	}
}

// A manual enrolment records no Setup Assistant state.
func TestManualEnrolmentRecordsNoSetupAssistantState(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph := newOwnedCheckinGraph(t)
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(graph.f.channel), 200)
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "manual"), true), 200)
	if _, ok := setupAssistantState(ctx, t, graph); ok {
		t.Fatal("manual enrolment recorded a Setup Assistant state")
	}
}

// Automatic re-arm is bounded: the first release plus one replacement per
// enrolment epoch. A device that answers Error every time, or an iPhone in
// Lost Mode that parks the command with 12078, does not grow the queue on
// every awaiting TokenUpdate.
func TestADEDeviceConfiguredAutomaticReArmIsBounded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, state, reason string }{{"error", "failed", ""}, {"lost-mode", "parked", "lost-mode"}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
			defer cancel()
			graph := newOwnedCheckinGraph(t)
			activateAwaitingADE(ctx, t, graph)
			parkDeviceConfigured(ctx, t, graph, tc.state, tc.reason)
			requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting-1"), true), 200)
			requireDeviceConfigured(ctx, t, graph, 2, "first replacement")
			for i := 2; i <= 4; i++ {
				parkDeviceConfigured(ctx, t, graph, tc.state, tc.reason)
				requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, fmt.Sprintf("awaiting-%d", i)), true), 200)
				requireDeviceConfigured(ctx, t, graph, 2, fmt.Sprintf("awaiting TokenUpdate %d after the replacement", i))
			}
		})
	}
}

// The signed TokenUpdate path already refuses a checked-out enrolment and
// forces enabled=true, so the producer's own enabled and checked_out gates are
// reached only by a direct call. Each case parks the first release (which
// would otherwise re-arm) and calls the producer in a real transaction; the
// control proves the same call does queue when the gate is open.
func TestDeviceConfiguredProducerGates(t *testing.T) {
	t.Parallel()
	raw, err := plist.Marshal(map[string]any{"MessageType": "TokenUpdate", "AwaitingConfiguration": true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, sql string
		want      bool
	}{
		{"control", "", true},
		// A disabled enrolment carries no push token (mdm_enrolments CHECK).
		{"enabled-false", `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, false},
		// Checkout also ends the ADE epoch (ade cleared by trigger), so this
		// gate and the ade gate cannot be separated in a real row.
		{"checked-out", `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph := newOwnedCheckinGraph(t)
			enrolment := activateAwaitingADE(ctx, t, graph)
			setDeviceConfiguredState(ctx, t, graph, "parked")
			if tc.sql != "" {
				if _, err := graph.f.h.MigrationPool().Exec(ctx, tc.sql, enrolment); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := graph.f.h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			queued, err := queueDeviceConfiguredTx(ctx, tx, enrolment, true, raw)
			if err != nil || queued != tc.want {
				t.Fatalf("queued=%v err=%v, want queued=%v", queued, err, tc.want)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			want := 1
			if tc.want {
				want = 2
			}
			requireDeviceConfigured(ctx, t, graph, want, tc.name)
		})
	}
}
