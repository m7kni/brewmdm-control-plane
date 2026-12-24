package checkin

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// Exercise the mounted signed handler, not just the bridge's SQL transition.
// CheckOut must end the enrolled ADE epoch and retain a signed-checkout event;
// a manual enrolment keeps its own history without creating a bridge event.
func TestADEDeviceSignedCheckOut(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"active", "manual"} {
		t.Run(state, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			var graph *ownedCheckinGraph
			var assignment *ownedADEAssignment
			var id uuid.UUID
			if state == "active" {
				graph, assignment, id = activeADEBridge(ctx, t)
			} else {
				graph = newOwnedCheckinGraph(t)
				requireSignedStatus(ctx, t, graph.transport, adeAuthenticate(graph.f.channel), 200)
				requireSignedStatus(ctx, t, graph.transport, raceToken(t, graph.f.channel, "manual-checkout"), 200)
				id, _ = readADEBit(ctx, t, graph)
			}
			reply := runSignedCheckin(ctx, graph.transport, map[string]any{"MessageType": "CheckOut", "UDID": graph.f.channel})
			if state != "manual" {
				var terminal bool
				if err := graph.f.pool.QueryRow(ctx, `SELECT b.state='checked-out' AND EXISTS(SELECT 1 FROM mdm_ade_bridge_events e WHERE e.challenge_sha256=b.challenge_sha256 AND e.revision=b.revision AND e.kind='checked-out' AND e.reason='signed-checkout') FROM mdm_ade_enrolment_bridges b WHERE b.claimed_udid=$1`, graph.f.channel).Scan(&terminal); err != nil || !terminal {
					t.Fatalf("signed CheckOut did not commit terminal bridge and audit: reply=%+v terminal=%v err=%v", reply, terminal, err)
				}
			}
			if reply.err != nil || reply.status != 200 || len(reply.body) != 0 {
				t.Fatalf("CheckOut reply=%+v", reply)
			}
			var ended bool
			if err := graph.f.pool.QueryRow(ctx, `SELECT NOT enabled AND checked_out AND NOT ade AND token_update_tally=0 AND topic IS NULL AND push_magic IS NULL AND token_hex IS NULL AND EXISTS(SELECT 1 FROM mdm_issued_access_rights r WHERE r.enrolment_id=e.id) FROM mdm_enrolments e WHERE id=$1`, id).Scan(&ended); err != nil || !ended {
				t.Fatalf("CheckOut did not end enrolment and retain issued rights: ended=%v err=%v", ended, err)
			}
			// A replay must neither resurrect the epoch nor append a second event.
			_ = runSignedCheckin(ctx, graph.transport, map[string]any{"MessageType": "CheckOut", "UDID": graph.f.channel})
			var events int
			if err := graph.f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_bridge_events e JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256) WHERE b.claimed_udid=$1 AND e.kind='checked-out'`, graph.f.channel).Scan(&events); err != nil {
				t.Fatal(err)
			}
			want := 1
			if state == "manual" {
				want = 0
			}
			if events != want || channelADE(ctx, t, graph) {
				t.Fatalf("CheckOut replay changed terminal evidence: events=%d ade=%v", events, channelADE(ctx, t, graph))
			}

			read := channelHoldReader(t, graph.f.h)
			var checkedOutAt time.Time
			if state == "manual" {
				// Compare with the time of the accepted mutation before Authenticate
				// overwrites it. The checked-out flag alone isn't evidence of a signature.
				if err := graph.f.pool.QueryRow(ctx, `SELECT updated_at FROM mdm_enrolments WHERE id=$1`, id).Scan(&checkedOutAt); err != nil {
					t.Fatal(err)
				}
			} else if err := graph.f.pool.QueryRow(ctx, `SELECT occurred_at FROM mdm_ade_bridge_events WHERE kind='checked-out' AND actual_enrolment_id=$1`, id).Scan(&checkedOutAt); err != nil {
				t.Fatal(err)
			}
			if detail := read(id); detail.Enrolment.State != "checked-out" || len(detail.History) != 1 || detail.History[0].Kind != "checked-out" || !detail.History[0].At.Equal(checkedOutAt) {
				t.Fatalf("after replay: state=%s history=%+v, want one signed CheckOut at %v", detail.Enrolment.State, detail.History, checkedOutAt)
			}

			fresh, cert := issuedSignerTransport(t, graph.f.h, graph.server)
			if assignment != nil {
				seedOwnedIssuedBridge(t, graph, assignment, cert)
			}
			requireSignedStatus(ctx, t, fresh, adeAuthenticate(graph.f.channel), 200)
			requireSignedStatus(ctx, t, fresh, raceToken(t, graph.f.channel, "ade-return"), 200)
			if returned, ade := readADEBit(ctx, t, graph); returned != id || ade != (state == "active") {
				t.Fatal("fresh enrolment did not activate on the original record with the right ADE state")
			}
			if state == "manual" {
				// The old signer cannot end the new enrolment or add history.
				requireSignedStatus(ctx, t, graph.transport, signedCheckOut(graph.f.channel), 400)
			}
			detail := read(id)
			if detail.Enrolment.State != "active" || len(detail.History) != 2 || detail.History[0].Kind != "profile-replaced" ||
				detail.History[1].Kind != "checked-out" || !detail.History[1].At.Equal(checkedOutAt) {
				t.Fatalf("returned record state=%s history=%+v, want the profile replacement and exact signed CheckOut", detail.Enrolment.State, detail.History)
			}
		})
	}
}

// CheckOut holds the channel/lineage/target prefix while waiting on the bridge.
// Eligibility clear writers hold ADE credential or sync-state locks and then
// wait on that target. CheckOut must not acquire either of those earlier locks:
// after the bridge hold is released, both operations must finish without 40P01.
func TestADECheckOutAgainstEligibilityClearLockOrder(t *testing.T) {
	t.Parallel()
	for _, writer := range []string{"token-import", "sync-clear"} {
		t.Run(writer, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			graph, seeded, id := activeADEBridge(ctx, t)
			before := databaseDeadlocks(ctx, t, graph)
			hold := holdBridge(ctx, t, graph, "active")
			checkedOut := make(chan signedReply, 1)
			go func() {
				checkedOut <- runSignedCheckin(ctx, graph.transport, map[string]any{"MessageType": "CheckOut", "UDID": graph.f.channel})
			}()
			waitForLockWaiters(ctx, t, graph, 1)
			written := make(chan error, 1)
			if writer == "token-import" {
				importer := seeded.separateCustody(t, graph)
				go func() { _, err := importer.tryReimportWith(ctx, otherAccount, otherAccountOptions); written <- err }()
			} else {
				concurrent := seeded.separatePool(t, graph)
				tx, err := concurrent.store.BeginSync(ctx, concurrent.binding)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Close(ctx)
				if err = tx.Apply(ctx, []ade.Device{adeDevice("SERIAL", "", "", "deleted", time.Now())}, time.Now()); err != nil {
					t.Fatal(err)
				}
				go func() { written <- tx.Commit(ctx, adesync.Cursor{Value: "checkout-sync", ObservedAt: time.Now()}) }()
			}
			waitForLockWaitersOr(ctx, t, graph, 2, written)
			if err := hold.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if reply := <-checkedOut; reply.err != nil || reply.status != 200 {
				t.Fatalf("CheckOut reply=%+v", reply)
			}
			if err := <-written; err != nil {
				t.Fatal("eligibility clear", err)
			}
			requireNoDeadlock(ctx, t, graph, before)
			if adeBridgeState(ctx, t, graph) != "checked-out" || readTargetADE(ctx, t, graph, id) || channelADE(ctx, t, graph) {
				t.Fatal("concurrent CheckOut did not end ADE epoch")
			}
		})
	}
}
