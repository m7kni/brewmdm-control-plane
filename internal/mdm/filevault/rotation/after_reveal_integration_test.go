package rotation_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// saveSetting saves one runtime setting as a fresh Owner, as the Settings
// page does. Each key is saved once, so the expected revision is 0.
func (x *harness) saveSetting(key, value string) {
	x.t.Helper()
	user, session := x.session("owner", 0)
	settings := runtimesettings.NewStore(x.h.ApplicationPool(), runtimesettings.Shipped)
	owner := auth.Session{ID: session.String(), UserID: user.String(), Scope: auth.GeneralSession}
	if _, err := settings.Update(x.ctx, owner, key, json.RawMessage(value), 0); err != nil {
		x.t.Fatal(err)
	}
}

// revealedAgo stands in for a reveal of the current key: the reveal route's
// own stamp is proven in internal/mdm/filevault.
func (x *harness) revealedAgo(interval string) {
	x.t.Helper()
	x.exec(`UPDATE mdm_filevault_status SET revealed_since_rotation=true,first_revealed_at=clock_timestamp()-$2::interval WHERE device_channel_id=$1`, x.device, interval)
}

func (x *harness) sweepAfterReveal(enabled bool) int {
	x.t.Helper()
	queued, err := rotation.SweepAfterReveal(x.ctx, x.h.ApplicationPool(), enabled)
	if err != nil {
		x.t.Fatal(err)
	}
	return queued
}

// TestRotationAfterRevealFollowsTheOwnerSettingThroughTheCustodyPath is #340
// AC3: with the Owner's rotate-after-reveal setting on, a revealed key is
// rotated by the server through the on-demand custody path once the delay has
// passed, with a value-free server audit fact, only while the escrow switch is
// on and only once per reveal. The setting ships off.
func TestRotationAfterRevealFollowsTheOwnerSettingThroughTheCustodyPath(t *testing.T) {
	logs := captureLogs(t)
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	fromGeneration := x.currentGeneration()

	// Off by default: a key revealed long ago is not rotated.
	x.revealedAgo("3 days")
	if got := x.sweepAfterReveal(true); got != 0 || len(x.scheduledRotations()) != 0 {
		t.Fatalf("sweep with the setting off queued %d", got)
	}
	x.saveSetting("mdm.fileVault.rotateAfterReveal", "true")
	// The escrow switch gates it exactly as it gates the other producers.
	if got := x.sweepAfterReveal(false); got != 0 || len(x.scheduledRotations()) != 0 {
		t.Fatalf("sweep with the escrow switch off queued %d", got)
	}
	// Not before the shipped one-hour delay.
	x.revealedAgo("30 minutes")
	if got := x.sweepAfterReveal(true); got != 0 || len(x.scheduledRotations()) != 0 {
		t.Fatalf("sweep inside the shipped delay queued %d", got)
	}
	// Nor before the delay an Owner sets.
	x.saveSetting("mdm.fileVault.rotateAfterRevealDelaySeconds", "7200")
	x.revealedAgo("90 minutes")
	if got := x.sweepAfterReveal(true); got != 0 || len(x.scheduledRotations()) != 0 {
		t.Fatalf("sweep inside the Owner's delay queued %d", got)
	}
	x.revealedAgo("121 minutes")
	if got := x.sweepAfterReveal(true); got != 1 {
		t.Fatalf("sweep of a due revealed key queued %d", got)
	}
	queued := x.scheduledRotations()
	if len(queued) != 1 || queued[0].state != "queued" || queued[0].source != "after-reveal" || queued[0].requestedBy != nil || !bytes.Equal(queued[0].raw, rotation.Placeholder) {
		t.Fatalf("rotation after reveal %+v, want a queued server rotation holding only the sealed placeholder", queued)
	}
	var actor *uuid.UUID
	var data string
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT actor_user_id,data::text FROM audit_events WHERE event_type='mdm.filevault.rotation-scheduled' AND subject_id=$1`, filevault.AuditSubject(x.device)).Scan(&actor, &data); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(data), &fields); err != nil || actor != nil || len(fields) != 4 || fields["rotationId"] != queued[0].id.String() || fields["fromGeneration"] != float64(fromGeneration) || fields["reason"] != "after-reveal" {
		t.Fatalf("rotation-scheduled audit actor=%v data=%s", actor, data)
	}
	// An open rotation is never queued twice, and the key stays recoverable.
	if got := x.sweepAfterReveal(true); got != 0 || len(x.scheduledRotations()) != 1 {
		t.Fatalf("second sweep queued %d", got)
	}
	if verdict := x.verdict(); verdict.State != "rotation_pending" || !verdict.Recoverable {
		t.Fatalf("verdict with a rotation after reveal queued %+v", verdict)
	}

	// Delivery is the on-demand materialiser, and the new key is escrowed.
	reply := x.deliver(x.queue)
	if reply.Command == nil || reply.Command.RequestType != rotation.RequestType || !bytes.Equal(reply.Command.Raw, rotation.Placeholder) {
		t.Fatalf("delivered %+v", reply.Command)
	}
	body := decode(t, reply.Body)
	if body.CommandUUID != queued[0].command || body.Command.FileVaultUnlock["Password"] != oldPRK || !bytes.Equal(body.Command.ReplyEncryptionCertificate, x.certDER) {
		t.Fatal("the rotation after reveal was not built by the custody materialiser")
	}
	x.answer(body.CommandUUID, "Acknowledged", map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": syntheticCMS(t, x.cert, []byte(newPRK))}})
	x.securityInfo(newPRK)
	if got := x.rotationState(queued[0].id); got != "completed" || x.currentGeneration() != fromGeneration+1 {
		t.Fatalf("rotation after reveal %s generation %d", got, x.currentGeneration())
	}
	// Nobody has revealed the new key, so nothing more is due.
	var revealed *time.Time
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT first_revealed_at FROM mdm_filevault_status WHERE device_channel_id=$1`, x.device).Scan(&revealed); err != nil || revealed != nil {
		t.Fatalf("the new key inherited the old key's reveal stamp %v (err=%v)", revealed, err)
	}
	if got := x.sweepAfterReveal(true); got != 0 {
		t.Fatalf("sweep after completion queued %d", got)
	}

	dump := dumpDurable(t, x)
	for _, prk := range []string{oldPRK, newPRK} {
		for _, form := range forms(prk) {
			if bytes.Contains(dump, []byte(form)) {
				t.Fatalf("a personal recovery key reached durable storage as %q", form)
			}
			if bytes.Contains(logs.Bytes(), []byte(form)) {
				t.Fatalf("a personal recovery key reached the process log as %q", form)
			}
		}
	}
}
