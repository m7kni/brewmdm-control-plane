package recoverylock_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/recoverylock"
)

// report stores the device's SecurityInfo IsRecoveryLockEnabled answer for the
// enrolment. after places it a second after the database clock, this
// process's clock (custody resolution times come from the queue's clock) and
// the start of the device's recorded Authenticate generation; otherwise it is
// an hour old.
func (x *harness) report(t *testing.T, enrolment uuid.UUID, enabled, after bool) {
	t.Helper()
	value := "false"
	if enabled {
		value = "true"
	}
	observed := `LEAST(clock_timestamp(), $3::timestamptz) - interval '1 hour'`
	if after {
		observed = `GREATEST(clock_timestamp(), $3::timestamptz, (SELECT max(a.authenticated_at) FROM mdm_activation_lock_authentications a JOIN mdm_enrolments e ON e.device_channel_id=a.device_channel_id WHERE e.id=$1)) + interval '1 second'`
	}
	// The fact needs a command row of its own: a fixture may report before any
	// command exists.
	command := uuid.New()
	x.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',convert_to('synthetic SecurityInfo fixture','UTF8'),clock_timestamp()+interval '1 day')`, command, uuid.NewString())
	x.exec(t, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
VALUES($1,$4,'SecurityInfo','SecurityInfo/SecurityInfo/IsRecoveryLockEnabled',$2::jsonb,`+observed+`)
ON CONFLICT (enrolment_id,path) DO UPDATE SET value=EXCLUDED.value, observed_at=EXCLUDED.observed_at, command_id=EXCLUDED.command_id`, enrolment, value, time.Now().UTC(), command)
	var stored string
	if err := x.app.QueryRow(context.Background(), `SELECT value::text FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/IsRecoveryLockEnabled' AND command_id=$2`, enrolment, command).Scan(&stored); err != nil || stored != value {
		t.Fatalf("report fixture stored %q err=%v, want %s", stored, err, value)
	}
}

// newGeneration starts a new MDM Authenticate generation for the device. Its
// recorded start is placed a second after every report already stored for the
// device and after both clocks, so earlier reports are strictly older.
func (x *harness) newGeneration(t *testing.T, channel string) {
	t.Helper()
	x.exec(t, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New())
	x.exec(t, `UPDATE mdm_activation_lock_authentications SET authenticated_at=GREATEST(clock_timestamp(), $2::timestamptz, (SELECT max(f.observed_at) FROM mdm_inventory_facts f JOIN mdm_enrolments e ON e.id=f.enrolment_id WHERE e.device_channel_id=$1)) + interval '1 second' WHERE device_channel_id=$1`, channel, time.Now().UTC())
}

// reauthenticate starts a new generation, as a re-enrolment without erase
// does, and clears the device's queue.
func (x *harness) reauthenticate(t *testing.T, enrolment uuid.UUID, channel string) {
	t.Helper()
	x.newGeneration(t, channel)
	x.exec(t, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment)
}

func adopt(credential uuid.UUID) recoverylock.ChangeRequest {
	return recoverylock.ChangeRequest{Operation: recoverylock.OperationAdopt, CredentialID: credential}
}

func (x *harness) credential(t *testing.T, owner auth.Session, enrolment, id uuid.UUID) recoverylock.Credential {
	t.Helper()
	for _, credential := range x.status(t, owner, enrolment).Credentials {
		if credential.CredentialID == id {
			return credential
		}
	}
	t.Fatalf("credential %s missing from status", id)
	return recoverylock.Credential{}
}

// clearAcknowledged sets and verifies a password, then clears it and
// acknowledges the clear. It returns the cleared password's version and the
// clear's version.
func (x *harness) clearAcknowledged(t *testing.T, owner auth.Session, enrolment uuid.UUID) (recoverylock.Receipt, recoverylock.Receipt) {
	t.Helper()
	ctx := context.Background()
	held, err := x.service.RequestChange(ctx, owner, enrolment, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, enrolment, true)
	clearing, err := x.service.RequestChange(ctx, owner, enrolment, change(recoverylock.OperationClear), key())
	if err != nil {
		t.Fatal(err)
	}
	body := decode(t, x.deliver(t, enrolment).Body)
	if next := x.answer(t, enrolment, body.CommandUUID, "Acknowledged", nil); next.Command != nil {
		t.Fatalf("clear queued %s", next.Command.RequestType)
	}
	return held, clearing
}

// TestRecoveryLockClearedPasswordStaysRevealableUntilTheDeviceReportsTheLockOff
// is BMC-0443 AC1: an acknowledged clear does not retire the password it
// removed until a SecurityInfo answer from the device's current Authenticate
// generation, received after the clear, reports the lock off. Earlier or
// contrary reports keep it revealable; the confirming report makes it
// superseded, and the next accepted change persists and audits that.
func TestRecoveryLockClearedPasswordStaysRevealableUntilTheDeviceReportsTheLockOff(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, channel := x.enrol(t, appleSiliconMac)
	// A lock-off report from this generation but from before the clear was
	// acknowledged proves nothing. The generation is placed two hours back so
	// only the clear's own time can exclude the hour-old report.
	x.exec(t, `UPDATE mdm_activation_lock_authentications SET authenticated_at=clock_timestamp()-interval '2 hours' WHERE device_channel_id=$1`, channel)
	x.report(t, mac, false, false)
	held, clearing := x.clearAcknowledged(t, owner, mac)
	password := x.reveal(t, owner, mac, held.CredentialID)
	if got := x.state(t, held.CredentialID); got != recoverylock.StateRetiring {
		t.Fatalf("cleared password state=%s, want retiring", got)
	}
	if x.state(t, clearing.CredentialID) != recoverylock.StateCleared {
		t.Fatal("the clear did not settle")
	}
	if got := x.credential(t, owner, mac, held.CredentialID); got.State != recoverylock.StateRetiring || !got.Revealable {
		t.Fatalf("cleared password reads %+v", got)
	}
	if got := x.readiness(t, owner, mac); got.RecoveryLock.Credential != recoverylock.CredentialCleared || got.RecoveryLock.Ready {
		t.Fatalf("readiness after an acknowledged clear %+v", got)
	}
	// Rotation and clear cannot present a retiring password.
	for _, operation := range []string{recoverylock.OperationRotate, recoverylock.OperationClear} {
		if _, err := x.service.RequestChange(ctx, owner, mac, change(operation), key()); !errors.Is(err, recoverylock.ErrConflict) {
			t.Fatalf("%s over a retiring password err=%v", operation, err)
		}
	}
	// A later report that the lock is still on keeps it revealable.
	x.report(t, mac, true, true)
	if again := x.reveal(t, owner, mac, held.CredentialID); again.Password != password.Password || again.State != recoverylock.StateRetiring || !again.GenerationCurrent {
		t.Fatalf("retiring reveal %+v", again)
	}
	// A lock-off report observed after the clear but before the current
	// Authenticate generation began is not a current-generation report.
	x.report(t, mac, false, true)
	x.newGeneration(t, channel)
	if got := x.credential(t, owner, mac, held.CredentialID); got.State != recoverylock.StateRetiring || !got.Revealable {
		t.Fatalf("a previous generation's report retired the password: %+v", got)
	}
	// The current generation's lock-off report retires it.
	x.report(t, mac, false, true)
	if got := x.credential(t, owner, mac, held.CredentialID); got.State != recoverylock.StateSuperseded || got.Revealable {
		t.Fatalf("confirmed cleared password reads %+v", got)
	}
	before := x.counts(t)
	if _, err := x.service.Reveal(ctx, owner, mac, held.CredentialID, "device_recovery"); !errors.Is(err, recoverylock.ErrConflict) {
		t.Fatalf("confirmed cleared password reveal err=%v", err)
	}
	if after := x.counts(t); after != before {
		t.Fatalf("refused reveal effects %v -> %v", before, after)
	}
	// Readers see superseded at once; the next accepted change writes it and
	// audits it value-free.
	if x.state(t, held.CredentialID) != recoverylock.StateRetiring {
		t.Fatal("a read wrote custody state")
	}
	if _, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key()); err != nil {
		t.Fatal(err)
	}
	if got := x.state(t, held.CredentialID); got != recoverylock.StateSuperseded {
		t.Fatalf("the next change did not persist the retirement: %s", got)
	}
	var data string
	if err := x.app.QueryRow(ctx, `SELECT data::text FROM audit_events WHERE event_type='mdm.recovery-lock.change-resolved' AND data->>'credentialId'=$1 AND data->>'outcome'='superseded'`, held.CredentialID.String()).Scan(&data); err != nil {
		t.Fatalf("retirement audit: %v", err)
	}
}

// A verified new password proves the device no longer holds a retiring one.
func TestRecoveryLockVerifiedSetSupersedesARetiringPassword(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, _ := x.enrol(t, appleSiliconMac)
	held, _ := x.clearAcknowledged(t, owner, mac)
	next, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	set, _ := x.complete(t, mac, true)
	if set.Command["CurrentPassword"] != nil {
		t.Fatal("a set after a clear presented the retiring password")
	}
	if x.state(t, next.CredentialID) != recoverylock.StateCurrent || x.state(t, held.CredentialID) != recoverylock.StateSuperseded {
		t.Fatal("a verified set did not supersede the retiring password")
	}
}

// TestRecoveryLockAdoptVerifiesAKeptLockBeforeRebinding is BMC-0443 AC2: after
// a re-enrolment without erase the device still holds its Recovery Lock. An
// Owner adoption presents the stale stored password in VerifyRecoveryLock and
// rebinds it to the new generation only on PasswordVerified=true.
func TestRecoveryLockAdoptVerifiesAKeptLockBeforeRebinding(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, channel := x.enrol(t, appleSiliconMac)
	held, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, mac, true)
	password := x.reveal(t, owner, mac, held.CredentialID)

	// Nothing is stale yet: adopting a current-generation version is refused.
	x.report(t, mac, true, true)
	refuse := func(name string, session auth.Session, enrolment uuid.UUID, r recoverylock.ChangeRequest, want error) {
		t.Helper()
		before := x.counts(t)
		if _, err := x.service.RequestChange(ctx, session, enrolment, r, key()); !errors.Is(err, want) {
			t.Fatalf("%s err=%v, want %v", name, err, want)
		}
		if after := x.counts(t); after != before {
			t.Fatalf("%s refusal effects %v -> %v", name, before, after)
		}
	}
	refuse("adopt of a current-generation version", owner, mac, adopt(held.CredentialID), recoverylock.ErrConflict)

	// The device re-enrols without erase. Its earlier lock report predates the
	// new generation.
	x.reauthenticate(t, mac, channel)
	refuse("adopt on a report from the previous generation", owner, mac, adopt(held.CredentialID), recoverylock.ErrIneligible)
	x.report(t, mac, false, true)
	refuse("adopt with the lock reported off", owner, mac, adopt(held.CredentialID), recoverylock.ErrIneligible)
	x.exec(t, `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1`, mac)
	refuse("adopt with no lock report", owner, mac, adopt(held.CredentialID), recoverylock.ErrIneligible)
	x.report(t, mac, true, true)
	for _, role := range []string{"operator", "auditor"} {
		session := x.session(t, role)
		refuse(role+" adopt", session, mac, adopt(held.CredentialID), recoverylock.ErrForbidden)
	}
	stale := x.session(t, "owner")
	x.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, stale.ID)
	refuse("stale-session adopt", stale, mac, adopt(held.CredentialID), recoverylock.ErrForbidden)
	refuse("Admin adopt of an unknown version", x.session(t, "admin"), mac, adopt(uuid.New()), recoverylock.ErrNotFound)
	other, _ := x.enrol(t, appleSiliconMac)
	x.report(t, other, true, true)
	refuse("adopt of another Mac's version", owner, other, adopt(held.CredentialID), recoverylock.ErrNotFound)

	// A refused adoption: the device does not confirm the password. Nothing
	// is rebound and the stale password stays revealable.
	first, err := x.service.RequestChange(ctx, owner, mac, adopt(held.CredentialID), key())
	if err != nil {
		t.Fatal(err)
	}
	if first.Operation != recoverylock.OperationAdopt || first.State != recoverylock.StateVerifying || first.CredentialID == held.CredentialID {
		t.Fatalf("adoption receipt %+v", first)
	}
	var raw []byte
	if err = x.app.QueryRow(ctx, `SELECT raw_payload FROM mdm_commands WHERE command_uuid=$1`, first.CommandUUID.String()).Scan(&raw); err != nil || string(raw) != "BREWMDM-SEALED:VerifyRecoveryLock" {
		t.Fatalf("queued body %q err=%v, want the sealed placeholder", raw, err)
	}
	refuse("a second open change", owner, mac, adopt(held.CredentialID), recoverylock.ErrConflict)
	reply := x.deliver(t, mac)
	if reply.Command == nil || reply.Command.RequestType != "VerifyRecoveryLock" {
		t.Fatalf("delivered %+v, want VerifyRecoveryLock", reply.Command)
	}
	verify := decode(t, reply.Body)
	if verify.Command["Password"] != password.Password || len(verify.Command) != 2 {
		t.Fatalf("adoption did not present exactly the stored password: keys %v", keys(verify.Command))
	}
	x.answer(t, mac, verify.CommandUUID, "Acknowledged", map[string]any{"PasswordVerified": false})
	if x.state(t, first.CredentialID) != recoverylock.StateFailed || x.state(t, held.CredentialID) != recoverylock.StateCurrent {
		t.Fatal("an unconfirmed adoption changed custody")
	}
	if got := x.readiness(t, owner, mac); got.RecoveryLock.Credential != recoverylock.CredentialStale || got.RecoveryLock.Ready {
		t.Fatalf("readiness after a refused adoption %+v", got)
	}
	if again := x.reveal(t, owner, mac, held.CredentialID); again.Password != password.Password || again.GenerationCurrent {
		t.Fatalf("stale reveal after a refused adoption %+v", again)
	}
	if _, err = x.service.Reveal(ctx, owner, mac, first.CredentialID, "device_recovery"); !errors.Is(err, recoverylock.ErrConflict) {
		t.Fatalf("failed adoption reveal err=%v", err)
	}

	// A verified adoption rebinds the password to the current generation.
	second, err := x.service.RequestChange(ctx, owner, mac, adopt(held.CredentialID), key())
	if err != nil {
		t.Fatal(err)
	}
	verify = decode(t, x.deliver(t, mac).Body)
	if verify.Command["Password"] != password.Password {
		t.Fatal("adoption did not present the stored password")
	}
	x.answer(t, mac, verify.CommandUUID, "Acknowledged", map[string]any{"PasswordVerified": true})
	if x.state(t, second.CredentialID) != recoverylock.StateCurrent || x.state(t, held.CredentialID) != recoverylock.StateSuperseded {
		t.Fatal("a verified adoption did not rebind the password")
	}
	if got := x.readiness(t, owner, mac); got.RecoveryLock.Credential != recoverylock.CredentialCurrent || !got.RecoveryLock.Ready {
		t.Fatalf("readiness after adoption %+v", got)
	}
	adopted := x.reveal(t, owner, mac, second.CredentialID)
	if adopted.Password != password.Password || !adopted.GenerationCurrent || adopted.State != recoverylock.StateCurrent {
		t.Fatalf("adopted reveal %+v", adopted)
	}
	refuse("adopt over a current-generation version", owner, mac, adopt(held.CredentialID), recoverylock.ErrConflict)

	// The adopted version is an ordinary current version: a rotation presents it.
	rotation, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationRotate), key())
	if err != nil {
		t.Fatal(err)
	}
	set, _ := x.complete(t, mac, true)
	if set.Command["CurrentPassword"] != password.Password {
		t.Fatal("rotation did not present the adopted password")
	}
	if x.state(t, rotation.CredentialID) != recoverylock.StateCurrent || x.state(t, second.CredentialID) != recoverylock.StateSuperseded {
		t.Fatal("rotation did not supersede the adopted version")
	}
	var requested, resolved int
	if err = x.app.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type='mdm.recovery-lock.change-requested' AND data->>'operation'='adopt'),
  count(*) FILTER (WHERE event_type='mdm.recovery-lock.change-resolved' AND data->>'operation'='adopt')
FROM audit_events`).Scan(&requested, &resolved); err != nil || requested != 2 || resolved != 2 {
		t.Fatalf("adoption audit requested=%d resolved=%d err=%v", requested, resolved, err)
	}
}

// An adoption whose VerifyRecoveryLock leaves the queue unanswered adopted
// nothing: it fails, never reads as uncertain, and the stale password stays.
func TestRecoveryLockUnansweredAdoptionFails(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, channel := x.enrol(t, appleSiliconMac)
	held, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, mac, true)
	x.reauthenticate(t, mac, channel)
	x.report(t, mac, true, true)
	adoption, err := x.service.RequestChange(ctx, owner, mac, adopt(held.CredentialID), key())
	if err != nil {
		t.Fatal(err)
	}
	if reply := x.deliver(t, mac); reply.Command == nil || reply.Command.RequestType != "VerifyRecoveryLock" {
		t.Fatalf("delivered %+v", reply.Command)
	}
	x.exec(t, `UPDATE mdm_enrolment_queue q SET state='parked', parked_at=clock_timestamp(), park_reason='expired' FROM mdm_commands c WHERE c.id=q.command_id AND c.command_uuid=$1`, adoption.CommandUUID.String())
	if got := x.credential(t, owner, mac, adoption.CredentialID); got.State != recoverylock.StateFailed || got.Revealable {
		t.Fatalf("unanswered adoption reads %+v", got)
	}
	if got := x.credential(t, owner, mac, held.CredentialID); got.State != recoverylock.StateCurrent || !got.Revealable || got.GenerationCurrent {
		t.Fatalf("stale password reads %+v", got)
	}
	// A verify cannot reopen an adoption.
	if _, err = x.service.RequestChange(ctx, owner, mac, recoverylock.ChangeRequest{Operation: recoverylock.OperationVerify, CredentialID: adoption.CredentialID}, key()); !errors.Is(err, recoverylock.ErrConflict) {
		t.Fatalf("verify of a failed adoption err=%v", err)
	}
	if _, err = x.service.RequestChange(ctx, owner, mac, adopt(held.CredentialID), key()); err != nil {
		t.Fatalf("a new adoption after an unanswered one: %v", err)
	}
	if x.state(t, adoption.CredentialID) != recoverylock.StateFailed {
		t.Fatal("the next change did not settle the unanswered adoption")
	}
}

// The database keeps an adoption's shape: it is verified by the command it
// was queued with and names the stale version it copies.
func TestRecoveryLockAdoptionShapeIsEnforcedByTheDatabase(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, channel := x.enrol(t, appleSiliconMac)
	held, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, mac, true)
	x.reauthenticate(t, mac, channel)
	x.report(t, mac, true, true)
	adoption, err := x.service.RequestChange(ctx, owner, mac, adopt(held.CredentialID), key())
	if err != nil {
		t.Fatal(err)
	}
	for name, statement := range map[string]string{
		"uncertain adoption":      `UPDATE mdm_recovery_lock_custody SET state='uncertain', resolved_at=clock_timestamp() WHERE id=$1`,
		"pending adoption":        `UPDATE mdm_recovery_lock_custody SET state='pending' WHERE id=$1`,
		"other verifier":          `UPDATE mdm_recovery_lock_custody SET verify_command_id=NULL WHERE id=$1`,
		"failed without verifier": `UPDATE mdm_recovery_lock_custody SET state='failed', resolved_at=clock_timestamp(), verify_command_id=NULL WHERE id=$1`,
	} {
		if _, err := x.app.Exec(ctx, statement, adoption.CredentialID); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// The change shape the HTTP route also relies on: verify and adopt name a
// credential, set, rotate and clear never do, and nothing else is admitted.
func TestRecoveryLockChangeRequestShapes(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	for _, tc := range []struct {
		r    recoverylock.ChangeRequest
		want bool
	}{
		{recoverylock.ChangeRequest{Operation: recoverylock.OperationSet}, true},
		{recoverylock.ChangeRequest{Operation: recoverylock.OperationRotate}, true},
		{recoverylock.ChangeRequest{Operation: recoverylock.OperationClear}, true},
		{recoverylock.ChangeRequest{Operation: recoverylock.OperationVerify, CredentialID: id}, true},
		{recoverylock.ChangeRequest{Operation: recoverylock.OperationAdopt, CredentialID: id}, true},
		{recoverylock.ChangeRequest{Operation: recoverylock.OperationSet, CredentialID: id}, false},
		{recoverylock.ChangeRequest{Operation: recoverylock.OperationAdopt}, false},
		{recoverylock.ChangeRequest{Operation: recoverylock.OperationVerify}, false},
		{recoverylock.ChangeRequest{Operation: "erase", CredentialID: id}, false},
	} {
		if got := recoverylock.ValidChangeRequest(tc.r); got != tc.want {
			t.Errorf("%+v valid=%v, want %v", tc.r, got, tc.want)
		}
	}
}

// TestRecoveryLockAdoptionSources covers each kind of stale source an Owner
// may name. A superseded or failed version is refused without effect, and a
// clear (which holds no password) is not found. A retiring password (a clear
// the device acknowledged but never confirmed, then a re-enrolment with the
// lock still reported on) may be adopted: it is presented only through
// VerifyRecoveryLock, never as a SetRecoveryLock CurrentPassword.
func TestRecoveryLockAdoptionSources(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, channel := x.enrol(t, appleSiliconMac)
	superseded, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, mac, true)
	failed, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationRotate), key())
	if err != nil {
		t.Fatal(err)
	}
	refused := decode(t, x.deliver(t, mac).Body)
	x.answer(t, mac, refused.CommandUUID, "Error", map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": 1, "ErrorDomain": "synthetic"}}})
	retiring, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationRotate), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, mac, true)
	clearing, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationClear), key())
	if err != nil {
		t.Fatal(err)
	}
	clearBody := decode(t, x.deliver(t, mac).Body)
	x.answer(t, mac, clearBody.CommandUUID, "Acknowledged", nil)
	for id, want := range map[uuid.UUID]string{superseded.CredentialID: recoverylock.StateSuperseded, failed.CredentialID: recoverylock.StateFailed, retiring.CredentialID: recoverylock.StateRetiring, clearing.CredentialID: recoverylock.StateCleared} {
		if got := x.state(t, id); got != want {
			t.Fatalf("fixture version state=%s, want %s", got, want)
		}
	}
	password := x.reveal(t, owner, mac, retiring.CredentialID)

	// The Mac re-enrols without erase and still reports its lock on.
	x.reauthenticate(t, mac, channel)
	x.report(t, mac, true, true)
	for name, tc := range map[string]struct {
		source uuid.UUID
		want   error
	}{
		"superseded source": {superseded.CredentialID, recoverylock.ErrConflict},
		"failed source":     {failed.CredentialID, recoverylock.ErrConflict},
		"clear source":      {clearing.CredentialID, recoverylock.ErrNotFound},
	} {
		before := x.counts(t)
		if _, err := x.service.RequestChange(ctx, owner, mac, adopt(tc.source), key()); !errors.Is(err, tc.want) {
			t.Fatalf("adopt of a %s err=%v, want %v", name, err, tc.want)
		}
		if after := x.counts(t); after != before {
			t.Fatalf("%s refusal effects %v -> %v", name, before, after)
		}
	}

	setCommands := func() int {
		t.Helper()
		var n int
		if err := x.app.QueryRow(ctx, `SELECT count(*) FROM mdm_commands WHERE request_type='SetRecoveryLock'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	setsBefore := setCommands()
	adoption, err := x.service.RequestChange(ctx, owner, mac, adopt(retiring.CredentialID), key())
	if err != nil {
		t.Fatalf("adopt of a retiring source: %v", err)
	}
	reply := x.deliver(t, mac)
	if reply.Command == nil || reply.Command.RequestType != "VerifyRecoveryLock" {
		t.Fatalf("delivered %+v, want VerifyRecoveryLock", reply.Command)
	}
	verify := decode(t, reply.Body)
	if verify.Command["Password"] != password.Password || len(verify.Command) != 2 {
		t.Fatalf("retiring adoption body keys %v, want RequestType and Password only", keys(verify.Command))
	}
	if next := x.answer(t, mac, verify.CommandUUID, "Acknowledged", map[string]any{"PasswordVerified": true}); next.Command != nil {
		t.Fatalf("adoption queued %s", next.Command.RequestType)
	}
	if got := setCommands(); got != setsBefore {
		t.Fatalf("the adoption queued SetRecoveryLock: %d -> %d", setsBefore, got)
	}
	if x.state(t, adoption.CredentialID) != recoverylock.StateCurrent || x.state(t, retiring.CredentialID) != recoverylock.StateSuperseded {
		t.Fatal("a verified adoption of a retiring password did not rebind it")
	}
}
