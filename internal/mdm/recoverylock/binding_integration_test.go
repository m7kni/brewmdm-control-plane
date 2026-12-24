package recoverylock_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/recoverylock"
)

var refusedAnswer = map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": 1, "ErrorDomain": "synthetic"}}}

// failRotations leaves count refused rotations newer than the held version.
func (x *harness) failRotations(t *testing.T, owner auth.Session, enrolment uuid.UUID, count int) {
	t.Helper()
	for range count {
		if _, err := x.service.RequestChange(context.Background(), owner, enrolment, change(recoverylock.OperationRotate), key()); err != nil {
			t.Fatal(err)
		}
		set := decode(t, x.deliver(t, enrolment).Body)
		if next := x.answer(t, enrolment, set.CommandUUID, "Error", refusedAnswer); next.Command != nil {
			t.Fatalf("a refused rotation queued %s", next.Command.RequestType)
		}
	}
}

func (x *harness) checkOut(t *testing.T, enrolment uuid.UUID) {
	t.Helper()
	x.exec(t, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, enrolment)
}

// addChannelEnrolment adds another device-channel enrolment to the channel.
// The schema holds one per channel today (normalised_id is unique and equals
// the channel), so this drops that constraint in the disposable database: the
// reveal predicate must hold on its own, not only because of that constraint.
func (x *harness) addChannelEnrolment(t *testing.T, channel string, active bool) uuid.UUID {
	t.Helper()
	x.exec(t, `ALTER TABLE mdm_enrolments DROP CONSTRAINT IF EXISTS mdm_enrolments_normalised_id_key`)
	id := uuid.New()
	if active {
		x.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, id, channel)
	} else {
		x.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,checked_out,token_update_tally) VALUES($1,$2,$2,'device',true,false,true,0)`, id, channel)
	}
	x.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
	return id
}

func listed(status recoverylock.Status, id uuid.UUID) (recoverylock.Credential, bool) {
	for _, credential := range status.Credentials {
		if credential.CredentialID == id {
			return credential, true
		}
	}
	return recoverylock.Credential{}, false
}

// TestRecoveryLockStatusListsCurrentPastTheHistoryWindow is #437 AC1: later
// failed versions never push the password the Mac relies on out of the list,
// and the non-revealable history stays bounded.
func TestRecoveryLockStatusListsCurrentPastTheHistoryWindow(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	mac, _ := x.enrol(t, appleSiliconMac)
	held, err := x.service.RequestChange(context.Background(), owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, mac, true)
	x.failRotations(t, owner, mac, 25)

	status := x.status(t, owner, mac)
	current, ok := listed(status, held.CredentialID)
	if !ok || current.State != recoverylock.StateCurrent || !current.Revealable {
		t.Fatalf("current version after 25 failed rotations: %+v listed=%v", current, ok)
	}
	if len(status.Credentials) != 21 {
		t.Fatalf("listed %d versions, want the held one and 20 of history", len(status.Credentials))
	}
	for i := 1; i < len(status.Credentials); i++ {
		if status.Credentials[i].RequestedAt.After(status.Credentials[i-1].RequestedAt) {
			t.Fatalf("versions are not newest first at %d", i)
		}
	}
}

// TestRecoveryLockRevealIsBoundToTheEnrolment is #437 AC2 and AC3.
func TestRecoveryLockRevealIsBoundToTheEnrolment(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	earlier, channel := x.enrol(t, appleSiliconMac)
	stored, err := x.service.RequestChange(ctx, owner, earlier, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, earlier, true)
	password := x.reveal(t, owner, earlier, stored.CredentialID).Password
	unrelatedDevice, _ := x.enrol(t, appleSiliconMac)

	x.checkOut(t, earlier)
	x.newGeneration(t, channel)
	bystander := x.addChannelEnrolment(t, channel, false)
	successor := x.addChannelEnrolment(t, channel, true)

	before := x.counts(t)
	for name, id := range map[string]uuid.UUID{"disabled non-owner": bystander, "another device": unrelatedDevice} {
		if got, err := x.service.Reveal(ctx, owner, id, stored.CredentialID, "device_recovery"); !errors.Is(err, recoverylock.ErrNotFound) || got.Password != "" {
			t.Fatalf("%s reveal: password returned=%v err=%v", name, got.Password != "", err)
		}
	}
	if after := x.counts(t); after != before {
		t.Fatalf("a refused reveal wrote: %v then %v", before, after)
	}

	revealed := x.reveal(t, owner, successor, stored.CredentialID)
	if revealed.Password != password || revealed.GenerationCurrent {
		t.Fatalf("active enrolment reading the unadopted predecessor version: generationCurrent=%v same password=%v", revealed.GenerationCurrent, revealed.Password == password)
	}
	if own := x.reveal(t, owner, earlier, stored.CredentialID); own.Password != password {
		t.Fatal("the checked-out enrolment that owns the version did not get its password")
	}
}

// TestRecoveryLockStatusForAnInactiveEnrolmentListsOnlyItsOwnVersions is #437
// AC4: the list is scoped to the URL enrolment, its own history is not
// windowed out by another enrolment's newer rows, and nothing it lists offers
// a reveal the reveal route would refuse.
func TestRecoveryLockStatusForAnInactiveEnrolmentListsOnlyItsOwnVersions(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	earlier, channel := x.enrol(t, appleSiliconMac)
	own, err := x.service.RequestChange(ctx, owner, earlier, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, earlier, true)
	x.checkOut(t, earlier)
	x.newGeneration(t, channel)
	successor := x.addChannelEnrolment(t, channel, true)

	if got, ok := listed(x.status(t, owner, successor), own.CredentialID); !ok || !got.Revealable {
		t.Fatalf("active enrolment's view of the unadopted version: %+v listed=%v", got, ok)
	}
	if got, ok := listed(x.status(t, owner, earlier), own.CredentialID); !ok || !got.Revealable {
		t.Fatalf("owning enrolment's view of its held version: %+v listed=%v", got, ok)
	}
	theirs, err := x.service.RequestChange(ctx, owner, successor, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, successor, true)
	x.failRotations(t, owner, successor, 21)

	status := x.status(t, owner, earlier)
	if len(status.Credentials) != 1 || status.Credentials[0].CredentialID != own.CredentialID {
		t.Fatalf("inactive enrolment listed %d versions, want only its own", len(status.Credentials))
	}
	if status.Credentials[0].Revealable {
		t.Fatal("an inactive enrolment's status offers a superseded version for reveal")
	}
	if _, ok := listed(x.status(t, owner, successor), theirs.CredentialID); !ok {
		t.Fatal("the active enrolment lost its current version")
	}
}

// retire records the channel's retirement as enrolmentlife.Retire does: the
// receipt, the retired channel and every enrolment row checked out.
func (x *harness) retire(t *testing.T, actor auth.Session, enrolment uuid.UUID, channel string) {
	t.Helper()
	receipt := uuid.New()
	digest := sha256.Sum256([]byte("retirement" + receipt.String()))
	fingerprint := sha256.Sum256([]byte("fingerprint" + receipt.String()))
	x.exec(t, `INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),1,1,1,0)`, receipt, digest[:], actor.UserID, fingerprint[:], enrolment, channel)
	x.exec(t, `INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) VALUES($1,$2,clock_timestamp())`, channel, receipt)
	x.exec(t, `INSERT INTO mdm_retirement_enrolments(retirement_id,enrolment_id) VALUES($1,$2)`, receipt, enrolment)
	x.exec(t, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE device_channel_id=$1`, channel)
}

type refusingAppender struct{}

func (refusingAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("synthetic audit outage")
}

// TestRecoveryLockInactiveEnrolmentRevealsItsOwnPassword is the #437 owner
// decision: a Mac that left management may still be locked, so the enrolment
// that owns the sealed password keeps its reveal while disabled or checked
// out, and again once the Mac is active.
func TestRecoveryLockInactiveEnrolmentRevealsItsOwnPassword(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, _ := x.enrol(t, appleSiliconMac)
	held, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, mac, true)
	password := x.reveal(t, owner, mac, held.CredentialID).Password

	x.exec(t, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, mac)
	if got := x.reveal(t, owner, mac, held.CredentialID); got.Password != password {
		t.Fatal("a disabled enrolment did not get its own password")
	}
	x.checkOut(t, mac)
	if got := x.reveal(t, owner, mac, held.CredentialID); got.Password != password {
		t.Fatal("a checked-out enrolment did not get its own password")
	}
	if got, ok := listed(x.status(t, owner, mac), held.CredentialID); !ok || !got.Revealable {
		t.Fatalf("checked-out enrolment status: %+v listed=%v", got, ok)
	}

	x.exec(t, `UPDATE mdm_enrolments SET enabled=true,checked_out=false,token_update_tally=1,topic='com.apple.mgmt.test',push_magic='magic',token_hex='aa' WHERE id=$1`, mac)
	if again := x.reveal(t, owner, mac, held.CredentialID); again.Password != password {
		t.Fatal("the sealed password did not survive the inactive period")
	}
}

// TestRecoveryLockRetiredEnrolmentRevealKeepsEveryRefusal proves the retired
// reveal and each refusal around it: wrong enrolment, non-Owner, stale,
// revoked or identity-less session, and an audit event that cannot be written.
func TestRecoveryLockRetiredEnrolmentRevealKeepsEveryRefusal(t *testing.T) {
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
	password := x.reveal(t, owner, mac, held.CredentialID).Password
	otherDevice, _ := x.enrol(t, appleSiliconMac)
	x.retire(t, owner, mac, channel)
	sameChannel := x.addChannelEnrolment(t, channel, false)

	stale := x.session(t, "owner")
	x.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, stale.ID)
	revoked := x.session(t, "owner")
	x.exec(t, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, revoked.ID)
	unproved := x.session(t, "owner")
	x.exec(t, `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, unproved.ID)

	before := x.counts(t)
	for name, id := range map[string]uuid.UUID{"same channel, not the owner": sameChannel, "another device": otherDevice} {
		if got, err := x.service.Reveal(ctx, owner, id, held.CredentialID, "device_recovery"); !errors.Is(err, recoverylock.ErrNotFound) || got.Password != "" {
			t.Fatalf("%s: password returned=%v err=%v", name, got.Password != "", err)
		}
	}
	sessions := map[string]auth.Session{"admin": x.session(t, "admin"), "operator": x.session(t, "operator"), "auditor": x.session(t, "auditor"), "stale": stale, "revoked": revoked, "without an identity": unproved}
	for name, session := range sessions {
		if got, err := x.service.Reveal(ctx, session, mac, held.CredentialID, "device_recovery"); !errors.Is(err, recoverylock.ErrForbidden) || got.Password != "" {
			t.Fatalf("%s session: password returned=%v err=%v", name, got.Password != "", err)
		}
	}
	unaudited := recoverylock.NewService(x.app, x.manager, refusingAppender{})
	if got, err := unaudited.Reveal(ctx, owner, mac, held.CredentialID, "device_recovery"); err == nil || got.Password != "" {
		t.Fatalf("reveal without an audit record: password returned=%v err=%v", got.Password != "", err)
	}
	if after := x.counts(t); after != before {
		t.Fatalf("a refused reveal wrote: %v then %v", before, after)
	}

	if got, ok := listed(x.status(t, owner, mac), held.CredentialID); !ok || !got.Revealable {
		t.Fatalf("retired enrolment status: %+v listed=%v", got, ok)
	}
	const audited = `SELECT count(*) FROM audit_events WHERE event_type='mdm.recovery-lock.password-revealed' AND actor_user_id::text=$1 AND subject_id=$2 AND data->>'credentialId'=$3 AND data->>'stepUp'='fresh-native-owner'`
	var auditsBefore, auditsAfter int
	if err = x.app.QueryRow(ctx, audited, owner.UserID, mac, held.CredentialID.String()).Scan(&auditsBefore); err != nil {
		t.Fatal(err)
	}
	if got := x.reveal(t, owner, mac, held.CredentialID); got.Password != password || got.GenerationCurrent {
		t.Fatalf("retired enrolment reveal: same password=%v generationCurrent=%v", got.Password == password, got.GenerationCurrent)
	}
	if err = x.app.QueryRow(ctx, audited, owner.UserID, mac, held.CredentialID.String()).Scan(&auditsAfter); err != nil {
		t.Fatal(err)
	}
	if auditsAfter != auditsBefore+1 {
		t.Fatalf("retired reveal audit events: %d then %d", auditsBefore, auditsAfter)
	}
}

// TestRecoveryLockConfirmedOffPasswordStaysClosedAfterCheckOut: a password the
// Mac confirmed removed is superseded, and leaving management must not turn it
// back into a revealable retiring version.
func TestRecoveryLockConfirmedOffPasswordStaysClosedAfterCheckOut(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, _ := x.enrol(t, appleSiliconMac)
	held, _ := x.clearAcknowledged(t, owner, mac)
	x.report(t, mac, false, true)
	x.checkOut(t, mac)

	got, ok := listed(x.status(t, owner, mac), held.CredentialID)
	if !ok || got.State != recoverylock.StateSuperseded || got.Revealable {
		t.Fatalf("confirmed-off version after check-out: %+v listed=%v", got, ok)
	}
	if out, err := x.service.Reveal(ctx, owner, mac, held.CredentialID, "device_recovery"); !errors.Is(err, recoverylock.ErrConflict) || out.Password != "" {
		t.Fatalf("confirmed-off reveal: password returned=%v err=%v", out.Password != "", err)
	}
}
