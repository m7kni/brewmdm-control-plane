package localadmin_test

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func (x *harness) sweepAt(t *testing.T, now time.Time, want int) {
	t.Helper()
	got, err := x.service.SweepRotations(t.Context(), now)
	if err != nil || got != want {
		t.Fatalf("queued %d automatic rotations, want %d: %v", got, want, err)
	}
}

func (x *harness) automaticAudit(t *testing.T, enrolment uuid.UUID, reason string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := x.app.QueryRow(t.Context(), `SELECT (data->>'credentialId')::uuid FROM audit_events
WHERE event_type='mdm.local-admin.credential-requested' AND subject_id=$1 AND actor_user_id IS NULL
AND data->>'operation'='rotate' AND data->>'automaticReason'=$2`, enrolment, reason).Scan(&id)
	if err != nil || id == uuid.Nil {
		t.Fatalf("missing server rotation audit with reason %q: %v", reason, err)
	}
	return id
}

func TestAutomaticLocalAdminRotationAfterReveal(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner, operator := x.session(t, "owner"), x.session(t, "operator")
	enrolment, original := x.created(t, owner)
	x.reportAccounts(t, enrolment, "fleetadmin")
	before := x.status(t, owner, enrolment)
	if denied, err := x.service.Reveal(t.Context(), operator, enrolment, original, "device_recovery"); !errors.Is(err, localadmin.ErrForbidden) || denied.Password != "" {
		t.Fatal("unauthorised reveal was not refused without a value")
	}
	if got := x.status(t, owner, enrolment); !got.RotationDueAt.Equal(*before.RotationDueAt) {
		t.Fatal("a refused reveal armed a rotation")
	}
	x.reveal(t, owner, enrolment, original)
	var firstReveal time.Time
	if err := x.app.QueryRow(t.Context(), `SELECT occurred_at FROM audit_events
WHERE event_type='mdm.local-admin.password-revealed' AND subject_id=$1`, enrolment).Scan(&firstReveal); err != nil {
		t.Fatal(err)
	}
	defaultDue := firstReveal.Add(time.Hour)
	if got := x.status(t, owner, enrolment); got.RotationDueAt == nil || !got.RotationDueAt.Equal(defaultDue) {
		t.Fatal("the first reveal did not start the shipped one-hour timer")
	}
	settings := runtimesettings.NewStore(x.app, runtimesettings.Shipped)
	if _, err := settings.Update(t.Context(), owner, "mdm.localAdmin.revealDelaySeconds", json.RawMessage(`7200`), 0); err != nil {
		t.Fatal(err)
	}
	x.sweepAt(t, defaultDue, 0)
	x.reveal(t, owner, enrolment, original)
	due := firstReveal.Add(2 * time.Hour)
	x.sweepAt(t, due.Add(-time.Microsecond), 0)
	x.sweepAt(t, due, 1)
	x.sweepAt(t, due, 0)
	rotated := x.automaticAudit(t, enrolment, audit.LocalAdminAfterReveal)
	d := decode(t, x.deliver(t, enrolment).Body)
	hash, ok := d.Command["passwordHash"].([]byte)
	if !ok || d.Command["RequestType"] != "SetAutoAdminPassword" || d.Command["GUID"] != guid {
		t.Fatal("automatic rotation did not deliver the existing sealed command for the reported managed account")
	}
	x.answer(t, enrolment, d.CommandUUID, "Acknowledged")
	status := x.status(t, owner, enrolment)
	if status.CredentialID == nil || *status.CredentialID != rotated || status.RotationDue {
		t.Fatal("acknowledgement did not renew the current login password")
	}
	x.reveal(t, owner, enrolment, original)
	if again := x.status(t, owner, enrolment); !again.RotationDueAt.Equal(*status.RotationDueAt) {
		t.Fatal("revealing a previous secure-token password moved the current deadline")
	}
	password := x.reveal(t, owner, enrolment, rotated).Password
	if !hashMatches(t, hash, password) {
		t.Fatal("automatic rotation hash did not match sealed custody")
	}
	x.durableSecretFree(t, password, hash)
}

func TestAutomaticLocalAdminRotationMaximumAge(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	profile := x.profile(t, "macos", true)
	x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", Hidden: true, PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 365})
	enrolment, _ := x.enrol(t, profile, "macos")
	if !x.queueCreation(t, enrolment) {
		t.Fatal("creation was not queued")
	}
	x.answer(t, enrolment, decode(t, x.deliver(t, enrolment).Body).CommandUUID, "Acknowledged")
	x.reportAccounts(t, enrolment, "fleetadmin")
	settings := runtimesettings.NewStore(x.app, runtimesettings.Shipped)
	view, err := settings.OwnerView(t.Context(), owner)
	if err != nil || !view.WriteAvailable {
		t.Fatalf("owner Settings are not editable: %v", err)
	}
	want := map[string]string{"mdm.localAdmin.maximumAgeDays": "90", "mdm.localAdmin.revealDelaySeconds": "3600"}
	for _, setting := range view.Settings {
		if expected, ok := want[setting.Key]; ok && string(setting.Value) == expected && setting.Group == "automated-device-enrolment" {
			delete(want, setting.Key)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing shipped settings: %v", want)
	}
	status := x.status(t, owner, enrolment)
	created := status.Credentials[0].ResolvedAt
	if created == nil || status.RotationDueAt == nil || !status.RotationDueAt.Equal(created.Add(90*24*time.Hour)) {
		t.Fatal("the 90-day limit did not cap the issuing profile's longer interval")
	}
	x.sweepAt(t, status.RotationDueAt.Add(-time.Microsecond), 0)
	x.sweepAt(t, *status.RotationDueAt, 1)
	rotated := x.automaticAudit(t, enrolment, audit.LocalAdminMaximumAge)
	x.answer(t, enrolment, decode(t, x.deliver(t, enrolment).Body).CommandUUID, "Acknowledged")
	v, ok := credentialState(x.status(t, owner, enrolment), rotated)
	if !ok || v.ResolvedAt == nil {
		t.Fatal("new password was not acknowledged")
	}
	threeDays := v.ResolvedAt.Add(3 * 24 * time.Hour)
	x.sweepAt(t, threeDays, 0)
	if _, err := settings.Update(t.Context(), owner, "mdm.localAdmin.maximumAgeDays", json.RawMessage(`3`), 0); err != nil {
		t.Fatal(err)
	}
	x.sweepAt(t, threeDays, 1)
}

func TestAutomaticLocalAdminRotationConcurrentSweeps(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	enrolment, first := x.created(t, owner)
	x.reportAccounts(t, enrolment, "fleetadmin")
	x.reveal(t, owner, enrolment, first)
	due := *x.status(t, owner, enrolment).RotationDueAt
	var workers sync.WaitGroup
	start := make(chan struct{})
	counts := make(chan int, 2)
	for range 2 {
		workers.Go(func() {
			<-start
			n, err := x.service.SweepRotations(t.Context(), due)
			if err != nil {
				t.Errorf("concurrent sweep: %v", err)
			}
			counts <- n
		})
	}
	close(start)
	workers.Wait()
	if n := <-counts + <-counts; n != 1 {
		t.Fatalf("concurrent sweeps queued %d commands, want one", n)
	}
	x.automaticAudit(t, enrolment, audit.LocalAdminAfterReveal)
}

func TestAutomaticLocalAdminRotationUnconfirmed(t *testing.T) {
	t.Parallel()
	for _, outcome := range []string{"refused", "unanswered"} {
		t.Run(outcome, func(t *testing.T) {
			x := newHarness(t)
			owner := x.session(t, "owner")
			enrolment, first := x.created(t, owner)
			x.reportAccounts(t, enrolment, "fleetadmin")
			original := x.reveal(t, owner, enrolment, first)
			due := *x.status(t, owner, enrolment).RotationDueAt
			x.sweepAt(t, due, 1)
			attempt := x.automaticAudit(t, enrolment, audit.LocalAdminAfterReveal)
			d := decode(t, x.deliver(t, enrolment).Body)
			wantState, wantPriorState := localadmin.StateFailed, localadmin.StateCurrent
			if outcome == "refused" {
				x.answer(t, enrolment, d.CommandUUID, "Error")
			} else {
				wantState, wantPriorState = localadmin.StateUncertain, localadmin.StateUncertain
				// Let the production queue park the elapsed command, with no reply.
				x.exec(t, `UPDATE mdm_commands SET created_at=statement_timestamp()-interval '2 hours', expires_at=statement_timestamp()-interval '1 hour'
WHERE id=(SELECT command_id FROM mdm_ade_local_admin_custody WHERE id=$1)`, attempt)
				if _, err := x.queue.ParkExpired(t.Context()); err != nil {
					t.Fatalf("park expired unanswered rotation: %v", err)
				}
			}
			x.sweepAt(t, due, 0)
			status := x.status(t, owner, enrolment)
			v, found := credentialState(status, attempt)
			prior, priorFound := credentialState(status, first)
			currentOK := (outcome == "refused" && status.CredentialID != nil && *status.CredentialID == first) ||
				(outcome == "unanswered" && status.CredentialID == nil)
			if status.RotationBlock == nil || *status.RotationBlock != localadmin.BlockedRotationNotConfirmed || !currentOK || !found || v.State != wantState || v.ResolvedAt == nil || !priorFound || prior.State != wantPriorState || !prior.Revealable {
				t.Fatal("an unconfirmed attempt did not report the expected prior password state and settled blocker")
			}
			if again := x.reveal(t, owner, enrolment, first); again.Password != original.Password || again.State != wantPriorState {
				t.Fatal("an unconfirmed rotation did not keep the previous password revealable in its expected state")
			}
			var resolved int
			if err := x.app.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='mdm.local-admin.credential-resolved' AND subject_id=$1
AND data->>'credentialId'=$2 AND data->>'outcome'=$3`, enrolment, attempt.String(), wantState).Scan(&resolved); err != nil || resolved != 1 {
				t.Fatalf("unconfirmed attempt was not audited once: %d, %v", resolved, err)
			}
			retry := v.ResolvedAt.Add(24 * time.Hour)
			x.sweepAt(t, retry.Add(-time.Microsecond), 0)
			x.sweepAt(t, retry, 1)
			x.sweepAt(t, retry, 0)
		})
	}
}

func TestAutomaticLocalAdminRotationAfterUncertainReveal(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"create", "rotate"} {
		t.Run(operation, func(t *testing.T) {
			x := newHarness(t)
			owner := x.session(t, "owner")
			var enrolment, id uuid.UUID
			if operation == "create" {
				profile := x.profile(t, "macos", true)
				x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", Hidden: true, PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30})
				enrolment, _ = x.enrol(t, profile, "macos")
				if !x.queueCreation(t, enrolment) {
					t.Fatal("creation was not queued")
				}
				id = x.status(t, owner, enrolment).Credentials[0].CredentialID
			} else {
				enrolment, _ = x.created(t, owner)
				x.reportAccounts(t, enrolment, "fleetadmin")
				r, err := x.service.RequestRotation(t.Context(), owner, enrolment, "synthetic-manual-rotation")
				if err != nil {
					t.Fatal(err)
				}
				id = r.CredentialID
			}
			x.deliver(t, enrolment)
			x.exec(t, `UPDATE mdm_commands SET created_at=statement_timestamp()-interval '2 hours', expires_at=statement_timestamp()-interval '1 hour'
WHERE id=(SELECT command_id FROM mdm_ade_local_admin_custody WHERE id=$1)`, id)
			if _, err := x.queue.ParkExpired(t.Context()); err != nil {
				t.Fatal(err)
			}
			if result := x.reveal(t, owner, enrolment, id); result.State != localadmin.StateUncertain || !result.GenerationCurrent {
				t.Fatal("expected a reveal of an unanswered current-generation command")
			}
			var revealedAt time.Time
			if err := x.app.QueryRow(t.Context(), `SELECT occurred_at FROM audit_events
WHERE event_type='mdm.local-admin.password-revealed' AND subject_id=$1 AND data->>'credentialId'=$2`, enrolment, id.String()).Scan(&revealedAt); err != nil {
				t.Fatal(err)
			}
			due := revealedAt.Add(time.Hour)
			x.exec(t, `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1`, enrolment)
			x.reportAccounts(t, enrolment, "notmanaged")
			x.sweepAt(t, due, 0)
			x.exec(t, `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1`, enrolment)
			x.reportAccounts(t, enrolment, "fleetadmin")
			x.sweepAt(t, due, 1)
			rotated := x.automaticAudit(t, enrolment, audit.LocalAdminAfterReveal)
			if got := x.status(t, owner, enrolment).CredentialID; operation == "create" && got != nil {
				t.Fatal("queueing a rotation invented a known current password")
			}
			x.answer(t, enrolment, decode(t, x.deliver(t, enrolment).Body).CommandUUID, "Acknowledged")
			if got := x.status(t, owner, enrolment).CredentialID; got == nil || *got != rotated {
				t.Fatal("the device acknowledgement did not promote the rotation")
			}
		})
	}
}
