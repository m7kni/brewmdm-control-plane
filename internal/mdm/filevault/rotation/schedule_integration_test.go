package rotation_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
)

// document is the device's FileVault editor document.
func (x *harness) document() uuid.UUID {
	x.t.Helper()
	var id uuid.UUID
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT id FROM mdm_profile_documents WHERE enrolment_id=$1 AND editor_kind='filevault'`, x.enrolment).Scan(&id); err != nil {
		x.t.Fatal(err)
	}
	return id
}

// schedule stores an Owner-set interval on the device's FileVault document.
func (x *harness) schedule(months int) {
	x.t.Helper()
	owner, _ := x.session("owner", 0)
	x.exec(`INSERT INTO mdm_filevault_rotation_schedules(document_id,interval_months,set_by_user_id,set_at) VALUES($1,$2,$3,clock_timestamp()) ON CONFLICT (document_id) DO UPDATE SET interval_months=EXCLUDED.interval_months`, x.document(), months, owner)
}

// age moves the current key's escrow instant, and the set instant of any
// schedule already set, back by interval: time passes for both. Confirmation
// stays newer than acceptance.
func (x *harness) age(interval string) {
	x.t.Helper()
	x.exec(`UPDATE mdm_filevault_prk_escrow SET accepted_at=accepted_at-$2::interval WHERE device_channel_id=$1 AND state='current'`, x.device, interval)
	x.exec(`UPDATE mdm_filevault_rotation_schedules SET set_at=set_at-$2::interval WHERE document_id IN (SELECT id FROM mdm_profile_documents WHERE enrolment_id=$1)`, x.enrolment, interval)
}

func (x *harness) sweep(enabled bool) rotation.SweepResult {
	x.t.Helper()
	result, err := rotation.SweepSchedule(x.ctx, x.h.ApplicationPool(), enabled)
	if err != nil {
		x.t.Fatal(err)
	}
	return result
}

type scheduledRow struct {
	id          uuid.UUID
	state       string
	source      string
	requestedBy *uuid.UUID
	raw         []byte
	command     string
}

func (x *harness) scheduledRotations() []scheduledRow {
	x.t.Helper()
	rows, err := x.h.ApplicationPool().Query(x.ctx, `SELECT r.id,r.state,r.requested_source,r.requested_by,c.raw_payload,c.command_uuid FROM mdm_filevault_rotations r JOIN mdm_commands c ON c.id=r.command_id WHERE r.device_channel_id=$1 ORDER BY r.requested_at`, x.device)
	if err != nil {
		x.t.Fatal(err)
	}
	defer rows.Close()
	var out []scheduledRow
	for rows.Next() {
		var row scheduledRow
		if err = rows.Scan(&row.id, &row.state, &row.source, &row.requestedBy, &row.raw, &row.command); err != nil {
			x.t.Fatal(err)
		}
		out = append(out, row)
	}
	return out
}

type alarmRow struct {
	reason   string
	data     map[string]any
	actor    *uuid.UUID
	outboxed bool
}

func (x *harness) alarms() []alarmRow {
	x.t.Helper()
	rows, err := x.h.ApplicationPool().Query(x.ctx, `SELECT a.data->>'reason',a.data::text,a.actor_user_id,EXISTS(SELECT 1 FROM outbox_events o WHERE o.topic='audit.event-recorded' AND o.payload->>'auditEventId'=a.id::text) FROM audit_events a WHERE a.event_type='mdm.filevault.rotation-alarm' AND a.subject_id=$1 ORDER BY a.occurred_at,a.data->>'reason'`, filevault.AuditSubject(x.device))
	if err != nil {
		x.t.Fatal(err)
	}
	defer rows.Close()
	var out []alarmRow
	for rows.Next() {
		var row alarmRow
		var raw string
		if err = rows.Scan(&row.reason, &raw, &row.actor, &row.outboxed); err != nil {
			x.t.Fatal(err)
		}
		if err = json.Unmarshal([]byte(raw), &row.data); err != nil {
			x.t.Fatal(err)
		}
		out = append(out, row)
	}
	return out
}

// TestScheduledRotationQueuesThroughTheOwnerCustodyPath is AC2: a due device
// is rotated by the server through the on-demand custody path (sealed
// placeholder, delivery-time materialiser, escrow of the new key), with a
// value-free server audit fact, only while the escrow switch is on, and only
// once per cycle.
func TestScheduledRotationQueuesThroughTheOwnerCustodyPath(t *testing.T) {
	logs := captureLogs(t)
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	fromGeneration := x.currentGeneration()

	// No schedule: nothing is due however old the key is.
	x.age("13 months")
	if got := x.sweep(true); got != (rotation.SweepResult{}) {
		t.Fatalf("sweep without a schedule %+v", got)
	}
	x.age("-13 months")
	x.schedule(2)
	if got := x.sweep(true); got != (rotation.SweepResult{}) || len(x.scheduledRotations()) != 0 {
		t.Fatalf("sweep before the key is due %+v", got)
	}
	x.age("2 months 1 hour")
	// The escrow switch gates the scheduler exactly as it gates the producer.
	if got := x.sweep(false); got != (rotation.SweepResult{}) || len(x.scheduledRotations()) != 0 {
		t.Fatalf("sweep with the escrow switch off %+v", got)
	}
	if _, err := rotation.RequestScheduled(x.ctx, x.h.ApplicationPool(), false, x.device); !errors.Is(err, rotation.ErrDisabled) {
		t.Fatalf("scheduled request with the switch off err=%v", err)
	}
	if got := x.sweep(true); got.Scheduled != 1 {
		t.Fatalf("sweep of a due device %+v", got)
	}
	queued := x.scheduledRotations()
	if len(queued) != 1 || queued[0].state != "queued" || queued[0].source != "schedule" || queued[0].requestedBy != nil || !bytes.Equal(queued[0].raw, rotation.Placeholder) {
		t.Fatalf("scheduled rotation %+v, want a queued server rotation holding only the sealed placeholder", queued)
	}
	var actor *uuid.UUID
	var data string
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT actor_user_id,data::text FROM audit_events WHERE event_type='mdm.filevault.rotation-scheduled' AND subject_id=$1`, filevault.AuditSubject(x.device)).Scan(&actor, &data); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(data), &fields); err != nil || actor != nil || len(fields) != 4 || fields["rotationId"] != queued[0].id.String() || fields["fromGeneration"] != float64(fromGeneration) || fields["intervalMonths"] != float64(2) {
		t.Fatalf("rotation-scheduled audit actor=%v data=%s", actor, data)
	}
	var ownerFacts int
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.rotation-requested'`).Scan(&ownerFacts); err != nil || ownerFacts != 0 {
		t.Fatalf("a scheduled rotation wrote %d Owner rotation-requested facts (err=%v)", ownerFacts, err)
	}
	// An open rotation is never queued twice.
	if got := x.sweep(true); got.Scheduled != 0 || len(x.scheduledRotations()) != 1 {
		t.Fatalf("second sweep %+v", got)
	}
	if _, err := rotation.RequestScheduled(x.ctx, x.h.ApplicationPool(), true, x.device); !errors.Is(err, rotation.ErrConflict) {
		t.Fatalf("scheduled request with a rotation open err=%v", err)
	}

	// Delivery is the on-demand materialiser: the current key goes only into
	// the device body, and the new key is escrowed and confirmed.
	reply := x.deliver(x.queue)
	if reply.Command == nil || reply.Command.RequestType != rotation.RequestType || !bytes.Equal(reply.Command.Raw, rotation.Placeholder) {
		t.Fatalf("delivered %+v", reply.Command)
	}
	body := decode(t, reply.Body)
	if body.CommandUUID != queued[0].command || body.Command.FileVaultUnlock["Password"] != oldPRK || !bytes.Equal(body.Command.ReplyEncryptionCertificate, x.certDER) {
		t.Fatal("the scheduled rotation was not built by the custody materialiser")
	}
	x.answer(body.CommandUUID, "Acknowledged", map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": syntheticCMS(t, x.cert, []byte(newPRK))}})
	x.securityInfo(newPRK)
	if got := x.rotationState(queued[0].id); got != "completed" || x.currentGeneration() != fromGeneration+1 {
		t.Fatalf("scheduled rotation %s generation %d", got, x.currentGeneration())
	}
	// The new key starts a new cycle: nothing is due and nothing alarms.
	verdict := x.verdict()
	if verdict.State != "escrowed_verified" || verdict.NextRotationDueAt == nil || verdict.NextRotationDueAt.Before(time.Now().AddDate(0, 1, 25)) || verdict.RotationOverdue {
		t.Fatalf("verdict after a scheduled rotation %+v", verdict)
	}
	if got := x.sweep(true); got != (rotation.SweepResult{}) {
		t.Fatalf("sweep after completion %+v", got)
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

// TestRotationVerdictShowsNextDueAndOverdue is AC3: the verdict carries the
// interval, the due instant of the current key and whether it is overdue.
func TestRotationVerdictShowsNextDueAndOverdue(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	verdict := x.verdict()
	if verdict.RotationIntervalMonths != nil || verdict.NextRotationDueAt != nil || verdict.RotationOverdue {
		t.Fatalf("verdict without a schedule %+v", verdict)
	}
	encoded, err := json.Marshal(verdict)
	if err != nil || !bytes.Contains(encoded, []byte(`"rotationIntervalMonths":null,"nextRotationDueAt":null,"rotationOverdue":false`)) {
		t.Fatalf("verdict JSON %s", encoded)
	}
	x.schedule(3)
	// The due instant is the escrow instant plus three calendar months in
	// UTC, clamped to the month's end as the database does.
	var want time.Time
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT (accepted_at AT TIME ZONE 'UTC' + interval '3 months') AT TIME ZONE 'UTC' FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, x.device).Scan(&want); err != nil {
		t.Fatal(err)
	}
	verdict = x.verdict()
	if verdict.RotationIntervalMonths == nil || *verdict.RotationIntervalMonths != 3 || verdict.NextRotationDueAt == nil || !verdict.NextRotationDueAt.Equal(want) || verdict.RotationOverdue {
		t.Fatalf("verdict with a 3-month schedule %+v, want due %s", verdict, want)
	}
	// Due but inside the overdue grace: not yet overdue. Month-end clamping
	// can pull the due instant up to three days earlier, so three days past
	// due stays inside the seven-day grace and twelve is always past it.
	x.age("3 months 3 days")
	if verdict = x.verdict(); verdict.RotationOverdue || !verdict.NextRotationDueAt.Before(time.Now()) {
		t.Fatalf("verdict inside the grace %+v", verdict)
	}
	x.age("9 days")
	if verdict = x.verdict(); !verdict.RotationOverdue {
		t.Fatalf("verdict past the grace %+v", verdict)
	}
	encoded, err = json.Marshal(verdict)
	if err != nil || !bytes.Contains(encoded, []byte(`"rotationIntervalMonths":3,"nextRotationDueAt":"`)) || !bytes.Contains(encoded, []byte(`"rotationOverdue":true`)) {
		t.Fatalf("verdict JSON %s", encoded)
	}
}

// TestMissedOrFailedScheduledRotationRaisesABoundedAlarm is AC4: a scheduled
// attempt that fails, and a rotation still not done past the overdue grace,
// each raise one alarm per due cycle as a value-free server fact routed to
// notifications; repeated passes raise nothing more, and a failed attempt is
// retried once a retry spacing, not every pass.
func TestMissedOrFailedScheduledRotationRaisesABoundedAlarm(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	x.schedule(1)
	x.age("1 month 1 hour")
	if got := x.sweep(true); got.Scheduled != 1 || got.Alarms != 0 {
		t.Fatalf("first sweep %+v", got)
	}
	first := x.scheduledRotations()[0]
	if reply := x.deliver(x.queue); reply.Command == nil {
		t.Fatal("scheduled rotation not delivered")
	}
	x.answer(first.command, "Error", map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain"}}})
	if got := x.rotationState(first.id); got != "failed" {
		t.Fatalf("refused scheduled rotation %s", got)
	}
	if got := x.sweep(true); got.Scheduled != 0 || got.Alarms != 1 {
		t.Fatalf("sweep after a failed attempt %+v, want one alarm and no retry inside the spacing", got)
	}
	alarms := x.alarms()
	if len(alarms) != 1 || alarms[0].reason != "failed" || alarms[0].actor != nil || !alarms[0].outboxed || len(alarms[0].data) != 4 || alarms[0].data["enrolmentId"] != x.enrolment.String() || alarms[0].data["intervalMonths"] != float64(1) {
		t.Fatalf("failed alarm %+v", alarms)
	}
	for i := 0; i < 3; i++ {
		if got := x.sweep(true); got != (rotation.SweepResult{}) {
			t.Fatalf("repeat sweep %d %+v", i, got)
		}
	}
	// After the retry spacing the server asks again.
	x.exec(`UPDATE mdm_filevault_rotations SET requested_at=requested_at-interval '25 hours' WHERE id=$1`, first.id)
	if got := x.sweep(true); got.Scheduled != 1 || got.Alarms != 0 {
		t.Fatalf("sweep after the retry spacing %+v", got)
	}
	second := x.scheduledRotations()[1]
	x.exec(`UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 minute' WHERE command_uuid=$1`, second.command)
	if _, err := x.queue.ParkExpired(x.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := rotation.Sweep(x.ctx, x.h.ApplicationPool(), 16); err != nil {
		t.Fatal(err)
	}
	// A second failure in the same cycle raises nothing more.
	if got := x.sweep(true); got.Alarms != 0 {
		t.Fatalf("second failure in one cycle %+v", got)
	}
	// Past the overdue grace the miss alarms, once. Eight days pass: the key,
	// the requests and the claims all move back together, so the cycle is the
	// same one the failure alarm claimed.
	// Calendar months make the due instant move by other than eight days, so
	// the claim is re-anchored to the aged key's due instant.
	x.age("8 days")
	x.exec(`UPDATE mdm_filevault_rotation_alarms SET due_at=$2,recorded_at=recorded_at-interval '8 days' WHERE device_channel_id=$1`, x.device, *x.verdict().NextRotationDueAt)
	x.exec(`UPDATE mdm_filevault_rotations SET requested_at=requested_at-interval '8 days 1 hour' WHERE device_channel_id=$1`, x.device)
	if !x.verdict().RotationOverdue {
		t.Fatal("verdict is not overdue past the grace")
	}
	// With the escrow switch off nothing alarms and nothing is queued.
	if got := x.sweep(false); got != (rotation.SweepResult{}) {
		t.Fatalf("sweep with the switch off %+v", got)
	}
	got := x.sweep(true)
	if got.Alarms != 1 {
		t.Fatalf("sweep past the grace %+v", got)
	}
	alarms = x.alarms()
	if len(alarms) != 2 || alarms[1].reason != "missed" || !alarms[1].outboxed {
		t.Fatalf("alarms %+v", alarms)
	}
	for i := 0; i < 3; i++ {
		x.exec(`UPDATE mdm_filevault_rotations SET state='failed' WHERE device_channel_id=$1 AND state IN ('queued','in_flight')`, x.device)
		x.exec(`UPDATE mdm_filevault_rotations SET requested_at=requested_at-interval '25 hours' WHERE device_channel_id=$1`, x.device)
		if got := x.sweep(true); got.Alarms != 0 {
			t.Fatalf("repeat sweep %d raised %+v", i, got)
		}
	}
	if len(x.alarms()) != 2 {
		t.Fatal("alarms are not bounded to one per kind per cycle")
	}
	for _, alarm := range x.alarms() {
		for key := range alarm.data {
			if !strings.Contains("schemaVersion reason enrolmentId intervalMonths", key) {
				t.Fatalf("alarm carries %q", key)
			}
		}
	}
}

// A due device the server cannot rotate (here its issued rights no longer
// allow RotateFileVaultKey) is examined once and then skipped for the retry
// spacing, so refused devices cannot fill every bounded pass and starve the
// rest of the fleet.
func TestRefusedScheduledDeviceIsNotReexaminedInsideTheRetrySpacing(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	x.schedule(1)
	x.age("1 month 1 hour")
	x.exec(`UPDATE mdm_issued_access_rights SET rights_mask=0 WHERE enrolment_id=$1`, x.enrolment)
	examined := func() *time.Time {
		t.Helper()
		var at *time.Time
		if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT max(examined_at) FROM mdm_filevault_rotation_sweep_marks WHERE device_channel_id=$1 AND sweep='schedule'`, x.device).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	if examined() != nil {
		t.Fatal("a device is marked before any pass")
	}
	if got := x.sweep(true); got.Scheduled != 0 || len(x.scheduledRotations()) != 0 {
		t.Fatalf("sweep of an ineligible device %+v", got)
	}
	first := examined()
	if first == nil {
		t.Fatal("a refused device was not marked")
	}
	for i := 0; i < 3; i++ {
		x.sweep(true)
		if again := examined(); again == nil || !again.Equal(*first) {
			t.Fatalf("refused device re-examined inside the spacing: %v then %v", first, again)
		}
	}
	// After the spacing it is examined again, and once eligible it rotates.
	x.exec(`UPDATE mdm_filevault_rotation_sweep_marks SET examined_at=examined_at-interval '25 hours' WHERE device_channel_id=$1`, x.device)
	x.exec(`UPDATE mdm_issued_access_rights SET rights_mask=8191 WHERE enrolment_id=$1`, x.enrolment)
	if got := x.sweep(true); got.Scheduled != 1 {
		t.Fatalf("sweep after the spacing %+v", got)
	}
}

// A full bounded page of unclassified database errors must remain visible to
// the caller without holding the front of every scheduler pass indefinitely.
func TestScheduledRotationUnclassifiedFailuresDoNotStarveTheNextPage(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	var failedDevices []string
	for i := int64(0); i < limits.SweepBound(); i++ {
		x.enrol(8191)
		x.escrowed()
		x.schedule(1)
		x.age("2 months")
		failedDevices = append(failedDevices, x.device)
	}
	x.enrol(8191)
	x.escrowed()
	x.schedule(1)
	x.age("1 month 1 hour")
	// Fault at the real request transaction's scheduled row insert, after its
	// command and queue inserts. No requester stub or classified refusal.
	x.exec(`CREATE FUNCTION fixture_rotation_failure() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN
	 IF NEW.device_channel_id <> TG_ARGV[0] THEN
	  RAISE EXCEPTION 'synthetic scheduled row storage failure';
	 END IF;
	 RETURN NEW;
	END $$`)
	x.exec(`CREATE TRIGGER fixture_rotation_failure BEFORE INSERT ON mdm_filevault_rotations FOR EACH ROW EXECUTE FUNCTION fixture_rotation_failure('` + x.device + `')`)
	first, err := rotation.SweepSchedule(x.ctx, x.h.ApplicationPool(), true)
	var fault *pgconn.PgError
	if !errors.As(err, &fault) || fault.Code != "P0001" || first.Scheduled != 0 {
		t.Fatalf("first page %+v err=%v, want the unclassified storage failure", first, err)
	}
	second, err := rotation.SweepSchedule(x.ctx, x.h.ApplicationPool(), true)
	if err != nil || second.Scheduled != 1 || len(x.scheduledRotations()) != 1 {
		t.Fatalf("next page %+v err=%v, want the device beyond the failed page to rotate", second, err)
	}
	// Faulted requests rolled back every partial queue/command write and are
	// eligible again after the existing retry spacing, not silently dropped.
	var partial int
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_enrolments e ON e.id=q.enrolment_id WHERE e.device_channel_id=ANY($1) AND c.request_type='RotateFileVaultKey'`, failedDevices).Scan(&partial); err != nil || partial != 0 {
		t.Fatalf("partial failed requests=%d err=%v", partial, err)
	}
	x.exec(`UPDATE mdm_filevault_rotation_sweep_marks SET examined_at=examined_at-$2::interval WHERE device_channel_id=ANY($1) AND sweep='schedule'`, failedDevices, (limits.Retry() + time.Hour).String())
	_, err = rotation.SweepSchedule(x.ctx, x.h.ApplicationPool(), true)
	if !errors.As(err, &fault) || fault.Code != "P0001" {
		t.Fatalf("failed devices were not retried with their error visible: %v", err)
	}
}

// The persisted nothing-owed mark must not hide a failure that arrives later.
func TestScheduledRotationFailureBypassesAnEarlierNothingOwedMark(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	x.schedule(1)
	x.age("1 month 1 hour")
	if got := x.sweep(true); got.Scheduled != 1 || got.Alarms != 0 {
		t.Fatalf("initial sweep %+v", got)
	}
	// Model an earlier alarm pass which examined this device but owed no
	// alarm under its effective schedule. The mark is still inside retry.
	x.exec(`INSERT INTO mdm_filevault_rotation_sweep_marks(device_channel_id,sweep,examined_at) VALUES($1,'alarm',clock_timestamp())`, x.device)
	first := x.scheduledRotations()[0]
	if reply := x.deliver(x.queue); reply.Command == nil {
		t.Fatal("scheduled rotation not delivered")
	}
	x.answer(first.command, "Error", map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain"}}})
	if x.rotationState(first.id) != "failed" {
		t.Fatal("scheduled attempt did not fail")
	}
	if got := x.sweep(true); got.Scheduled != 0 || got.Alarms != 1 {
		t.Fatalf("first sweep after failure %+v, want one failed alarm despite the mark", got)
	}
	if got := x.sweep(true); got != (rotation.SweepResult{}) || len(x.alarms()) != 1 {
		t.Fatalf("repeat sweep %+v, want no duplicate alarm", got)
	}
}

// A retained schedule is only a cheap candidate. Once its authoritative
// policy is withdrawn, an unchanged failure must yield the alarm page after
// the nothing-owed examination, rather than bypassing every new mark forever.
func TestScheduledRotationWithdrawnFailuresYieldTheAlarmPage(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	var devices []*harness
	for i := int64(0); i <= limits.SweepBound(); i++ {
		x.enrol(8191)
		x.escrowed()
		x.schedule(1)
		x.age("1 month 1 hour")
		if _, err := rotation.RequestScheduled(x.ctx, x.h.ApplicationPool(), true, x.device); err != nil {
			t.Fatal(err)
		}
		attempt := x.scheduledRotations()[0]
		if reply := x.deliver(x.queue); reply.Command == nil {
			t.Fatal("scheduled rotation not delivered")
		}
		x.answer(attempt.command, "Error", map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain"}}})
		if x.rotationState(attempt.id) != "failed" {
			t.Fatal("scheduled attempt did not fail")
		}
		device := *x
		devices = append(devices, &device)
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].device < devices[j].device })
	front, later := devices[:len(devices)-1], devices[len(devices)-1]
	var withdrawn []string
	for _, device := range front {
		// This is the persisted profile withdrawal shape; its document and
		// schedule remain, so the cheap join still sees the failed attempt.
		device.exec(`UPDATE mdm_profile_assignments SET desired_present=false,desired_profile_id=NULL WHERE enrolment_id=$1`, device.enrolment)
		if verdict := device.verdict(); verdict.RotationIntervalMonths != nil || verdict.NextRotationDueAt != nil {
			t.Fatalf("withdrawn policy still owes a scheduled alarm: %+v", verdict)
		}
		withdrawn = append(withdrawn, device.device)
	}
	if got := x.sweep(true); got.Alarms != 0 || got.Scheduled != 0 {
		t.Fatalf("first no-op page %+v", got)
	}
	var marked int64
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM mdm_filevault_rotation_sweep_marks WHERE device_channel_id=ANY($1) AND sweep='alarm'`, withdrawn).Scan(&marked); err != nil || marked != limits.SweepBound() {
		t.Fatalf("no-op marks=%d err=%v", marked, err)
	}
	if got := x.sweep(true); got.Alarms != 1 || got.Scheduled != 0 {
		t.Fatalf("sweep beyond the withdrawn failure page %+v, want the later real alarm", got)
	}
	if alarms := later.alarms(); len(alarms) != 1 || alarms[0].reason != "failed" || !alarms[0].outboxed {
		t.Fatalf("later eligible device alarms %+v", alarms)
	}
	for _, device := range front {
		if len(device.alarms()) != 0 {
			t.Fatal("withdrawn policy emitted an alarm")
		}
	}
	if got := x.sweep(true); got != (rotation.SweepResult{}) || len(later.alarms()) != 1 {
		t.Fatalf("repeat sweep %+v, want no duplicate alarm", got)
	}
}

// A schedule update can commit after ReadVerdict reads the old interval but
// before admission. The production scheduled request must wait on that writer,
// recheck the committed row and refuse without any queued rotation or audit fact.
func TestScheduledRotationRechecksTheScheduleAfterAConcurrentChange(t *testing.T) {
	t.Parallel()
	for _, change := range []struct {
		name string
		sql  string
	}{
		{"clear", `DELETE FROM mdm_filevault_rotation_schedules WHERE document_id=$1`},
		{"lengthen", `UPDATE mdm_filevault_rotation_schedules SET interval_months=12,set_at=clock_timestamp() WHERE document_id=$1`},
	} {
		t.Run(change.name, func(t *testing.T) {
			x := newHarness(t)
			x.enrol(8191)
			x.escrowed()
			x.schedule(1)
			x.age("1 month 1 hour")
			if verdict := x.verdict(); verdict.NextRotationDueAt == nil || !verdict.NextRotationDueAt.Before(time.Now()) {
				t.Fatalf("fixture is not due: %+v", verdict)
			}
			held, err := x.h.ApplicationPool().Begin(x.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = held.Rollback(x.ctx) }()
			if _, err = held.Exec(x.ctx, change.sql, x.document()); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, requestErr := rotation.RequestScheduled(x.ctx, x.h.ApplicationPool(), true, x.device)
				done <- requestErr
			}()
			// Observe the actual PostgreSQL lock wait, not elapsed wall time:
			// ReadVerdict sees the prior committed schedule under READ COMMITTED,
			// then admission's FOR SHARE must wait on this exact writer.
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			deadline := time.NewTimer(5 * time.Second)
			defer deadline.Stop()
			for {
				var waiting bool
				if err = x.h.AdminPool().QueryRow(x.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='brewmdm_app' AND wait_event_type='Lock' AND query LIKE '%FROM mdm_filevault_rotation_schedules%FOR SHARE%' AND $1::int=ANY(pg_blocking_pids(pid)))`, held.Conn().PgConn().PID()).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case err = <-done:
					t.Fatalf("scheduled request bypassed the schedule writer: %v", err)
				case <-deadline.C:
					t.Fatal("scheduled request never waited for the schedule writer")
				case <-x.ctx.Done():
					t.Fatal(x.ctx.Err())
				case <-ticker.C:
				}
			}
			if err = held.Commit(x.ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-done:
				if !errors.Is(err, rotation.ErrNotDue) {
					t.Fatalf("scheduled request after %s: %v, want ErrNotDue", change.name, err)
				}
			case <-x.ctx.Done():
				t.Fatal(x.ctx.Err())
			}
			if rows := x.scheduledRotations(); len(rows) != 0 {
				t.Fatalf("scheduled rotation committed after %s: %+v", change.name, rows)
			}
			var facts int
			if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.rotation-scheduled' AND subject_id=$1`, filevault.AuditSubject(x.device)).Scan(&facts); err != nil || facts != 0 {
				t.Fatalf("scheduled facts after %s: %d, err=%v", change.name, facts, err)
			}
		})
	}
}

// A schedule set on a key already older than its interval plus the overdue
// grace is due at once but not overdue: the grace runs from when the Owner
// set the schedule. The first tick queues the rotation and raises no alarm,
// and so does the next.
func TestScheduleSetOnAnOldKeyRotatesWithoutAFalseMissedAlarm(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	x.age("1 month 9 days")
	x.schedule(1)
	verdict := x.verdict()
	if verdict.NextRotationDueAt == nil || !verdict.NextRotationDueAt.Before(time.Now().Add(-8*24*time.Hour)) || verdict.RotationOverdue {
		t.Fatalf("verdict on a freshly scheduled old key %+v, want due long ago but not overdue", verdict)
	}
	if got := x.sweep(true); got.Scheduled != 1 || got.Alarms != 0 {
		t.Fatalf("first tick %+v, want one queued rotation and no alarm", got)
	}
	if got := x.sweep(true); got.Scheduled != 0 || got.Alarms != 0 {
		t.Fatalf("second tick %+v, want nothing", got)
	}
	if queued := x.scheduledRotations(); len(queued) != 1 || queued[0].state != "queued" {
		t.Fatalf("rotations %+v", queued)
	}
	if alarms := x.alarms(); len(alarms) != 0 {
		t.Fatalf("alarms %+v", alarms)
	}
	// The grace still runs out: eight days after the schedule was set, an
	// unrotated key is overdue and alarms once.
	x.exec(`UPDATE mdm_filevault_rotation_schedules SET set_at=set_at-interval '8 days'`)
	x.exec(`UPDATE mdm_filevault_rotations SET state='failed' WHERE device_channel_id=$1`, x.device)
	if !x.verdict().RotationOverdue {
		t.Fatal("not overdue eight days after the schedule was set")
	}
	if got := x.sweep(true); got.Alarms < 1 {
		t.Fatalf("tick past the grace %+v", got)
	}
}
