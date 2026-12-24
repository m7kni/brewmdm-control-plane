package rotation_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
)

// protectedHistory clones the fixture's escrowed device into devices more
// devices, each with its own current escrow, and records every legal interval
// and both kinds for each current escrow long before the retention window,
// clone n's claims recorded n minutes after clone n-1's. It returns the
// protected claim count per device.
func (x *harness) protectedHistory(limits adminapi.FileVaultRotationLimits, devices int) int {
	x.t.Helper()
	minimum, maximum := limits.IntervalMonthsBounds()
	x.exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,apple_silicon,serial_number,authentication_generation)
 SELECT $1||'-'||n,'macos','Mac','macOS','27.0',true,'SERIAL',gen_random_uuid() FROM generate_series(1,$2::integer) n`, x.device, devices)
	x.exec(`INSERT INTO mdm_filevault_prk_escrow(id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state,accepted_at)
 SELECT gen_random_uuid(),$1||'-'||n,p.enrolment_id,p.prk_generation,p.source,p.source_command_id,p.recipient_key_id,p.cms_digest,p.dek_generation,p.aad_version,p.nonce,p.ciphertext,p.tag,'current',p.accepted_at-make_interval(days=>n)
 FROM mdm_filevault_prk_escrow p CROSS JOIN generate_series(1,$2::integer) n WHERE p.device_channel_id=$1 AND p.state='current'`, x.device, devices)
	x.exec(`INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at)
 SELECT gen_random_uuid(),p.device_channel_id,(p.accepted_at AT TIME ZONE 'UTC'+make_interval(months=>m)) AT TIME ZONE 'UTC',k,statement_timestamp()-make_interval(days=>$4*2)+make_interval(mins=>substring(p.device_channel_id from '-([0-9]+)$')::integer)
 FROM mdm_filevault_prk_escrow p CROSS JOIN generate_series($2::integer,$3::integer) m CROSS JOIN unnest(ARRAY['missed','failed']) k WHERE p.device_channel_id LIKE $1||'-%' AND p.state='current'`, x.device, minimum, maximum, limits.AlarmRetentionDays())
	return 2 * (maximum - minimum + 1)
}

func (x *harness) alarmCount(where string, args ...any) int {
	x.t.Helper()
	var n int
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM mdm_filevault_rotation_alarms WHERE `+where, args...).Scan(&n); err != nil {
		x.t.Fatal(err)
	}
	return n
}

// A large protected history costs each pass one bounded window, not a rescan:
// an obsolete claim recorded after fifteen windows of protected claims is
// reached only on the pass whose window reaches it. The unbounded predecessor
// deletes it on the first pass by rescanning every protected claim.
func TestAlarmRetentionDoesNotRescanProtectedHistoryPerPass(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	window := int(rotation.RetentionScanRows(limits))
	minimum, maximum := limits.IntervalMonthsBounds()
	devices := 15*window/(2*(maximum-minimum+1)) + 1
	protected := devices * x.protectedHistory(limits, devices)
	x.exec(`INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at)
 VALUES(gen_random_uuid(),$1,'2000-01-01 UTC','missed',clock_timestamp()-make_interval(days=>$2)-interval '1 hour')`, x.device, limits.AlarmRetentionDays())
	reach := (protected + 1 + window - 1) / window
	for pass := 1; pass <= reach; pass++ {
		got, err := rotation.PruneAlarms(x.ctx, x.h.ApplicationPool(), limits)
		if err != nil {
			t.Fatal(err)
		}
		if want := int64(0); pass == reach {
			want = 1
			if got != want {
				t.Fatalf("pass %d of %d: deleted %d want %d", pass, reach, got, want)
			}
		} else if got != want {
			t.Fatalf("pass %d of %d: deleted %d want %d; the pass rescanned protected history", pass, reach, got, want)
		}
	}
	if got := x.alarmCount(`device_channel_id LIKE $1||'-%'`, x.device); got != protected {
		t.Fatalf("protected claims remaining=%d want=%d", got, protected)
	}

	// Plan proof: the window is an index range scan that reads at most one
	// window of claims however long the protected history is.
	x.exec(`ANALYZE mdm_filevault_rotation_alarms`)
	scan := x.retentionScan(limits, nil, nil)
	if read := scan.read(); read > float64(window) {
		t.Fatalf("alarm scan %+v read %.0f rows: want at most %d", scan, read, window)
	}

	// With the cursor at the last old claim and more than a window of recent
	// claims after it, the retention cutoff must bound the index range: a
	// filtered cutoff would read and discard every recent claim.
	var lastAt time.Time
	var lastID uuid.UUID
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT recorded_at,id FROM mdm_filevault_rotation_alarms ORDER BY recorded_at DESC,id DESC LIMIT 1`).Scan(&lastAt, &lastID); err != nil {
		t.Fatal(err)
	}
	x.exec(`INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at)
 SELECT gen_random_uuid(),$1,timestamptz '1999-01-01 UTC'+n*interval '1 second','failed',clock_timestamp() FROM generate_series(1,$2::integer) n`, x.device, 3*window)
	x.exec(`ANALYZE mdm_filevault_rotation_alarms`)
	scan = x.retentionScan(limits, lastAt, lastID)
	if scan.read() != 0 {
		t.Fatalf("alarm scan at the end of old claims %+v: want no rows read past the cutoff", scan)
	}
}

// retentionScan explains the exact retention window from the given cursor and
// requires its one alarm scan to be a retention index scan.
func (x *harness) retentionScan(limits adminapi.FileVaultRotationLimits, cursorAt, cursorID any) explainNode {
	x.t.Helper()
	minimum, maximum := limits.IntervalMonthsBounds()
	var plan []struct {
		Plan explainNode `json:"Plan"`
	}
	var cutoff time.Time
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT ((clock_timestamp() AT TIME ZONE 'UTC') - make_interval(days => $1)) AT TIME ZONE 'UTC'`, limits.AlarmRetentionDays()).Scan(&cutoff); err != nil {
		x.t.Fatal(err)
	}
	var raw []byte
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+rotation.RetentionWindow, cutoff, minimum, maximum, cursorAt, cursorID, rotation.RetentionScanRows(limits)).Scan(&raw); err != nil {
		x.t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
		x.t.Fatalf("plan %s: %v", raw, err)
	}
	var scans []explainNode
	plan[0].Plan.walk(func(n explainNode) {
		if n.Relation == "mdm_filevault_rotation_alarms" {
			scans = append(scans, n)
		}
	})
	if len(scans) != 1 || scans[0].NodeType != "Index Scan" || scans[0].Index != "mdm_filevault_rotation_alarms_retention_idx" {
		x.t.Fatalf("alarm scans %+v: want one retention index scan\n%s", scans, raw)
	}
	return scans[0]
}

// Rows stay protected across a whole cursor cycle, and a claim whose
// protection ends behind the cursor is deleted when the cycle wraps: the same
// rows are deleted and protected as by a full scan, only in bounded passes.
func TestAlarmRetentionCursorCycleDeletesReleasedProtection(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	window := int(rotation.RetentionScanRows(limits))
	minimum, maximum := limits.IntervalMonthsBounds()
	devices := 2*window/(2*(maximum-minimum+1)) + 1
	perDevice := x.protectedHistory(limits, devices)
	protected := devices * perDevice
	cycle := (protected + window - 1) / window
	// Park the cursor beyond the first device's claims, then end its
	// protection: its claims are now obsolete but behind the cursor.
	if n, err := rotation.PruneAlarms(x.ctx, x.h.ApplicationPool(), limits); err != nil || n != 0 {
		t.Fatalf("first pass deleted %d err=%v", n, err)
	}
	var parked bool
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT recorded_at IS NOT NULL FROM mdm_filevault_rotation_alarm_retention_cursor`).Scan(&parked); err != nil || !parked {
		t.Fatalf("cursor parked=%v err=%v", parked, err)
	}
	released := x.device + "-" + "1"
	x.exec(`UPDATE mdm_filevault_prk_escrow SET state='previous' WHERE device_channel_id=$1 AND state='current'`, released)
	if got := x.alarmCount(`device_channel_id=$1`, released); got != perDevice {
		t.Fatalf("released device claims=%d want %d", got, perDevice)
	}
	// One more pass than the windows, in case the last window is full.
	var deleted int64
	for pass := 0; pass <= cycle; pass++ {
		n, err := rotation.PruneAlarms(x.ctx, x.h.ApplicationPool(), limits)
		if err != nil {
			t.Fatal(err)
		}
		deleted += n
	}
	if deleted != int64(perDevice) {
		t.Fatalf("one cycle deleted %d want the released device's %d", deleted, perDevice)
	}
	if got := x.alarmCount(`device_channel_id=$1`, released); got != 0 {
		t.Fatalf("released device claims remaining=%d", got)
	}
	if got := x.alarmCount(`device_channel_id LIKE $1||'-%'`, x.device); got != protected-perDevice {
		t.Fatalf("protected claims remaining=%d want=%d", got, protected-perDevice)
	}
	for pass := 0; pass < cycle+1; pass++ {
		if n, err := rotation.PruneAlarms(x.ctx, x.h.ApplicationPool(), limits); err != nil || n != 0 {
			t.Fatalf("protected cycle pass %d deleted %d err=%v", pass, n, err)
		}
	}
}

type explainNode struct {
	NodeType   string  `json:"Node Type"`
	Relation   string  `json:"Relation Name"`
	Index      string  `json:"Index Name"`
	ActualRows float64 `json:"Actual Rows"`
	// RowsRemovedByFilter counts rows read and then discarded by a Filter;
	// it and ActualRows are per loop.
	RowsRemovedByFilter float64       `json:"Rows Removed by Filter"`
	ActualLoops         float64       `json:"Actual Loops"`
	Plans               []explainNode `json:"Plans"`
}

// read is every row the node read across all its loops, kept or filtered.
func (n explainNode) read() float64 {
	return (n.ActualRows + n.RowsRemovedByFilter) * n.ActualLoops
}

func (n explainNode) walk(visit func(explainNode)) {
	visit(n)
	for _, child := range n.Plans {
		child.walk(visit)
	}
}

// Passes hold no maintenance lease. Two passes that read the same cursor may
// both try to advance it; the later, stale write must not undo the earlier.
func TestAlarmRetentionCursorAdvanceKeepsNewerProgress(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	pool := x.h.ApplicationPool()
	read := func() (*time.Time, *uuid.UUID) {
		t.Helper()
		var at *time.Time
		var id *uuid.UUID
		if err := pool.QueryRow(x.ctx, `SELECT recorded_at,alarm_id FROM mdm_filevault_rotation_alarm_retention_cursor`).Scan(&at, &id); err != nil {
			t.Fatal(err)
		}
		return at, id
	}
	startAt, startID := read()
	if startAt != nil || startID != nil {
		t.Fatalf("cursor starts at %v/%v", startAt, startID)
	}
	far, farID := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), uuid.New()
	near, nearID := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC), uuid.New()
	// Both passes read the start; the first to write wins.
	if won, err := rotation.AdvanceRetentionCursor(x.ctx, pool, startAt, startID, &far, &farID); err != nil || !won {
		t.Fatalf("first advance won=%v err=%v", won, err)
	}
	if won, err := rotation.AdvanceRetentionCursor(x.ctx, pool, startAt, startID, &near, &nearID); err != nil || won {
		t.Fatalf("stale advance won=%v err=%v", won, err)
	}
	if won, err := rotation.AdvanceRetentionCursor(x.ctx, pool, startAt, startID, nil, nil); err != nil || won {
		t.Fatalf("stale reset won=%v err=%v", won, err)
	}
	if at, id := read(); at == nil || !at.Equal(far) || id == nil || *id != farID {
		t.Fatalf("cursor %v/%v: want the first advance %v/%v", at, id, far, farID)
	}
	// The pass that read the newer position may still advance or reset it.
	if won, err := rotation.AdvanceRetentionCursor(x.ctx, pool, &far, &farID, nil, nil); err != nil || !won {
		t.Fatalf("current reset won=%v err=%v", won, err)
	}
}
