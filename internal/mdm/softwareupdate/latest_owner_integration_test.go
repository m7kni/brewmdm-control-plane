package softwareupdate

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func latestOwnerSession(t *testing.T, h *testdb.Harness, role string) auth.Session {
	t.Helper()
	ctx := t.Context()
	user, sid := uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte(sid.String()))
	csrf := sha256.Sum256([]byte("csrf-" + sid.String()))
	if _, err := rolefixture.Create(ctx, h.ApplicationPool(), rolefixture.RoleSpec{UserID: user, Role: role}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, sid, user, digest[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), sid)
	return auth.Session{ID: sid.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

// seedLatestCatalogue stores one current catalogue snapshot whose newest macOS
// release was posted thirty days before the database clock. current=false
// leaves the latest reserved poll failed, so the catalogue reads "unknown".
func seedLatestCatalogue(t *testing.T, h *testdb.Harness, current bool) {
	t.Helper()
	ctx := t.Context()
	var posting string
	if err := h.AdminPool().QueryRow(ctx, `SELECT to_char(current_date-30,'YYYY-MM-DD')`).Scan(&posting); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"PublicAssetSets":{"macOS":[{"ProductVersion":"27.0.1","Build":"26A434","PostingDate":%q,"ExpirationDate":"2099-12-31","SupportedDevices":["J700AP"]}]}}`, posting)
	snapshot, fetched := uuid.New(), time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	if _, err := h.AdminPool().Exec(ctx, `INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,fetched_at,response_status,content_type,body,body_sha256,parser_version)VALUES($1,'https://gdmf.apple.com/v2/pmv',$3,200,'application/json',$2::bytea,sha256($2::bytea),1)`, snapshot, body, fetched); err != nil {
		t.Fatal(err)
	}
	// The latest reserved attempt either is the success (current) or came after
	// it and failed (unknown). The table pins last_success_at to the snapshot.
	attempt, code := fetched, any(nil)
	if !current {
		attempt, code = fetched.Add(30*time.Minute), "transport"
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_software_update_catalogue_state SET last_attempt_at=$1::timestamptz,next_attempt_at=$1::timestamptz+interval '24 hours',last_success_at=$2::timestamptz,last_error_code=$3::text,current_snapshot_id=$4`, attempt, fetched, code, snapshot); err != nil {
		t.Fatal(err)
	}
}

type latestAuditRow struct {
	eventType string
	actor     uuid.UUID
	data      map[string]any
}

func latestAuditRows(t *testing.T, h *testdb.Harness) []latestAuditRow {
	t.Helper()
	rows, err := h.AdminPool().Query(t.Context(), `SELECT event_type,actor_user_id,data FROM audit_events WHERE event_type LIKE 'mdm.update-latest.%' ORDER BY occurred_at`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var found []latestAuditRow
	for rows.Next() {
		var row latestAuditRow
		var raw []byte
		if err := rows.Scan(&row.eventType, &row.actor, &raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &row.data); err != nil {
			t.Fatal(err)
		}
		found = append(found, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return found
}

func TestLatestOwnerSetsReadsResolvesAndAudits(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	owner, admin, operator, auditor := latestOwnerSession(t, h, "owner"), latestOwnerSession(t, h, "admin"), latestOwnerSession(t, h, "operator"), latestOwnerSession(t, h, "auditor")
	devices := &fakeLatestDevices{complete: true, devices: map[string][]LatestDevice{
		"laptop": {{ID: "44444444-4444-4444-8444-444444444444", Hardware: "J700AP", OSVersion: "27.0"}},
		"server": {},
	}}
	if _, err := NewLatestOwner(h.ApplicationPool(), nil); err == nil {
		t.Fatal("a service without a device source was built")
	}
	service, err := NewLatestOwner(h.ApplicationPool(), devices)
	if err != nil {
		t.Fatal(err)
	}
	roleOf := func(view LatestOwnerView, role string) LatestRoleState {
		t.Helper()
		for _, item := range view.Roles {
			if item.Role == role {
				return item
			}
		}
		t.Fatalf("view has no %s cohort: %+v", role, view)
		return LatestRoleState{}
	}

	// With no catalogue and no intent all cohorts are listed empty and the view is complete.
	view, err := service.View(ctx, auditor)
	if err != nil || len(view.Roles) != len(LatestRoles) || view.Catalogue.State != "unavailable" || !view.Complete || roleOf(view, "laptop").Intent != nil || roleOf(view, LatestIOSRole).Intent != nil {
		t.Fatalf("empty view = %+v (%v)", view, err)
	}
	seedLatestCatalogue(t, h, true)

	// Authority: an auditor reads but cannot write; nothing changed or was audited.
	laptop := LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}
	if _, err := service.Set(ctx, auditor, LatestSetRequest{Role: "laptop", Intent: laptop}); !errors.Is(err, ErrLatestForbidden) {
		t.Fatalf("auditor set = %v", err)
	}
	if _, err := service.Resolve(ctx, auditor, LatestResolveRequest{}); !errors.Is(err, ErrLatestForbidden) {
		t.Fatalf("auditor resolve = %v", err)
	}
	if _, err := service.Set(ctx, auth.Session{ID: owner.ID, UserID: owner.UserID, Scope: "bootstrap"}, LatestSetRequest{Role: "laptop", Intent: laptop}); !errors.Is(err, ErrLatestForbidden) {
		t.Fatalf("wrong session scope set = %v", err)
	}
	// A revoked session reads and writes nothing.
	revoked := latestOwnerSession(t, h, "owner")
	if _, err := h.AdminPool().Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, revoked.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.View(ctx, revoked); !errors.Is(err, ErrLatestForbidden) {
		t.Fatalf("revoked session view = %v", err)
	}
	if _, err := service.Set(ctx, revoked, LatestSetRequest{Role: "laptop", Intent: laptop}); !errors.Is(err, ErrLatestForbidden) {
		t.Fatalf("revoked session set = %v", err)
	}
	if _, err := service.Resolve(ctx, revoked, LatestResolveRequest{}); !errors.Is(err, ErrLatestForbidden) {
		t.Fatalf("revoked session resolve = %v", err)
	}
	// Validation: nothing is written for a malformed request.
	for name, request := range map[string]LatestSetRequest{
		"unknown role":    {Role: "kiosk", Intent: laptop},
		"delay too long":  {Role: "laptop", Intent: LatestIntent{DelayDays: 91, DeadlineTime: "17:00:00"}},
		"negative delay":  {Role: "laptop", Intent: LatestIntent{DelayDays: -1, DeadlineTime: "17:00:00"}},
		"bad time":        {Role: "laptop", Intent: LatestIntent{DelayDays: 1, DeadlineTime: "24:00:00"}},
		"bad mode":        {Role: "laptop", Intent: LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: "always"}},
		"negative expect": {Role: "laptop", Intent: laptop, ExpectedRevision: -1},
	} {
		if _, err := service.Set(ctx, owner, request); !errors.Is(err, ErrLatestRequestInvalid) {
			t.Errorf("%s: set = %v", name, err)
		}
	}
	if rows := latestAuditRows(t, h); len(rows) != 0 {
		t.Fatalf("refused requests were audited: %+v", rows)
	}

	// A first set is a compare-and-set on revision 0 and writes one closed audit fact.
	if _, err := service.Set(ctx, operator, LatestSetRequest{Role: "laptop", Intent: laptop, ExpectedRevision: 3}); !errors.Is(err, ErrLatestConflict) {
		t.Fatalf("set against a revision that does not exist = %v", err)
	}
	set, err := service.Set(ctx, operator, LatestSetRequest{Role: "laptop", Intent: laptop})
	if err != nil || set.IntentRevision != 1 || set.Intent == nil || *set.Intent != laptop || set.IntentSetAt == nil {
		t.Fatalf("first set = %+v (%v)", set, err)
	}
	rows := latestAuditRows(t, h)
	operatorID := uuid.MustParse(operator.UserID)
	if len(rows) != 1 || rows[0].eventType != "mdm.update-latest.intent-set" || rows[0].actor != operatorID ||
		rows[0].data["role"] != "laptop" || rows[0].data["delayDays"] != float64(1) || rows[0].data["deadlineTime"] != "17:00:00" || rows[0].data["majorUpgrades"] != "include" || rows[0].data["intentRevision"] != float64(1) || len(rows[0].data) != 6 {
		t.Fatalf("intent audit = %+v", rows)
	}
	// The same values again, and a stale revision, change and audit nothing.
	if again, err := service.Set(ctx, owner, LatestSetRequest{Role: "laptop", Intent: laptop, ExpectedRevision: 1}); err != nil || again.IntentRevision != 1 || !again.IntentSetAt.Equal(*set.IntentSetAt) {
		t.Fatalf("repeat set = %+v (%v)", again, err)
	}
	if _, err := service.Set(ctx, owner, LatestSetRequest{Role: "laptop", Intent: LatestIntent{DelayDays: 2, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}, ExpectedRevision: 0}); !errors.Is(err, ErrLatestConflict) {
		t.Fatalf("stale set = %v", err)
	}
	if rows := latestAuditRows(t, h); len(rows) != 1 {
		t.Fatalf("a no-op or refused set was audited: %+v", rows)
	}

	// The read previews what the intent resolves to before anything is accepted.
	view, err = service.View(ctx, auditor)
	if err != nil || !view.Complete || view.Catalogue.State != "current" {
		t.Fatalf("view = %+v (%v)", view, err)
	}
	if state := roleOf(view, "laptop"); state.Accepted != nil || state.Preview == nil || state.Preview.State != LatestResolved || state.Preview.Effective == nil || state.Preview.Effective.ProductVersion != "27.0.1" {
		t.Fatalf("laptop preview = %+v", state)
	}
	if state := roleOf(view, "server"); state.Intent != nil || state.Preview != nil {
		t.Fatalf("server without intent = %+v", state)
	}

	// Resolve stores the accepted target.
	resolved, err := service.Resolve(ctx, operator, LatestResolveRequest{})
	if err != nil || len(resolved.Roles) != 1 || resolved.Roles[0].Role != "laptop" || resolved.Roles[0].Resolution.State != LatestResolved || resolved.Roles[0].Error != "" {
		t.Fatalf("resolve = %+v (%v)", resolved, err)
	}
	accepted := resolved.Roles[0].Resolution.Effective
	view, _ = service.View(ctx, auditor)
	if state := roleOf(view, "laptop"); state.Accepted == nil || state.Accepted.ProductVersion != "27.0.1" || state.Accepted.Deadline != accepted.Deadline || state.ResolutionRevision != 1 {
		t.Fatalf("accepted target not stored: %+v", state)
	}

	// A longer delay restarts the clock and is an extension of the same version:
	// resolution holds it, keeps the prior and names the exact hold.
	longer := LatestIntent{DelayDays: 5, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}
	if set, err = service.Set(ctx, admin, LatestSetRequest{Role: "laptop", Intent: longer, ExpectedRevision: 1}); err != nil || set.IntentRevision != 2 {
		t.Fatalf("longer set = %+v (%v)", set, err)
	}
	held, err := service.Resolve(ctx, operator, LatestResolveRequest{})
	if err != nil || held.Roles[0].Resolution.State != LatestHeld || held.Roles[0].Resolution.Hold == nil || held.Roles[0].Resolution.Effective.Deadline != accepted.Deadline {
		t.Fatalf("extension not held: %+v (%v)", held, err)
	}
	hold := *held.Roles[0].Resolution.Hold
	view, _ = service.View(ctx, auditor)
	if state := roleOf(view, "laptop"); state.Accepted.Deadline != accepted.Deadline || state.Preview.State != LatestHeld {
		t.Fatalf("held view = %+v", state)
	}

	// An acknowledgement is for an owner or admin only, and is refused before any cohort is touched.
	ack := LatestAcknowledgement{LatestHold: hold, Reason: "approved by change control"}
	if _, err := service.Resolve(ctx, operator, LatestResolveRequest{Acknowledgements: map[string]LatestAcknowledgement{"laptop": ack}}); !errors.Is(err, ErrLatestForbidden) {
		t.Fatalf("operator acknowledgement = %v", err)
	}
	// Malformed acknowledgements and majors are refused.
	for name, request := range map[string]LatestResolveRequest{
		"blank reason":  {Acknowledgements: map[string]LatestAcknowledgement{"laptop": {LatestHold: hold, Reason: "  "}}},
		"bad version":   {Acknowledgements: map[string]LatestAcknowledgement{"laptop": {LatestHold: LatestHold{Version: "latest", BeforeDeadline: hold.BeforeDeadline, AfterDeadline: hold.AfterDeadline}, Reason: "x"}}},
		"bad deadline":  {Acknowledgements: map[string]LatestAcknowledgement{"laptop": {LatestHold: LatestHold{Version: hold.Version, BeforeDeadline: "soon", AfterDeadline: hold.AfterDeadline}, Reason: "x"}}},
		"unknown role":  {Acknowledgements: map[string]LatestAcknowledgement{"kiosk": ack}},
		"reason length": {Acknowledgements: map[string]LatestAcknowledgement{"laptop": {LatestHold: hold, Reason: string(make([]byte, 1<<20))}}},
	} {
		if _, err := service.Resolve(ctx, owner, request); !errors.Is(err, ErrLatestRequestInvalid) {
			t.Errorf("%s: resolve = %v", name, err)
		}
	}
	if rows := latestAuditRows(t, h); len(rows) != 4 {
		t.Fatalf("refused acknowledgements added facts to the two intent and two resolution events: %+v", rows)
	}
	// An acknowledgement of a different extension does not release the hold.
	wrong := ack
	wrong.AfterDeadline = "2099-01-01T17:00:00"
	if still, err := service.Resolve(ctx, owner, LatestResolveRequest{Acknowledgements: map[string]LatestAcknowledgement{"laptop": wrong}}); err != nil || still.Roles[0].Resolution.State != LatestHeld {
		t.Fatalf("mismatched acknowledgement = %+v (%v)", still, err)
	}
	if rows := latestAuditRows(t, h); len(rows) != 5 || rows[4].eventType != "mdm.update-latest.resolution-committed" {
		t.Fatalf("the still-held evaluation should add only a resolution fact, not a hold acknowledgement: %+v", rows)
	}
	// The exact acknowledgement releases it, stores the reason and audits the pair.
	released, err := service.Resolve(ctx, admin, LatestResolveRequest{Acknowledgements: map[string]LatestAcknowledgement{"laptop": ack}})
	if err != nil || released.Roles[0].Resolution.State != LatestResolved || released.Roles[0].Resolution.Effective.Deadline != hold.AfterDeadline {
		t.Fatalf("acknowledged extension = %+v (%v)", released, err)
	}
	var stored string
	if err := h.AdminPool().QueryRow(ctx, `SELECT resolved_acknowledgement_reason FROM mdm_update_latest_intents WHERE role='laptop'`).Scan(&stored); err != nil || stored != ack.Reason {
		t.Fatalf("acknowledgement reason = %q (%v)", stored, err)
	}
	rows = latestAuditRows(t, h)
	var holds int
	for _, row := range rows {
		if _, leaked := row.data["reason"]; leaked {
			t.Fatal("an operator reason reached the audit feed")
		}
		if row.eventType == "mdm.update-latest.hold-acknowledged" {
			holds++
			if row.actor != uuid.MustParse(admin.UserID) || row.data["role"] != "laptop" || row.data["version"] != hold.Version ||
				row.data["beforeDeadline"] != hold.BeforeDeadline || row.data["afterDeadline"] != hold.AfterDeadline || len(row.data) != 5 {
				t.Fatal("existing acknowledgement fact changed shape or actor")
			}
		}
	}
	if len(rows) != 7 || holds != 1 {
		t.Fatalf("after acknowledgement: %d total facts, %d hold facts", len(rows), holds)
	}

	// A cohort that keeps to its major version takes it from each device's reported
	// OS version. With no device, or a device that reports none, nothing is resolved
	// and the device is named, never guessed into a group.
	// A delay keeps the group's deadline ahead, which is what lets a group resolve before per-group targets are stored.
	exclude := LatestIntent{DelayDays: 10, DeadlineTime: "03:00:00", MajorUpgrades: MajorUpgradesExclude}
	if _, err := service.Set(ctx, owner, LatestSetRequest{Role: "server", Intent: exclude}); err != nil {
		t.Fatal(err)
	}
	pending, err := service.Resolve(ctx, owner, LatestResolveRequest{})
	if err != nil || len(pending.Roles) != 2 || pending.Roles[1].Role != "server" || pending.Roles[1].Resolution.State != LatestPending {
		t.Fatalf("server without a device = %+v (%v)", pending, err)
	}
	devices.devices["server"] = []LatestDevice{{ID: "55555555-5555-4555-8555-555555555555", Hardware: "J700AP"}}
	if held, err := service.Resolve(ctx, owner, LatestResolveRequest{}); err != nil || held.Roles[1].Resolution.State != LatestPending || len(held.Roles[1].HeldDevices) != 1 || held.Roles[1].HeldDevices[0].Reason != HeldOSVersionUnknown {
		t.Fatalf("server device without an OS version = %+v (%v)", held, err)
	}
	devices.devices["server"] = []LatestDevice{{ID: "55555555-5555-4555-8555-555555555555", Hardware: "J700AP", OSVersion: "27.0"}}
	supplied, err := service.Resolve(ctx, owner, LatestResolveRequest{})
	if err != nil || supplied.Roles[1].Resolution.State != LatestResolved || supplied.Roles[1].Resolution.Effective.ProductVersion != "27.0.1" || len(supplied.Roles[1].Groups) != 1 {
		t.Fatalf("server with a reporting device = %+v (%v)", supplied, err)
	}
	// A device the catalogue lists no release for makes the cohort grouped: the
	// view names the group and the held device, and nothing new is stored.
	devices.devices["server"] = append(devices.devices["server"], LatestDevice{ID: "66666666-6666-4666-8666-666666666666", Hardware: "J999AP", OSVersion: "27.0"})
	view, err = service.View(ctx, auditor)
	grouped := roleOf(view, "server")
	if err != nil || grouped.Preview == nil || grouped.Preview.State != LatestGrouped || grouped.Preview.Effective != nil || len(grouped.Groups) != 1 || len(grouped.HeldDevices) != 1 || grouped.HeldDevices[0].Reason != HeldHardwareUnlisted {
		t.Fatalf("grouped view = %+v (%v)", grouped, err)
	}
	before := roleOf(view, "server").ResolutionRevision
	if again, err := service.Resolve(ctx, owner, LatestResolveRequest{}); err != nil || again.Roles[1].Resolution.State != LatestGrouped {
		t.Fatalf("grouped resolve = %+v (%v)", again, err)
	}
	if view, _ = service.View(ctx, auditor); roleOf(view, "server").ResolutionRevision != before {
		t.Fatal("a grouped resolution was stored as the cohort's single target")
	}
	// Inputs that moved after the call began are not stored from: the device list
	// is read again under each cohort's lock, and a cohort whose list turned
	// partial there is refused on its own while nothing is stored.
	devices.partialAfter = devices.calls + 2
	revisionsBefore := 0
	if err := h.AdminPool().QueryRow(ctx, `SELECT sum(resolution_revision) FROM mdm_update_latest_intents`).Scan(&revisionsBefore); err != nil {
		t.Fatal(err)
	}
	if moved, err := service.Resolve(ctx, owner, LatestResolveRequest{}); err != nil || len(moved.Roles) != 2 || moved.Roles[0].Error != errLatestDevicesPartial.Error() || moved.Roles[1].Error != errLatestDevicesPartial.Error() {
		t.Fatalf("resolve with a device list that moved = %+v (%v)", moved, err)
	}
	after := 0
	if err := h.AdminPool().QueryRow(ctx, `SELECT sum(resolution_revision) FROM mdm_update_latest_intents`).Scan(&after); err != nil || after != revisionsBefore {
		t.Fatalf("a cohort was stored from moved inputs: %d -> %d (%v)", revisionsBefore, after, err)
	}
	devices.partialAfter = 0
	// The catalogue is read again under each cohort's lock, not reused from the
	// first transaction: it goes stale while the first cohort is resolved, so the
	// second cohort is refused with the catalogue reason and stores nothing, while
	// the first, which saw it current, resolves.
	var serverRevision int64
	if err := h.AdminPool().QueryRow(ctx, `SELECT resolution_revision FROM mdm_update_latest_intents WHERE role='server'`).Scan(&serverRevision); err != nil {
		t.Fatal(err)
	}
	staleAt := devices.calls + 2
	devices.onCall = func(call int) {
		if call == staleAt {
			seedLatestCatalogue(t, h, false)
		}
	}
	mid, err := service.Resolve(ctx, owner, LatestResolveRequest{})
	devices.onCall = nil
	if err != nil || len(mid.Roles) != 2 || mid.Roles[0].Error != "" || mid.Roles[1].Error != errLatestCatalogueNotCurrent.Error() {
		t.Fatalf("resolve with a catalogue that went stale mid-call = %+v (%v)", mid, err)
	}
	var serverAfter int64
	if err := h.AdminPool().QueryRow(ctx, `SELECT resolution_revision FROM mdm_update_latest_intents WHERE role='server'`).Scan(&serverAfter); err != nil || serverAfter != serverRevision {
		t.Fatalf("a cohort was stored from a catalogue that went stale: %d -> %d (%v)", serverRevision, serverAfter, err)
	}
	seedLatestCatalogue(t, h, true)
	// A partial device list is never resolved from, and marks the view incomplete.
	devices.complete = false
	if _, err := service.Resolve(ctx, owner, LatestResolveRequest{}); !errors.Is(err, ErrLatestConflict) {
		t.Fatalf("resolve from a partial device list = %v", err)
	}
	if view, err = service.View(ctx, auditor); err != nil || view.Complete {
		t.Fatalf("partial-device view = %+v (%v)", view, err)
	}
	devices.complete = true

	// A catalogue that is not current resolves nothing and the view says it is incomplete.
	seedLatestCatalogue(t, h, false)
	if _, err := service.Resolve(ctx, owner, LatestResolveRequest{}); !errors.Is(err, ErrLatestConflict) {
		t.Fatalf("resolve against a stale catalogue = %v", err)
	}
	view, err = service.View(ctx, owner)
	if err != nil || view.Complete || view.Catalogue.State != "unknown" || roleOf(view, "laptop").Preview == nil || roleOf(view, "laptop").Preview.State != LatestUnresolved ||
		// With devices, an unresolved cohort offers no enforcement to publish; the accepted target is still shown.
		roleOf(view, "laptop").Preview.Effective != nil || roleOf(view, "laptop").Accepted == nil {
		t.Fatalf("stale-catalogue view = %+v (%v)", view, err)
	}
}

type fakeLatestDevices struct {
	devices  map[string][]LatestDevice
	complete bool
	calls    int
	// onCall, when set, runs on each call with its number, after it is counted.
	onCall func(call int)
	// partialAfter, when set, makes every call from that call number on partial.
	partialAfter int
}

func (f *fakeLatestDevices) LatestDevices(context.Context, pgx.Tx) (map[string][]LatestDevice, bool, error) {
	f.calls++
	if f.onCall != nil {
		f.onCall(f.calls)
	}
	return f.devices, f.complete && (f.partialAfter == 0 || f.calls < f.partialAfter), nil
}
