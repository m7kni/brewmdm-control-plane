package enrolmentlife

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// seedInactiveDevice adds one device-channel enrolment with an agent
// correlation, so exclusion can resolve its group membership.
func seedInactiveDevice(t *testing.T, h *testdb.Harness, owner uuid.UUID, channel string, lastSeen time.Time, correlation string) (uuid.UUID, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	enrolment, endpoint := uuid.New(), uuid.Nil
	statements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family) VALUES($1,'macos','Mac')`, []any{channel}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally,last_seen_at) VALUES($1,$2,$2,'device',true,'topic','magic','00',1,$3)`, []any{enrolment, channel, lastSeen}},
	}
	for _, stmt := range statements {
		if _, err := h.ApplicationPool().Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	if correlation != "" {
		endpoint = correlateInactiveDevice(t, h, owner, channel, correlation)
	}
	return enrolment, endpoint
}

// correlateInactiveDevice gives a device channel a managed endpoint with the
// named correlation status (verified or high).
func correlateInactiveDevice(t *testing.T, h *testdb.Harness, owner uuid.UUID, channel, status string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	endpoint := uuid.New()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,enrollment_approving_owner_user_id,created_at)VALUES($1,$3,'test','active','macos','/opt/homebrew',$2,clock_timestamp())`, []any{endpoint, owner, "Synthetic " + channel}},
		{`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,$4,$4,'{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, []any{uuid.New(), channel, endpoint, status}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	return endpoint
}

func seedStaticGroup(t *testing.T, h *testdb.Harness, owner uuid.UUID, endpoints ...uuid.UUID) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	group := uuid.New()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Synthetic servers',1,$2,clock_timestamp(),clock_timestamp())`, []any{group, owner}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Synthetic servers',decode(repeat('cd',32),'hex'),$2,clock_timestamp())`, []any{group, owner}},
	} {
		if _, err = tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, endpoint := range endpoints {
		if _, err = tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, endpoint); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return group
}

func TestInactiveRetirementAgainstPostgres(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h) // fully provenanced, so the real Retire can complete
	now := time.Date(2026, time.October, 29, 12, 0, 0, 0, time.UTC)
	old := now.Add(-90 * 24 * time.Hour)
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET last_seen_at=$2 WHERE device_channel_id=$1`, f.channel, old); err != nil {
		t.Fatal(err)
	}
	correlateInactiveDevice(t, h, owner.OwnerUserID, f.channel, "verified")
	// An active Mac, a server Mac that is inactive but in an excluded group, and
	// an inactive Mac with no verified agent correlation.
	active, _ := seedInactiveDevice(t, h, owner.OwnerUserID, "synthetic-active", now.Add(-24*time.Hour), "verified")
	server, serverEndpoint := seedInactiveDevice(t, h, owner.OwnerUserID, "synthetic-server", old, "verified")
	noAgent, _ := seedInactiveDevice(t, h, owner.OwnerUserID, "synthetic-no-agent", old, "")
	// Old TokenUpdate, but it connected (Idle) twelve hours ago: never a candidate.
	connecting, _ := seedInactiveDevice(t, h, owner.OwnerUserID, "synthetic-connecting", old, "verified")
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_connects(enrolment_id,last_connect_at) VALUES($1,$2)`, connecting, now.Add(-12*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// A high-confidence (heuristic) correlation never proves exclusion membership,
	// even when its endpoint is in the excluded group.
	highConfidence, highEndpoint := seedInactiveDevice(t, h, owner.OwnerUserID, "synthetic-high", old, "high")
	group := seedStaticGroup(t, h, owner.OwnerUserID, serverEndpoint, highEndpoint)

	retirement := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	service, err := NewInactiveRetirement(InactiveConfig{Pool: h.ApplicationPool(), Bounds: InactiveBounds{MinimumDays: 7, MaximumDays: 365}, Retirer: retirement, PageItems: 50, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	owner2 := lifecycleOwner(t, h)
	count := func(query string) (n int) {
		t.Helper()
		if err := h.ApplicationPool().QueryRow(ctx, query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Default off: no settings are stored, nothing is a candidate, nothing retires.
	settings, err := service.Settings(ctx, owner.OwnerUserID, owner.SessionID)
	if err != nil || settings.ThresholdDays != 0 || settings.Revision != 0 || len(settings.ExcludedGroupIDs) != 0 || settings.UpdatedAt != nil {
		t.Fatalf("default settings %+v err=%v", settings, err)
	}
	list, err := service.Candidates(ctx, owner.OwnerUserID, owner.SessionID)
	if err != nil || list.Enabled || len(list.Candidates) != 0 {
		t.Fatalf("default-off list %+v err=%v", list, err)
	}
	if _, err = service.Apply(ctx, InactiveApplyRequest{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, Key: "default-off-key-0001", EnrolmentIDs: []uuid.UUID{f.target}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("default-off apply err=%v", err)
	}
	if count(`SELECT count(*) FROM mdm_retired_device_channels`) != 0 {
		t.Fatal("default-off apply retired something")
	}

	// A session that is not an Owner's cannot read or write settings.
	if _, err = service.Settings(ctx, uuid.New(), uuid.New()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown session read err=%v", err)
	}
	// Bounds, unknown groups and stale revisions are refused; nothing is stored.
	if _, err = service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, ThresholdDays: 3}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("below minimum err=%v", err)
	}
	if _, err = service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, ThresholdDays: 30, ExcludedGroupIDs: []uuid.UUID{uuid.New()}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown group err=%v", err)
	}
	if _, err = service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, ThresholdDays: 30, ExpectedRevision: 5}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision err=%v", err)
	}
	if got, _ := service.Settings(ctx, owner.OwnerUserID, owner.SessionID); got.Revision != 0 {
		t.Fatalf("refused updates stored state %+v", got)
	}

	// Threshold with no exclusion: the server Mac is a candidate like any other.
	settings, err = service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, ThresholdDays: 30})
	if err != nil || settings.ThresholdDays != 30 || settings.Revision != 1 || settings.UpdatedAt == nil || settings.UpdatedByOwnerUserID == nil || *settings.UpdatedByOwnerUserID != owner.OwnerUserID {
		t.Fatalf("settings %+v err=%v", settings, err)
	}
	list, err = service.Candidates(ctx, owner.OwnerUserID, owner.SessionID)
	if err != nil || len(list.Candidates) != 4 || list.WithheldUnprovenMembership != 0 {
		t.Fatalf("unexcluded list %+v err=%v", list, err)
	}
	for _, c := range list.Candidates {
		if c.EnrolmentID == active || c.EnrolmentID == connecting || c.InactiveDays != 90 {
			t.Fatalf("active device listed or wrong age: %+v", c)
		}
	}

	// Exclude the server group: the server is never offered, and the device whose
	// membership cannot be proven is withheld, not offered.
	settings, err = service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, ThresholdDays: 30, ExcludedGroupIDs: []uuid.UUID{group}, ExpectedRevision: 1})
	if err != nil || settings.Revision != 2 || len(settings.ExcludedGroupIDs) != 1 || settings.ExcludedGroupIDs[0] != group {
		t.Fatalf("exclusion settings %+v err=%v", settings, err)
	}
	list, err = service.Candidates(ctx, owner2.OwnerUserID, owner2.SessionID)
	if err != nil || len(list.Candidates) != 1 || list.Candidates[0].EnrolmentID != f.target || list.WithheldUnprovenMembership != 2 {
		t.Fatalf("excluded list %+v err=%v", list, err)
	}

	// Confirm: every id the owner picked is re-evaluated; only the inactive,
	// unexcluded Mac is retired, through the real service, with one audit event.
	result, err := service.Apply(ctx, InactiveApplyRequest{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, Key: "confirm-key-00000001", EnrolmentIDs: []uuid.UUID{f.target, active, server, noAgent, connecting, highConfidence}})
	if err != nil || len(result.Outcomes) != 6 {
		t.Fatalf("apply %+v err=%v", result, err)
	}
	reasons := map[uuid.UUID]InactiveApplyOutcome{}
	for _, o := range result.Outcomes {
		reasons[o.EnrolmentID] = o
	}
	if o := reasons[f.target]; o.Outcome != "retired" || o.Receipt == nil || !o.Receipt.Valid() || o.Receipt.RetiredByOwnerUserID != owner.OwnerUserID {
		t.Fatalf("inactive outcome %+v", o)
	}
	for id, reason := range map[uuid.UUID]string{active: "checked-in-since", server: "excluded", noAgent: "membership-unproven", connecting: "checked-in-since", highConfidence: "membership-unproven"} {
		if o := reasons[id]; o.Outcome != "skipped" || o.Reason != reason {
			t.Fatalf("%s outcome %+v", id, o)
		}
	}
	if n := count(`SELECT count(*) FROM mdm_retired_device_channels`); n != 1 {
		t.Fatalf("retired channels=%d", n)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.retired'`); n != 1 {
		t.Fatalf("retirement audit events=%d", n)
	}
	if n := count(`SELECT count(*) FROM mdm_enrolment_retirement_receipts`); n != 1 {
		t.Fatalf("retirement receipts=%d", n)
	}
	// No erasure: the device and its enrolments are still stored.
	if n := count(`SELECT count(*) FROM mdm_enrolments WHERE device_channel_id='synthetic-retirement-channel'`); n != 2 {
		t.Fatalf("retired device enrolments=%d", n)
	}

	// A repeat confirmation reports the retired device as skipped, retires nothing more.
	list, err = service.Candidates(ctx, owner.OwnerUserID, owner.SessionID)
	if err != nil || len(list.Candidates) != 0 {
		t.Fatalf("list after retirement %+v err=%v", list, err)
	}
	result, err = service.Apply(ctx, InactiveApplyRequest{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, Key: "confirm-key-00000001", EnrolmentIDs: []uuid.UUID{f.target}})
	if err != nil || len(result.Outcomes) != 1 || result.Outcomes[0].Outcome != "skipped" || result.Outcomes[0].Reason != "already-retired" {
		t.Fatalf("repeat apply %+v err=%v", result, err)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.retired'`); n != 1 {
		t.Fatalf("repeat produced audit events=%d", n)
	}

	// A device that checks in after the list was read drops out at confirm time.
	if _, err = h.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET last_seen_at=$2 WHERE id=$1`, noAgent, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	result, err = service.Apply(ctx, InactiveApplyRequest{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, Key: "confirm-key-00000002", EnrolmentIDs: []uuid.UUID{noAgent}})
	if err != nil || len(result.Outcomes) != 1 || result.Outcomes[0].Reason != "checked-in-since" {
		t.Fatalf("checked-in-since apply %+v err=%v", result, err)
	}

	// Turning the threshold off again makes the confirmation a no-op.
	if _, err = service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, ThresholdDays: 0, ExpectedRevision: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Apply(ctx, InactiveApplyRequest{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, Key: "confirm-key-00000003", EnrolmentIDs: []uuid.UUID{server}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("off-again apply err=%v", err)
	}
}

// inactiveRaceFixture is one fully provenanced, long-silent Mac under a 30 day
// threshold with no exclusion, read through an injected clock.
type inactiveRaceFixture struct {
	h          *testdb.Harness
	owner      IssueRequest
	f          retirementFixture
	now        time.Time
	retirement *Service
	service    *InactiveRetirement
}

func newInactiveRaceFixture(t *testing.T, retirer func(*Service) InactiveRetirer) inactiveRaceFixture {
	t.Helper()
	h := lifecycleDatabase(t)
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	now := time.Date(2026, time.October, 29, 12, 0, 0, 0, time.UTC)
	if _, err := h.AdminPool().Exec(context.Background(), `UPDATE mdm_enrolments SET last_seen_at=$2 WHERE device_channel_id=$1`, f.channel, now.Add(-90*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	retirement := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	var inner InactiveRetirer = retirement
	if retirer != nil {
		inner = retirer(retirement)
	}
	service, err := NewInactiveRetirement(InactiveConfig{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender(), Bounds: InactiveBounds{MinimumDays: 7, MaximumDays: 365}, Retirer: inner, PageItems: 50, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.SetSettings(context.Background(), InactiveSettingsUpdate{OwnerUserID: owner.OwnerUserID, SessionID: owner.SessionID, ThresholdDays: 30}); err != nil {
		t.Fatal(err)
	}
	return inactiveRaceFixture{h: h, owner: owner, f: f, now: now, retirement: retirement, service: service}
}

// connect records an MDM connect for the fixture device, as the command path does.
func (r inactiveRaceFixture) connect(t *testing.T, at time.Time) {
	t.Helper()
	if _, err := r.h.ApplicationPool().Exec(context.Background(), `INSERT INTO mdm_enrolment_connects(enrolment_id,last_connect_at) VALUES($1,$2) ON CONFLICT (enrolment_id) DO UPDATE SET last_connect_at=EXCLUDED.last_connect_at`, r.f.target, at); err != nil {
		t.Fatal(err)
	}
}

func (r inactiveRaceFixture) guardedRequest(key string) RetirementRequest {
	digest, fingerprint := Digests(key, &r.f.target)
	return RetirementRequest{
		IssueRequest: IssueRequest{OwnerUserID: r.owner.OwnerUserID, SessionID: r.owner.SessionID, IdempotencyDigest: digest, RequestFingerprint: fingerprint},
		EnrolmentID:  r.f.target,
		Guard:        &InactivityGuard{Now: r.now},
	}
}

func (r inactiveRaceFixture) retiredChannels(t *testing.T) (n int) {
	t.Helper()
	if err := r.h.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM mdm_retired_device_channels`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// connectBeforeRetire makes the device connect after the confirm-time check has
// passed and before Retire starts: the window the guard closes.
type connectBeforeRetire struct {
	inner   InactiveRetirer
	connect func()
}

func (c connectBeforeRetire) Retire(ctx context.Context, r RetirementRequest) (RetirementReceipt, error) {
	c.connect()
	return c.inner.Retire(ctx, r)
}

func TestInactiveApplySkipsADeviceThatConnectsBetweenTheCheckAndRetire(t *testing.T) {
	t.Parallel()
	var fixture inactiveRaceFixture
	fixture = newInactiveRaceFixture(t, func(retirement *Service) InactiveRetirer {
		return connectBeforeRetire{inner: retirement, connect: func() { fixture.connect(t, fixture.now.Add(-time.Hour)) }}
	})
	ctx := context.Background()
	list, err := fixture.service.Candidates(ctx, fixture.owner.OwnerUserID, fixture.owner.SessionID)
	if err != nil || len(list.Candidates) != 1 || list.Candidates[0].EnrolmentID != fixture.f.target {
		t.Fatalf("candidate list %+v err=%v", list, err)
	}
	result, err := fixture.service.Apply(ctx, InactiveApplyRequest{OwnerUserID: fixture.owner.OwnerUserID, SessionID: fixture.owner.SessionID, Key: "race-confirm-key-0001", EnrolmentIDs: []uuid.UUID{fixture.f.target}})
	if err != nil || len(result.Outcomes) != 1 {
		t.Fatalf("apply %+v err=%v", result, err)
	}
	if o := result.Outcomes[0]; o.Outcome != "skipped" || o.Reason != inactiveActive || o.Receipt != nil {
		t.Fatalf("a device that connected after the check was not skipped: %+v", o)
	}
	if n := fixture.retiredChannels(t); n != 0 {
		t.Fatalf("retired channels=%d", n)
	}
	var events int
	if err = fixture.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.retired'`).Scan(&events); err != nil || events != 0 {
		t.Fatalf("retirement audit events=%d err=%v", events, err)
	}
}

func TestRetireGuardWaitsOnTheDeviceChannelLockAndSeesTheConnectBehindIt(t *testing.T) {
	t.Parallel()
	fixture := newInactiveRaceFixture(t, nil)
	ctx := context.Background()
	// A connect in flight holds the device-channel lock, as the command path does.
	connecting, err := fixture.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connecting.Rollback(context.Background()) }()
	if err = mdmboundary.LockDeviceChannel(ctx, connecting, fixture.f.channel); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, retireErr := fixture.retirement.Retire(ctx, fixture.guardedRequest("lock-wait-key-0000001"))
		done <- retireErr
	}()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var waiting int
		if err = fixture.h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case retireErr := <-done:
			t.Fatalf("Retire finished without waiting for the device-channel lock: %v", retireErr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("Retire never waited on the device-channel lock")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err = connecting.Exec(ctx, `INSERT INTO mdm_enrolment_connects(enrolment_id,last_connect_at) VALUES($1,$2)`, fixture.f.target, fixture.now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err = connecting.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var refused *InactivityRefusal
	if retireErr := <-done; !errors.As(retireErr, &refused) || refused.State != inactiveActive || !errors.Is(retireErr, ErrConflict) {
		t.Fatalf("Retire after the connect committed: %v", retireErr)
	}
	if n := fixture.retiredChannels(t); n != 0 {
		t.Fatalf("retired channels=%d", n)
	}
}

func TestRetireGuardRereadsThresholdAndExclusionsInsideItsTransaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("threshold turned off", func(t *testing.T) {
		fixture := newInactiveRaceFixture(t, nil)
		if _, err := fixture.service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: fixture.owner.OwnerUserID, SessionID: fixture.owner.SessionID, ThresholdDays: 0, ExpectedRevision: 1}); err != nil {
			t.Fatal(err)
		}
		var refused *InactivityRefusal
		if _, err := fixture.retirement.Retire(ctx, fixture.guardedRequest("guard-off-key-000000001")); !errors.As(err, &refused) || refused.State != inactiveThresholdOff {
			t.Fatalf("threshold off: %v", err)
		}
		if fixture.retiredChannels(t) != 0 {
			t.Fatal("retired with the threshold off")
		}
	})
	t.Run("excluded after the check", func(t *testing.T) {
		fixture := newInactiveRaceFixture(t, nil)
		endpoint := correlateInactiveDevice(t, fixture.h, fixture.owner.OwnerUserID, fixture.f.channel, "verified")
		group := seedStaticGroup(t, fixture.h, fixture.owner.OwnerUserID, endpoint)
		if _, err := fixture.service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: fixture.owner.OwnerUserID, SessionID: fixture.owner.SessionID, ThresholdDays: 30, ExcludedGroupIDs: []uuid.UUID{group}, ExpectedRevision: 1}); err != nil {
			t.Fatal(err)
		}
		var refused *InactivityRefusal
		if _, err := fixture.retirement.Retire(ctx, fixture.guardedRequest("guard-excl-key-00000001")); !errors.As(err, &refused) || refused.State != inactiveExcluded {
			t.Fatalf("excluded: %v", err)
		}
		if fixture.retiredChannels(t) != 0 {
			t.Fatal("retired an excluded device")
		}
	})
	t.Run("unguarded retirement is unchanged", func(t *testing.T) {
		fixture := newInactiveRaceFixture(t, nil)
		fixture.connect(t, fixture.now.Add(-time.Hour))
		request := fixture.guardedRequest("no-guard-key-0000000001")
		request.Guard = nil
		if _, err := fixture.retirement.Retire(ctx, request); err != nil {
			t.Fatalf("a nil guard must not change Retire: %v", err)
		}
		if fixture.retiredChannels(t) != 1 {
			t.Fatal("unguarded Retire did not retire")
		}
	})
}

func TestRetireGuardHoldsTheSettingsRowSharedSoSettingsCannotChangeUnderneath(t *testing.T) {
	t.Parallel()
	fixture := newInactiveRaceFixture(t, nil)
	ctx := context.Background()
	tx, err := fixture.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err = (InactivityGuard{Now: fixture.now}).require(ctx, tx, fixture.f.target); err != nil {
		t.Fatalf("guard on a silent device: %v", err)
	}
	other, err := fixture.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(context.Background()) }()
	_, err = other.Exec(ctx, `SELECT revision FROM mdm_inactive_retirement_settings WHERE singleton FOR UPDATE NOWAIT`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("a settings update could start while the guard held the row: %v", err)
	}
}

type inactiveAuditRow struct {
	eventType string
	actor     *uuid.UUID
	subject   *uuid.UUID
	data      string
}

func inactiveSettingsAudit(t *testing.T, fixture inactiveRaceFixture) []inactiveAuditRow {
	t.Helper()
	rows, err := fixture.h.ApplicationPool().Query(context.Background(), `SELECT event_type,actor_user_id,subject_id,data::text FROM audit_events WHERE event_type LIKE 'mdm.inactive-retirement.%' ORDER BY occurred_at,id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []inactiveAuditRow
	for rows.Next() {
		var row inactiveAuditRow
		if err = rows.Scan(&row.eventType, &row.actor, &row.subject, &row.data); err != nil {
			t.Fatal(err)
		}
		out = append(out, row)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return out
}

func TestInactiveSettingsChangesWriteValueFreeAuditEvents(t *testing.T) {
	t.Parallel()
	fixture := newInactiveRaceFixture(t, nil) // its setup saves threshold 30 at revision 1
	ctx := context.Background()
	owner, session := fixture.owner.OwnerUserID, fixture.owner.SessionID
	endpoint := correlateInactiveDevice(t, fixture.h, owner, fixture.f.channel, "verified")
	group := seedStaticGroup(t, fixture.h, owner, endpoint)

	check := func(label string, rows []inactiveAuditRow, want ...string) {
		t.Helper()
		if len(rows) != len(want) {
			t.Fatalf("%s: %d audit rows %+v, want %v", label, len(rows), rows, want)
		}
		for i, row := range rows {
			if row.eventType != want[i] || row.actor == nil || *row.actor != owner || row.subject != nil {
				t.Fatalf("%s: row %d %+v", label, i, row)
			}
		}
	}
	rows := inactiveSettingsAudit(t, fixture)
	check("first save", rows, "mdm.inactive-retirement.threshold-changed")
	if rows[0].data != `{"revision": 1, "schemaVersion": 1}` {
		t.Fatalf("first save data %s", rows[0].data)
	}

	// Saving the same values changes nothing, so records nothing.
	if _, err := fixture.service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: owner, SessionID: session, ThresholdDays: 30, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	check("unchanged save", inactiveSettingsAudit(t, fixture), "mdm.inactive-retirement.threshold-changed")

	// Exclusions only.
	if _, err := fixture.service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: owner, SessionID: session, ThresholdDays: 30, ExcludedGroupIDs: []uuid.UUID{group}, ExpectedRevision: 2}); err != nil {
		t.Fatal(err)
	}
	check("exclusions", inactiveSettingsAudit(t, fixture), "mdm.inactive-retirement.threshold-changed", "mdm.inactive-retirement.exclusions-changed")

	// Both at once: one event of each kind, both at the new revision.
	if _, err := fixture.service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: owner, SessionID: session, ThresholdDays: 45, ExpectedRevision: 3}); err != nil {
		t.Fatal(err)
	}
	rows = inactiveSettingsAudit(t, fixture)
	if len(rows) != 4 {
		t.Fatalf("after both: %+v", rows)
	}
	for _, row := range rows[2:] {
		if row.data != `{"revision": 4, "schemaVersion": 1}` {
			t.Fatalf("both-change data %s", row.data)
		}
	}
	kinds := map[string]bool{rows[2].eventType: true, rows[3].eventType: true}
	if !kinds["mdm.inactive-retirement.threshold-changed"] || !kinds["mdm.inactive-retirement.exclusions-changed"] {
		t.Fatalf("both-change events %+v", rows[2:])
	}

	// Value-free: no day count, no group identifier and no key beyond the two.
	for _, row := range rows {
		var data map[string]json.RawMessage
		if err := json.Unmarshal([]byte(row.data), &data); err != nil || len(data) != 2 {
			t.Fatalf("audit data %s err=%v", row.data, err)
		}
		if strings.Contains(row.data, group.String()) || strings.Contains(row.data, "45") || strings.Contains(strings.ToLower(row.data), "day") {
			t.Fatalf("audit data carries a setting value: %s", row.data)
		}
	}

	// A refused save writes nothing: stale revision, invalid threshold.
	before := len(inactiveSettingsAudit(t, fixture))
	if _, err := fixture.service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: owner, SessionID: session, ThresholdDays: 60, ExpectedRevision: 1}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale save err=%v", err)
	}
	if _, err := fixture.service.SetSettings(ctx, InactiveSettingsUpdate{OwnerUserID: owner, SessionID: session, ThresholdDays: 3, ExpectedRevision: 4}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid save err=%v", err)
	}
	if after := len(inactiveSettingsAudit(t, fixture)); after != before {
		t.Fatalf("refused saves wrote %d audit rows", after-before)
	}
}
