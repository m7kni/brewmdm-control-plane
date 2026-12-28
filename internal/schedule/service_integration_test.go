package schedule

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenancewindow"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/vettedcommand"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// The outbox supervises schedule preparation. A demoted primary still
// answers the clock read but refuses the row lock, even on an empty queue.
func TestSchedulePollPreservesReadOnlyFailure(t *testing.T) {
	h := startScheduleSchema(t)
	ctx := t.Context()
	service := newScheduleService(t, h)
	cfg := h.ApplicationPool().Config()
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service.pool = pool
	worked, err := service.RunNextDue(ctx)
	if worked || !errors.Is(err, ErrUnavailable) || !storepkg.ConnectionInterrupted(err) {
		t.Fatalf("read-only poll worked=%v error=%v, want retryable unavailability", worked, err)
	}
}

func TestNewServiceRejectsScheduleBoundsThatOverflowDuration(t *testing.T) {
	pool := new(pgxpool.Pool)
	groupService := groups.NewService(pool, groups.Limits{})
	tooManySeconds := uint64(math.MaxInt64/int64(time.Second)) + 1
	for _, limits := range []Limits{
		{PageItems: 1, CursorUTF8Bytes: 1, ResponseBytes: 1, MaximumTargets: 1, MaximumLeadSeconds: tooManySeconds, MaximumWindowSeconds: 1},
		{PageItems: 1, CursorUTF8Bytes: 1, ResponseBytes: 1, MaximumTargets: 1, MaximumLeadSeconds: 1, MaximumWindowSeconds: tooManySeconds},
	} {
		if _, err := NewService(pool, command.NewStore(pool), groupService, limits, audit.NewPostgresAppender()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("NewService(overflown duration) error = %v, want invalid", err)
		}
	}
}

func TestRunNextDueMaterializesWithOpeningAuthorityAndWindowExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	notBefore := time.Now().UTC().Add(time.Hour)
	created, err := service.Create(ctx, CreateInput{
		Session: session, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:  TargetSelector{EndpointIDs: []string{endpointID}},
		NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "materialize-current-authority",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	keyID := seedScheduleEndpointAuthority(ctx, t, harness, endpointID)
	seedScheduleEffectivePolicy(ctx, t, harness, session.UserID, endpointID)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE operation_schedules SET not_before=clock_timestamp()-interval '1 second' WHERE id=$1`, created.ID); err != nil {
		t.Fatalf("open schedule window: %v", err)
	}
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	worked, err := service.RunNextDue(dispatchCtx)
	if err != nil || !worked {
		t.Fatalf("RunNextDue() = (%t, %v), want materialized work", worked, err)
	}
	materialized, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil {
		t.Fatalf("load materialized schedule: %v", err)
	}
	if materialized.State != "materialized" || materialized.OperationID == nil {
		t.Fatalf("materialized schedule = %#v", materialized)
	}
	var targetKey string
	var expiresAt time.Time
	var scheduleReceipts, operationReceipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.active_key_id::text,operation.expires_at,
		(SELECT count(*) FROM operation_schedule_materialization_receipts WHERE schedule_id=$1),
		(SELECT count(*) FROM operation_create_receipts WHERE operation_id=operation.id)
		FROM operations AS operation JOIN operation_targets AS target ON target.operation_id=operation.id
		WHERE operation.id=$2`, created.ID, *materialized.OperationID).Scan(&targetKey, &expiresAt, &scheduleReceipts, &operationReceipts); err != nil {
		t.Fatalf("read materialized operation: %v", err)
	}
	if targetKey != keyID || !expiresAt.Equal(created.NotAfter) || scheduleReceipts != 1 || operationReceipts != 1 {
		t.Fatalf("materialized authority key=%s expiry=%s receipts=%d/%d, want key=%s expiry=%s exact receipts", targetKey, expiresAt, scheduleReceipts, operationReceipts, keyID, created.NotAfter)
	}
	assertScheduleAuditCount(ctx, t, harness, "operation.schedule.created", created.ID, 1)
	assertScheduleAuditCount(ctx, t, harness, "operation.schedule.materialized", created.ID, 1)
	if worked, err := service.RunNextDue(dispatchCtx); err != nil || worked {
		t.Fatalf("RunNextDue() replay = (%t, %v), want no duplicate work", worked, err)
	}
}

func TestCaskUpgradeSchedulePersistsPolicyIntoRequestAndSignedOffer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	keyID := seedScheduleEndpointAuthority(ctx, t, harness, endpointID)
	policy := protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
	service := newScheduleService(t, harness)
	notBefore := time.Now().UTC().Add(time.Hour)
	created, err := service.Create(ctx, CreateInput{
		Session: session, Operation: protocol.HomebrewPolicyOperationV1Upgrade,
		Target: protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Cask, Identity: "homebrew/cask/example"}, CaskUpgradePolicy: &policy,
		Selector: TargetSelector{EndpointIDs: []string{endpointID}}, NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "cask-schedule-policy",
	})
	if err != nil || created.CaskUpgradePolicy == nil || *created.CaskUpgradePolicy != policy {
		t.Fatalf("Create() = (%#v, %v), want persisted policy %q", created, err, policy)
	}
	seedScheduleEffectivePolicy(ctx, t, harness, session.UserID, endpointID)
	forceScheduleDue(ctx, t, harness, created.ID)
	deliveryCtx := auth.NewDeliveryFixture(t)(ctx)
	if worked, err := service.RunNextDue(deliveryCtx); err != nil || !worked {
		t.Fatalf("RunNextDue() = (%t, %v), want materialization", worked, err)
	}
	materialized, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil || materialized.OperationID == nil || materialized.CaskUpgradePolicy == nil || *materialized.CaskUpgradePolicy != policy {
		t.Fatalf("materialized schedule = (%#v, %v), want policy %q", materialized, err, policy)
	}
	var requestJSON []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT request_json FROM operations WHERE id=$1`, *materialized.OperationID).Scan(&requestJSON); err != nil {
		t.Fatalf("read materialized request: %v", err)
	}
	request, err := protocol.DecodeOperationRequestV1(requestJSON)
	if err != nil || request.CaskUpgradePolicy == nil || *request.CaskUpgradePolicy != policy {
		t.Fatalf("materialized request = (%#v, %v), want policy %q", request, err, policy)
	}
	offer, err := command.NewStore(harness.ApplicationPool()).NextOffer(deliveryCtx, command.DeviceBinding{EndpointID: endpointID, KeyID: keyID, SessionID: seedScheduleDeviceSession(ctx, t, harness, endpointID, keyID)})
	if err != nil || offer.CaskUpgradePolicy == nil || *offer.CaskUpgradePolicy != policy || !protocol.VerifyOperationOfferDigestV1(offer) {
		t.Fatalf("signed offer = (%#v, %v), want policy %q and a valid digest", offer, err, policy)
	}
}

func TestCaskUpgradeSchedulePolicyParticipatesInRequestFingerprint(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	notBefore := time.Now().UTC().Add(time.Hour)
	include := protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
	skip := protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating
	input := CreateInput{
		Session: session, Operation: protocol.HomebrewPolicyOperationV1Upgrade,
		Target: protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Cask, Identity: "homebrew/cask/example"}, CaskUpgradePolicy: &include,
		Selector: TargetSelector{EndpointIDs: []string{endpointID}}, NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "cask-schedule-fingerprint",
	}
	if _, err := service.Create(ctx, input); err != nil {
		t.Fatalf("Create(include) error = %v", err)
	}
	input.CaskUpgradePolicy = &skip
	if _, err := service.Create(ctx, input); !errors.Is(err, ErrConflict) {
		t.Fatalf("Create(changed policy with same key) error = %v, want conflict", err)
	}
}

func TestScheduleFingerprintPreservesLegacyNilPolicyAndDistinguishesPolicies(t *testing.T) {
	input := CreateInput{
		Operation: protocol.HomebrewPolicyOperationV1Install,
		Target: protocol.HomebrewPackageReferenceV1{
			Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree",
		},
		Selector:  TargetSelector{EndpointIDs: []string{"11111111-1111-4111-8111-111111111111"}},
		NotBefore: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		NotAfter:  time.Date(2026, 1, 2, 4, 4, 5, 0, time.UTC),
	}
	legacy := scheduleFingerprint(input)
	if got, want := hex.EncodeToString(legacy[:]), "a0c8b13b94d433fa39563826c1b98e9ec4592f95f51bbade2dcf60187e678a62"; got != want {
		t.Fatalf("legacy nil-policy fingerprint = %s, want %s", got, want)
	}
	include := protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
	skip := protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating
	input.CaskUpgradePolicy = &include
	includeFingerprint := scheduleFingerprint(input)
	input.CaskUpgradePolicy = &skip
	skipFingerprint := scheduleFingerprint(input)
	if includeFingerprint == legacy || skipFingerprint == legacy || includeFingerprint == skipFingerprint {
		t.Fatal("explicit cask policies must produce distinct fingerprints from legacy nil policy and each other")
	}
}

func TestCreateRejectsMissingOrExtraneousCaskUpgradePolicy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	notBefore := time.Now().UTC().Add(time.Hour)
	policy := protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
	for _, input := range []CreateInput{
		{Session: session, Operation: protocol.HomebrewPolicyOperationV1Upgrade, Target: protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Cask, Identity: "homebrew/cask/example"}, Selector: TargetSelector{EndpointIDs: []string{endpointID}}, NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "cask-schedule-missing-policy"},
		{Session: session, Operation: protocol.HomebrewPolicyOperationV1Upgrade, Target: protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"}, CaskUpgradePolicy: &policy, Selector: TargetSelector{EndpointIDs: []string{endpointID}}, NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "formula-schedule-policy"},
	} {
		if _, err := service.Create(ctx, input); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Create(%#v) error = %v, want invalid", input, err)
		}
	}
}

func TestRunNextDueDefersVisiblyUntilMaintenanceWindowOpensAndOverrideIsAudited(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	windowService := maintenancewindow.NewService(harness.ApplicationPool())
	if err := service.SetMaintenanceWindowGate(windowService); err != nil {
		t.Fatalf("SetMaintenanceWindowGate: %v", err)
	}
	created := createPendingSchedule(ctx, t, service, session, endpointID, "maintenance-window-deferral")
	forceScheduleDue(ctx, t, harness, created.ID)
	windowStart := time.Now().UTC().Add(-time.Hour)
	window, err := windowService.Create(ctx, maintenancewindow.CreateInput{
		Session: session,
		Window:  maintenancewindow.Window{Name: "Release freeze", Kind: maintenancewindow.KindOneOff, TimeBasis: maintenancewindow.TimeBasisFixed, FixedStart: windowStart, FixedEnd: windowStart.Add(2 * time.Hour)},
		Scope:   maintenancewindow.Scope{FleetWide: true},
	})
	if err != nil {
		t.Fatalf("create maintenance window: %v", err)
	}
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	worked, err := service.RunNextDue(dispatchCtx)
	if err != nil || !worked {
		t.Fatalf("RunNextDue() = (%t, %v), want deferral work", worked, err)
	}
	loaded, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil || loaded.State != "pending" || loaded.DeferredByWindowID == nil || *loaded.DeferredByWindowID != window.ID || loaded.DeferredByWindowName == nil || *loaded.DeferredByWindowName != window.Name || loaded.DeferredUntil == nil || loaded.DeferralReason == nil || *loaded.DeferralReason != string(maintenancewindow.ReasonWindowBlocked) {
		t.Fatalf("deferred schedule = (%#v, %v)", loaded, err)
	}
	assertScheduleOperationEffects(ctx, t, harness, created.ID, 0, 0)
	var deferrals int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operation_schedule_maintenance_deferrals WHERE schedule_id=$1 AND subject_id=$2`, created.ID, endpointID).Scan(&deferrals); err != nil || deferrals != 1 {
		t.Fatalf("deferral evidence = %d, %v", deferrals, err)
	}

	if err := windowService.OverrideSchedule(ctx, session, created.ID, maintenancewindow.OverrideConfirmation, "Active incident response"); err != nil {
		t.Fatalf("OverrideSchedule: %v", err)
	}
	seedScheduleEndpointAuthority(ctx, t, harness, endpointID)
	seedScheduleEffectivePolicy(ctx, t, harness, session.UserID, endpointID)
	forceScheduleDue(ctx, t, harness, created.ID)
	worked, err = service.RunNextDue(dispatchCtx)
	if err != nil || !worked {
		t.Fatalf("RunNextDue(override) = (%t, %v), want materialization", worked, err)
	}
	loaded, err = loadScheduleByID(ctx, harness, created.ID)
	if err != nil || loaded.State != "materialized" || loaded.DeferredByWindowID != nil || loaded.DeferredUntil != nil || loaded.DeferralReason != nil {
		t.Fatalf("materialized schedule after override = (%#v, %v)", loaded, err)
	}
	var overrides int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM maintenance_window_audit WHERE action='schedule-override' AND schedule_id=$1`, created.ID).Scan(&overrides); err != nil || overrides != 1 {
		t.Fatalf("override audit count = %d, %v", overrides, err)
	}
}

func TestRunNextDueSkipsDeferredCreatorWithoutMovingWindow(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, h, "owner")
	mac := seedScheduleEndpoint(ctx, t, h, owner.UserID)
	seedScheduleEndpointAuthority(ctx, t, h, mac)
	seedScheduleEffectivePolicy(ctx, t, h, owner.UserID, mac)
	s := newScheduleService(t, h)
	first := createPendingSchedule(ctx, t, s, seedScheduleSession(ctx, t, h, "operator"), mac, "dispatch-first")
	second := createPendingSchedule(ctx, t, s, seedScheduleSession(ctx, t, h, "operator"), mac, "dispatch-second")
	// Both schedules open together. Only the ID breaks the tie.
	if first.ID > second.ID {
		first, second = second, first
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE operation_schedules SET not_before=now()-interval '1 second' WHERE id IN ($1,$2)`, first.ID, second.ID); err != nil {
		t.Fatal(err)
	}
	before, err := loadScheduleByID(ctx, h, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(context.Background()) }()
	if _, err := writer.Exec(ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`, first.CreatorUserID); err != nil {
		t.Fatal(err)
	}
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	if worked, err := s.RunNextDue(dispatchCtx); err != nil || !worked {
		t.Fatalf("dispatch behind deferred creator = (%t, %v), want unrelated materialisation", worked, err)
	}
	assertScheduleOperationEffects(ctx, t, h, second.ID, 1, 1)
	assertScheduleOperationEffects(ctx, t, h, first.ID, 1, 0)
	pending, err := loadScheduleByID(ctx, h, first.ID)
	if err != nil || pending.State != "pending" || !pending.NotBefore.Equal(before.NotBefore) || !pending.NotAfter.Equal(before.NotAfter) {
		t.Fatalf("deferred schedule = %#v (%v), want original pending window", pending, err)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if worked, err := s.RunNextDue(dispatchCtx); err != nil || !worked {
		t.Fatalf("dispatch after downgrade = (%t, %v), want terminal refusal", worked, err)
	}
	assertTerminalSchedule(ctx, t, h, first.ID, "failed", "creator-authority-unavailable")
	assertScheduleOperationEffects(ctx, t, h, first.ID, 1, 1)
}

func TestScheduleHandoffDefersBeforeSavedChecks(t *testing.T) {
	ctx := t.Context()
	h := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, h, "owner")
	mac := seedScheduleEndpoint(ctx, t, h, owner.UserID)
	s := newScheduleService(t, h)
	created := createPendingSchedule(ctx, t, s, owner, mac, "dispatch-saved-checks")
	seedScheduleEndpointAuthority(ctx, t, h, mac)
	seedScheduleEffectivePolicy(ctx, t, h, owner.UserID, mac)
	forceScheduleDue(ctx, t, h, created.ID)
	// Bound an unexpected blocking acquisition. The production materializer
	// checks the creator even when the schedule has no associated checks.
	cfg := h.ApplicationPool().Config()
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = "1s"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s.pool = pool
	if err := s.SetSavedCheckMaterializer(vettedcommand.NewService(pool, s.commands)); err != nil {
		t.Fatal(err)
	}
	// Model another dispatcher holding the same creator through commit.
	other, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(context.Background()) }()
	if _, err := other.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR SHARE`, owner.UserID); err != nil {
		t.Fatal(err)
	}
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	if worked, err := s.RunNextDue(dispatchCtx); err != nil || worked {
		t.Fatalf("contended saved-check dispatch = (%t, %v), want pending deferral", worked, err)
	}
	assertScheduleOperationEffects(ctx, t, h, created.ID, 0, 0)
	if err := other.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if worked, err := s.RunNextDue(dispatchCtx); err != nil || !worked {
		t.Fatalf("dispatch after release = (%t, %v), want materialisation", worked, err)
	}
	assertScheduleOperationEffects(ctx, t, h, created.ID, 1, 1)
}

func TestRunNextDueMaterializesAssociatedSavedChecksAtTheSameDueEvent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	created := createPendingSchedule(ctx, t, service, session, endpointID, "saved-check-due-event")
	seedScheduleEndpointAuthority(ctx, t, harness, endpointID)
	seedScheduleEffectivePolicy(ctx, t, harness, session.UserID, endpointID)
	materializer := &recordingSavedCheckMaterializer{}
	if err := service.SetSavedCheckMaterializer(materializer); err != nil {
		t.Fatalf("SetSavedCheckMaterializer: %v", err)
	}
	forceScheduleDue(ctx, t, harness, created.ID)
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	worked, err := service.RunNextDue(dispatchCtx)
	if err != nil || !worked {
		t.Fatalf("RunNextDue()=(%t,%v)", worked, err)
	}
	if materializer.calls != 1 || materializer.scheduleID != created.ID || materializer.actorUserID != session.UserID {
		t.Fatalf("saved-check materialization=%#v", materializer)
	}
	if worked, err := service.RunNextDue(dispatchCtx); err != nil || worked || materializer.calls != 1 {
		t.Fatalf("RunNextDue replay=(%t,%v), calls=%d", worked, err, materializer.calls)
	}
}

type recordingSavedCheckMaterializer struct {
	calls                   int
	scheduleID, actorUserID string
}

func (m *recordingSavedCheckMaterializer) PrepareScheduleInTx(_ context.Context, _ pgx.Tx, _ time.Time, scheduleID, actorUserID string) (func() ([]vettedcommand.Run, error), error) {
	return func() ([]vettedcommand.Run, error) {
		m.calls++
		m.scheduleID, m.actorUserID = scheduleID, actorUserID
		return nil, nil
	}, nil
}

type failingScheduleAuditAppender struct{}

func (failingScheduleAuditAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("injected schedule audit failure")
}

func TestAuditFailureRollsBackScheduleMaterialization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	groupService := newScheduleGroupService(harness)
	service := newScheduleServiceWithLimits(t, harness, groupService, 8)
	created := createPendingSchedule(ctx, t, service, session, endpointID, "audit-materialization-failure")
	seedScheduleEndpointAuthority(ctx, t, harness, endpointID)
	seedScheduleEffectivePolicy(ctx, t, harness, session.UserID, endpointID)
	forceScheduleDue(ctx, t, harness, created.ID)
	failing, err := NewService(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()), groupService, service.limits, failingScheduleAuditAppender{})
	if err != nil {
		t.Fatalf("NewService(failing audit) error = %v", err)
	}
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	worked, err := failing.RunNextDue(dispatchCtx)
	if !errors.Is(err, ErrUnavailable) || worked {
		t.Fatalf("RunNextDue(audit failure) = (%t, %v), want unavailable rollback", worked, err)
	}
	loaded, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil || loaded.State != "pending" || loaded.OperationID != nil || loaded.TerminalAt != nil {
		t.Fatalf("schedule after audit failure = (%#v, %v), want pending", loaded, err)
	}
	assertScheduleOperationEffects(ctx, t, harness, created.ID, 0, 0)
	assertScheduleAuditCount(ctx, t, harness, "operation.schedule.materialized", created.ID, 0)
}

func TestRunNextDueFailsTerminallyWhenCreatorLosesAuthority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	created := createPendingSchedule(ctx, t, service, session, endpointID, "creator-downgraded")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, session.UserID); err != nil {
		t.Fatalf("downgrade schedule creator: %v", err)
	}
	forceScheduleDue(ctx, t, harness, created.ID)
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	worked, err := service.RunNextDue(dispatchCtx)
	if err != nil || !worked {
		t.Fatalf("RunNextDue() = (%t, %v), want terminal work", worked, err)
	}
	assertTerminalSchedule(ctx, t, harness, created.ID, "failed", "creator-authority-unavailable")
	assertScheduleOperationEffects(ctx, t, harness, created.ID, 0, 1)
	assertScheduleAuditCount(ctx, t, harness, "operation.schedule.failed", created.ID, 1)
}

func TestRunNextDueFailsInvalidMaterializationAtomically(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	created := createPendingSchedule(ctx, t, service, session, endpointID, "invalid-current-target")
	seedScheduleEffectivePolicy(ctx, t, harness, session.UserID, endpointID)
	forceScheduleDue(ctx, t, harness, created.ID)
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	worked, err := service.RunNextDue(dispatchCtx)
	if err != nil || !worked {
		t.Fatalf("RunNextDue() = (%t, %v), want terminal work", worked, err)
	}
	assertTerminalSchedule(ctx, t, harness, created.ID, "failed", "materialization-conflict")
	assertScheduleOperationEffects(ctx, t, harness, created.ID, 0, 1)
	assertScheduleAuditCount(ctx, t, harness, "operation.schedule.failed", created.ID, 1)
	var auditEvents, outboxEvents int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events WHERE event_type='operation.created'),
		(SELECT count(*) FROM outbox_events AS outbox
		 JOIN audit_events AS audit ON audit.id=(outbox.payload->>'auditEventId')::uuid
		 WHERE audit.event_type='operation.created')`).Scan(&auditEvents, &outboxEvents); err != nil {
		t.Fatalf("read invalid materialization side effects: %v", err)
	}
	if auditEvents != 0 || outboxEvents != 0 {
		t.Fatalf("invalid materialization side effects audit=%d outbox=%d, want zero", auditEvents, outboxEvents)
	}
}

func TestRunNextDueLeavesTransientFailureRetryable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	created := createPendingSchedule(ctx, t, service, session, endpointID, "transient-authority-read")
	forceScheduleDue(ctx, t, harness, created.ID)
	if _, err := harness.MigrationPool().Exec(ctx, `REVOKE SELECT ON users FROM brewmdm_app`); err != nil {
		t.Fatalf("install transient authority failure: %v", err)
	}
	t.Cleanup(func() {
		_, _ = harness.MigrationPool().Exec(context.Background(), `GRANT SELECT ON users TO brewmdm_app`)
	})
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	worked, err := service.RunNextDue(dispatchCtx)
	if !errors.Is(err, ErrUnavailable) || worked {
		t.Fatalf("RunNextDue() transient result = (%t, %v), want retryable unavailable", worked, err)
	}
	loaded, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil {
		t.Fatalf("load retryable schedule: %v", err)
	}
	if loaded.State != "pending" || loaded.TerminalAt != nil || loaded.TerminalReason != nil || loaded.OperationID != nil {
		t.Fatalf("retryable schedule = %#v, want unchanged pending intent", loaded)
	}
	assertScheduleOperationEffects(ctx, t, harness, created.ID, 0, 0)
}

func TestCreateAndCancelRequireTheCurrentFreshCredential(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	notBefore := time.Now().UTC().Add(time.Hour)
	input := CreateInput{
		Session: session, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:   protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector: TargetSelector{EndpointIDs: []string{endpointID}}, NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "fresh-create",
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, session.ID); err != nil {
		t.Fatalf("unbind create identity: %v", err)
	}
	if _, err := service.Create(ctx, input); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Create(unbound identity) error = %v, want forbidden", err)
	}
	var schedules, receipts, audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM operation_schedules),
		(SELECT count(*) FROM operation_schedule_create_receipts),
		(SELECT count(*) FROM audit_events WHERE event_type='operation.schedule.created')`).Scan(&schedules, &receipts, &audits); err != nil {
		t.Fatalf("read refused create effects: %v", err)
	}
	if schedules != 0 || receipts != 0 || audits != 0 {
		t.Fatalf("refused create effects schedules=%d receipts=%d audits=%d", schedules, receipts, audits)
	}

	fresh := seedScheduleSession(ctx, t, harness, "owner")
	created := createPendingSchedule(ctx, t, service, fresh, endpointID, "fresh-cancel-target")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour', idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, fresh.ID); err != nil {
		t.Fatalf("stale cancel credential: %v", err)
	}
	if _, err := service.Cancel(ctx, fresh, created.ID, "stale-cancel"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Cancel(stale credential) error = %v, want forbidden", err)
	}
	retained, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil || retained.State != "pending" || retained.TerminalAt != nil || retained.TerminalReason != nil {
		t.Fatalf("schedule after refused cancellation = (%#v, %v), want unchanged pending intent", retained, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM operation_schedule_cancel_receipts WHERE schedule_id=$1),
		(SELECT count(*) FROM audit_events WHERE event_type='operation.schedule.cancelled' AND subject_id=$1)`, created.ID).Scan(&receipts, &audits); err != nil {
		t.Fatalf("read refused cancel effects: %v", err)
	}
	if receipts != 0 || audits != 0 {
		t.Fatalf("refused cancel effects receipts=%d audits=%d", receipts, audits)
	}
}

func TestRunNextDueExpiresAtWindowCloseWithoutStartingWork(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	created := createPendingSchedule(ctx, t, service, session, endpointID, "expired-window")
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE operation_schedules
		SET not_before=clock_timestamp()-interval '2 seconds',not_after=clock_timestamp()-interval '1 second'
		WHERE id=$1`, created.ID); err != nil {
		t.Fatalf("close schedule window: %v", err)
	}
	worked, err := service.RunNextDue(ctx)
	if err != nil || !worked {
		t.Fatalf("RunNextDue() = (%t, %v), want expiration work", worked, err)
	}
	assertTerminalSchedule(ctx, t, harness, created.ID, "expired", "window-expired")
	assertScheduleOperationEffects(ctx, t, harness, created.ID, 0, 1)
	assertScheduleAuditCount(ctx, t, harness, "operation.schedule.expired", created.ID, 1)
}

func TestRunNextDueExpiresWhenWindowClosesWhileMaterializationWaitsForQuota(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	created := createPendingSchedule(ctx, t, service, session, endpointID, "expires-while-waiting")
	seedScheduleEndpointAuthority(ctx, t, harness, endpointID)
	seedScheduleEffectivePolicy(ctx, t, harness, session.UserID, endpointID)
	var closesAt time.Time
	if err := harness.MigrationPool().QueryRow(ctx, `UPDATE operation_schedules
		SET not_before=clock_timestamp()-interval '1 second',not_after=clock_timestamp()+interval '2 seconds'
		WHERE id=$1 RETURNING not_after`, created.ID).Scan(&closesAt); err != nil {
		t.Fatalf("open bounded schedule window: %v", err)
	}
	blocker, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin quota blocker: %v", err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('account-in-flight-operations',0))`); err != nil {
		t.Fatalf("hold quota lock: %v", err)
	}
	type runResult struct {
		worked bool
		err    error
	}
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	result := make(chan runResult, 1)
	go func() {
		worked, runErr := service.RunNextDue(dispatchCtx)
		result <- runResult{worked: worked, err: runErr}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting bool
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND locktype='advisory' AND NOT granted)`).Scan(&waiting); err != nil {
			t.Fatalf("observe quota waiter: %v", err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("materialization did not reach the held quota lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if delay := time.Until(closesAt.Add(50 * time.Millisecond)); delay > 0 {
		time.Sleep(delay)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatalf("release quota lock: %v", err)
	}
	completed := <-result
	if completed.err != nil || !completed.worked {
		t.Fatalf("RunNextDue() = (%t, %v), want expiration work", completed.worked, completed.err)
	}
	assertTerminalSchedule(ctx, t, harness, created.ID, "expired", "window-expired")
	assertScheduleOperationEffects(ctx, t, harness, created.ID, 0, 1)
	assertScheduleAuditCount(ctx, t, harness, "operation.schedule.expired", created.ID, 1)
}

func TestCancelIsExactAndPendingOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	created := createPendingSchedule(ctx, t, service, session, endpointID, "cancel-pending")
	cancelled, err := service.Cancel(ctx, session, created.ID, "cancel-receipt")
	if err != nil {
		t.Fatalf("Cancel() error = %v", err)
	}
	if cancelled.State != "cancelled" || cancelled.TerminalReason == nil || *cancelled.TerminalReason != "cancelled" || cancelled.TerminalAt == nil {
		t.Fatalf("cancelled schedule = %#v", cancelled)
	}
	replayed, err := service.Cancel(ctx, session, created.ID, "cancel-receipt")
	if err != nil || !replayed.Replayed || replayed.ID != created.ID {
		t.Fatalf("Cancel() replay = (%#v, %v), want exact replay", replayed, err)
	}
	if _, err := service.Cancel(ctx, session, created.ID, "second-cancel"); !errors.Is(err, ErrConflict) {
		t.Fatalf("Cancel() after terminal state error = %v, want conflict", err)
	}
	var receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operation_schedule_cancel_receipts WHERE schedule_id=$1`, created.ID).Scan(&receipts); err != nil {
		t.Fatalf("read cancellation receipts: %v", err)
	}
	if receipts != 1 {
		t.Fatalf("cancellation receipts = %d, want one", receipts)
	}
	assertScheduleAuditCount(ctx, t, harness, "operation.schedule.cancelled", created.ID, 1)
	forceScheduleDue(ctx, t, harness, created.ID)
	if worked, err := service.RunNextDue(ctx); err != nil || worked {
		t.Fatalf("RunNextDue(cancelled) = (%t, %v), want no work", worked, err)
	}
}

func TestCancelRejectsUnboundedIdempotencyMaterial(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	created := createPendingSchedule(ctx, t, service, session, endpointID, "bounded-cancel")
	for _, key := range []string{strings.Repeat("x", 1025), "invalid\x00key", string([]byte{0xff})} {
		if _, err := service.Cancel(ctx, session, created.ID, key); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Cancel(unbounded key) error = %v, want invalid", err)
		}
	}
	loaded, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil || loaded.State != "pending" {
		t.Fatalf("schedule after invalid cancellation = (%#v, %v), want pending", loaded, err)
	}
}

func TestRunNextDueReusesDurableOperationReceiptExactly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	created := createPendingSchedule(ctx, t, service, session, endpointID, "durable-receipt")
	seedScheduleEndpointAuthority(ctx, t, harness, endpointID)
	seedScheduleEffectivePolicy(ctx, t, harness, session.UserID, endpointID)
	forceScheduleDue(ctx, t, harness, created.ID)

	var preexistingOperationID string
	err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		idempotency := sha256.Sum256([]byte("brewmdm.operation-schedule.materialize/v1\x00" + created.ID))
		fingerprint := sha256.Sum256([]byte("brewmdm.operation-schedule.materialize-request/v1\x00" + created.ID))
		result, err := service.commands.MaterializeAuthorizedInTx(ctx, tx, now, command.MaterializeInput{
			CreatorUserID: session.UserID, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:],
			Operation:         protocol.HomebrewPolicyOperationV1Install,
			Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
			TargetEndpointIDs: []string{endpointID}, ExpiresAt: created.NotAfter,
		})
		if err != nil {
			return err
		}
		preexistingOperationID = result.Request.OperationID
		return nil
	})
	if err != nil {
		t.Fatalf("seed durable operation receipt: %v", err)
	}
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	worked, err := service.RunNextDue(dispatchCtx)
	if err != nil || !worked {
		t.Fatalf("RunNextDue() = (%t, %v), want receipt replay", worked, err)
	}
	loaded, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil {
		t.Fatalf("load receipt-replayed schedule: %v", err)
	}
	if loaded.OperationID == nil || *loaded.OperationID != preexistingOperationID || loaded.State != "materialized" {
		t.Fatalf("receipt-replayed schedule = %#v, want operation %s", loaded, preexistingOperationID)
	}
	assertScheduleOperationEffects(ctx, t, harness, created.ID, 1, 1)
	var operationReceipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operation_create_receipts`).Scan(&operationReceipts); err != nil {
		t.Fatalf("read operation receipts: %v", err)
	}
	if operationReceipts != 1 {
		t.Fatalf("operation receipts = %d, want one", operationReceipts)
	}
}

func TestMaterializedScheduleProvenanceSurvivesOperationRetention(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	created := createPendingSchedule(ctx, t, service, session, endpointID, "retained-provenance")
	seedScheduleEndpointAuthority(ctx, t, harness, endpointID)
	seedScheduleEffectivePolicy(ctx, t, harness, session.UserID, endpointID)
	forceScheduleDue(ctx, t, harness, created.ID)
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	if worked, err := service.RunNextDue(dispatchCtx); err != nil || !worked {
		t.Fatalf("RunNextDue() = (%t, %v)", worked, err)
	}
	materialized, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil || materialized.OperationID == nil {
		t.Fatalf("load materialized schedule = (%#v, %v)", materialized, err)
	}
	operationID := *materialized.OperationID
	tx, err := harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin operation retention: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	for _, statement := range []string{
		`DELETE FROM operation_targets WHERE operation_id=$1`,
		`DELETE FROM operation_create_receipts WHERE operation_id=$1`,
		`DELETE FROM operations WHERE id=$1`,
	} {
		if _, err := tx.Exec(ctx, statement, operationID); err != nil {
			t.Fatalf("delete retained operation: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit operation retention: %v", err)
	}
	retained, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil || retained.OperationID == nil || *retained.OperationID != operationID || retained.State != "materialized" {
		t.Fatalf("retained schedule provenance = (%#v, %v), want operation %s", retained, err, operationID)
	}
}

func createPendingSchedule(ctx context.Context, t *testing.T, service *Service, session auth.Session, endpointID, key string) Schedule {
	t.Helper()
	notBefore := time.Now().UTC().Add(time.Hour)
	created, err := service.Create(ctx, CreateInput{
		Session: session, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:  TargetSelector{EndpointIDs: []string{endpointID}},
		NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: key,
	})
	if err != nil {
		t.Fatalf("Create(%s) error = %v", key, err)
	}
	return created
}

func forceScheduleDue(ctx context.Context, t *testing.T, harness *testdb.Harness, scheduleID string) {
	t.Helper()
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE operation_schedules SET not_before=clock_timestamp()-interval '1 second' WHERE id=$1`, scheduleID); err != nil {
		t.Fatalf("open schedule window: %v", err)
	}
}

func assertTerminalSchedule(ctx context.Context, t *testing.T, harness *testdb.Harness, scheduleID, state, reason string) {
	t.Helper()
	loaded, err := loadScheduleByID(ctx, harness, scheduleID)
	if err != nil {
		t.Fatalf("load terminal schedule: %v", err)
	}
	if loaded.State != state || loaded.TerminalReason == nil || *loaded.TerminalReason != reason || loaded.TerminalAt == nil || loaded.OperationID != nil {
		t.Fatalf("terminal schedule = %#v, want %s/%s without operation", loaded, state, reason)
	}
}

func assertScheduleOperationEffects(ctx context.Context, t *testing.T, harness *testdb.Harness, scheduleID string, operations, receipts int) {
	t.Helper()
	var operationCount, receiptCount int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM operations),
		(SELECT count(*) FROM operation_schedule_materialization_receipts WHERE schedule_id=$1)`, scheduleID).Scan(&operationCount, &receiptCount); err != nil {
		t.Fatalf("read schedule effects: %v", err)
	}
	if operationCount != operations || receiptCount != receipts {
		t.Fatalf("schedule effects operations=%d receipts=%d, want %d/%d", operationCount, receiptCount, operations, receipts)
	}
}

func assertScheduleAuditCount(ctx context.Context, t *testing.T, harness *testdb.Harness, eventType, scheduleID string, want int) {
	t.Helper()
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type=$1 AND subject_id=$2`, eventType, scheduleID).Scan(&count); err != nil {
		t.Fatalf("read %s audit events: %v", eventType, err)
	}
	if count != want {
		t.Fatalf("%s audit events = %d, want %d", eventType, count, want)
	}
}

func TestCreateReplaysFrozenExplicitTargetAfterEndpointChanges(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	notBefore := time.Now().UTC().Add(time.Hour)
	input := CreateInput{
		Session:        session,
		Operation:      protocol.HomebrewPolicyOperationV1Install,
		Target:         protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:       TargetSelector{EndpointIDs: []string{endpointID}},
		NotBefore:      notBefore,
		NotAfter:       notBefore.Add(time.Hour),
		IdempotencyKey: "frozen-explicit-replay",
	}
	created, err := service.Create(ctx, input)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.Operation != string(input.Operation) {
		t.Fatalf("created operation = %q, want protocol operation %q", created.Operation, input.Operation)
	}
	assertScheduleAuditCount(ctx, t, harness, "operation.schedule.created", created.ID, 1)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, endpointID); err != nil {
		t.Fatalf("revoke scheduled endpoint: %v", err)
	}
	replayed, err := service.Create(ctx, input)
	if err != nil {
		t.Fatalf("Create() exact replay after endpoint change error = %v", err)
	}
	if !replayed.Replayed || replayed.ID != created.ID || len(replayed.EndpointIDs) != 1 || replayed.EndpointIDs[0] != endpointID {
		t.Fatalf("replay = %#v, want exact frozen schedule %#v", replayed, created)
	}
	conflict := input
	conflict.NotAfter = conflict.NotAfter.Add(time.Minute)
	if _, err := service.Create(ctx, conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed idempotency replay error = %v, want conflict", err)
	}
	assertScheduleAuditCount(ctx, t, harness, "operation.schedule.created", created.ID, 1)
}

func TestCreateReplaysExactReceiptAfterWindowOpens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	service := newScheduleService(t, harness)
	notBefore := time.Now().UTC().Add(time.Second)
	input := CreateInput{
		Session: owner, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:  TargetSelector{EndpointIDs: []string{endpointID}},
		NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "opened-window-replay",
	}
	created, err := service.Create(ctx, input)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	time.Sleep(time.Until(notBefore) + 100*time.Millisecond)
	replayed, err := service.Create(ctx, input)
	if err != nil || !replayed.Replayed || replayed.ID != created.ID {
		t.Fatalf("Create() replay after window opened = (%#v, %v), want exact receipt", replayed, err)
	}
}

func TestCreateFreezesExactGroupRevision(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	firstEndpoint := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	secondEndpoint := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	groupService := newScheduleGroupService(harness)
	createdGroup, err := groupService.Create(ctx, groups.CreateInput{
		UserID: session.UserID, SessionID: session.ID, Name: "Scheduled Macs",
		EndpointIDs: []string{firstEndpoint}, IdempotencyDigest: scheduleDigest("group-create"), RequestFingerprint: scheduleDigest("group-create-request"),
	})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	notBefore := time.Now().UTC().Add(time.Hour)
	service := newScheduleServiceWithGroups(t, harness, groupService)
	created, err := service.Create(ctx, CreateInput{
		Session: session, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:  TargetSelector{GroupID: createdGroup.Group.ID, GroupRevision: createdGroup.Revision.Revision},
		NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "exact-group-revision",
	})
	if err != nil {
		t.Fatalf("Create(group schedule) error = %v", err)
	}
	if _, err := groupService.Revise(ctx, groups.ReviseInput{
		UserID: session.UserID, SessionID: session.ID, GroupID: createdGroup.Group.ID, Name: "Scheduled Macs",
		EndpointIDs: []string{secondEndpoint}, IdempotencyDigest: scheduleDigest("group-revise"), RequestFingerprint: scheduleDigest("group-revise-request"),
	}); err != nil {
		t.Fatalf("revise group: %v", err)
	}
	if created.Group == nil || created.Group.Revision != 1 || len(created.EndpointIDs) != 1 || created.EndpointIDs[0] != firstEndpoint {
		t.Fatalf("group schedule = %#v, want frozen first revision target %s", created, firstEndpoint)
	}
	replayed, err := service.Create(ctx, CreateInput{
		Session: session, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:  TargetSelector{GroupID: createdGroup.Group.ID, GroupRevision: 1},
		NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "exact-group-revision",
	})
	if err != nil || !replayed.Replayed || replayed.ID != created.ID || len(replayed.EndpointIDs) != 1 || replayed.EndpointIDs[0] != firstEndpoint {
		t.Fatalf("group replay after revision = (%#v, %v), want first frozen revision", replayed, err)
	}
}

func TestCreateRejectsGroupRevisionAboveTargetLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, harness, "owner")
	firstEndpoint := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	secondEndpoint := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	groupService := newScheduleGroupService(harness)
	group, err := groupService.Create(ctx, groups.CreateInput{
		UserID: owner.UserID, SessionID: owner.ID, Name: "Too many targets",
		EndpointIDs: []string{firstEndpoint, secondEndpoint}, IdempotencyDigest: scheduleDigest("large-group"), RequestFingerprint: scheduleDigest("large-group-request"),
	})
	if err != nil {
		t.Fatalf("create large group: %v", err)
	}
	service, err := NewService(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()), groupService, Limits{
		PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: 4096,
		MaximumTargets: 1, MaximumLeadSeconds: 24 * 60 * 60, MaximumWindowSeconds: 8 * 60 * 60,
	}, audit.NewPostgresAppender())
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	notBefore := time.Now().UTC().Add(time.Hour)
	_, err = service.Create(ctx, CreateInput{
		Session: owner, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:  TargetSelector{GroupID: group.Group.ID, GroupRevision: 1},
		NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "large-group-schedule",
	})
	var limitError TargetLimitError
	if !errors.As(err, &limitError) || limitError.Count != 2 || limitError.Maximum != 1 {
		t.Fatalf("Create(over-limit group) error = %#v, want bounded 2/1 limit error", err)
	}
}

func TestCreateRejectsExplicitTargetsAboveLimitWithBoundedCount(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, harness, "owner")
	firstEndpoint := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	secondEndpoint := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	groupService := newScheduleGroupService(harness)
	service, err := NewService(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()), groupService, Limits{
		PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: 4096,
		MaximumTargets: 1, MaximumLeadSeconds: 24 * 60 * 60, MaximumWindowSeconds: 8 * 60 * 60,
	}, audit.NewPostgresAppender())
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	notBefore := time.Now().UTC().Add(time.Hour)
	_, err = service.Create(ctx, CreateInput{
		Session: owner, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:  TargetSelector{EndpointIDs: []string{firstEndpoint, secondEndpoint}},
		NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "large-explicit-schedule",
	})
	var limitError TargetLimitError
	if !errors.As(err, &limitError) || limitError.Count != 2 || limitError.Maximum != 1 {
		t.Fatalf("Create(over-limit explicit targets) error = %#v, want bounded 2/1 limit error", err)
	}
}

func TestStoredGroupProvenanceFollowsViewerAcrossMutations(t *testing.T) {
	ctx := t.Context()
	h := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, h, "owner")
	operator := seedScheduleSession(ctx, t, h, "operator")
	mac := seedScheduleEndpoint(ctx, t, h, owner.UserID)
	seedScheduleEndpointAuthority(ctx, t, h, mac)
	seedScheduleEffectivePolicy(ctx, t, h, owner.UserID, mac)
	s := newScheduleService(t, h)
	source, err := s.groups.Create(ctx, groups.CreateInput{
		UserID: owner.UserID, SessionID: owner.ID, Name: "Original group", EndpointIDs: []string{mac},
		IdempotencyDigest: scheduleDigest("source"), RequestFingerprint: scheduleDigest("source-request"),
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Add(time.Hour)
	input := CreateInput{Session: operator, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:  TargetSelector{GroupID: source.Group.ID, GroupRevision: 1},
		NotBefore: start, NotAfter: start.Add(time.Hour), IdempotencyKey: "source-schedule"}
	created, err := s.Create(ctx, input)
	if err != nil || created.Group == nil || created.Group.GroupID != source.Group.ID {
		t.Fatalf("initial schedule group = %+v, %v", created.Group, err)
	}
	createCampaign := func() (campaign.View, error) {
		return s.campaigns.CreateResolved(ctx, campaign.CreateInput{
			OwnerUserID: operator.UserID, SessionID: operator.ID, Operation: input.Operation, Target: input.Target,
			IdempotencyDigest: scheduleDigest("source-campaign"), RequestFingerprint: scheduleDigest("source-campaign-create"),
			CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
		}, func(context.Context, pgx.Tx) ([]string, *campaign.GroupProvenance, error) {
			return []string{mac}, &campaign.GroupProvenance{GroupID: source.Group.ID, Name: created.Group.Name, Revision: 1, MembershipDigest: created.Group.MembershipDigest}, nil
		})
	}
	rollout, err := createCampaign()
	if err != nil || rollout.Group == nil || rollout.Group.GroupID != source.Group.ID {
		t.Fatalf("initial campaign group = %+v, %v", rollout.Group, err)
	}
	// The same operator can still act on every target, but only via another group.
	other := seedScheduleGroup(ctx, t, h, owner.UserID, "Other group", mac)
	scopeScheduleUser(ctx, t, h, owner.UserID, operator.UserID, other)
	checkSchedule := func(stage string, got Schedule, err error, state string, replay bool) {
		t.Helper()
		if err != nil || got.ID != created.ID || got.State != state || got.Replayed != replay || len(got.EndpointIDs) != 1 || got.EndpointIDs[0] != mac || got.Group != nil {
			t.Errorf("%s schedule = %+v, %v; want visible Mac without source group", stage, got, err)
		}
	}
	checkCampaign := func(stage string, got campaign.View, err error, state string, replay bool) {
		t.Helper()
		if err != nil || got.CampaignID != rollout.CampaignID || got.State != state || got.Replayed != replay || len(got.Targets) != 1 || got.Targets[0].EndpointID != mac || got.Group != nil {
			t.Errorf("%s campaign = %+v, %v; want visible Mac without source group", stage, got, err)
		}
	}
	detail, err := s.Read(ctx, operator, created.ID)
	checkSchedule("read", detail, err, "pending", false)
	view, err := s.campaigns.Read(ctx, operator.UserID, operator.ID, rollout.CampaignID)
	checkCampaign("read", view, err, "active", false)
	detail, err = s.Create(ctx, input)
	checkSchedule("create replay", detail, err, "pending", true)
	view, err = createCampaign()
	checkCampaign("create replay", view, err, "active", true)
	mutation := campaign.MutationInput{OwnerUserID: operator.UserID, SessionID: operator.ID, CampaignID: rollout.CampaignID,
		IdempotencyDigest: scheduleDigest("source-cancel"), RequestFingerprint: scheduleDigest("source-cancel-request")}
	for _, replay := range []bool{false, true} {
		detail, err = s.Cancel(ctx, operator, created.ID, "source-schedule-cancel")
		checkSchedule("cancel", detail, err, "cancelled", replay)
		view, err = s.campaigns.Cancel(ctx, mutation)
		checkCampaign("cancel", view, err, "cancelled", replay)
	}
	if full, err := s.Read(ctx, owner, created.ID); err != nil || full.Group == nil || full.Group.GroupID != source.Group.ID {
		t.Fatalf("stored schedule provenance changed: %+v, %v", full.Group, err)
	}
	if full, err := s.campaigns.Read(ctx, owner.UserID, owner.ID, rollout.CampaignID); err != nil || full.Group == nil || full.Group.GroupID != source.Group.ID {
		t.Fatalf("stored campaign provenance changed: %+v, %v", full.Group, err)
	}
}

func TestScheduleHandoffProjectsCurrentSkippedMembers(t *testing.T) {
	ctx := t.Context()
	h := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, h, "owner")
	reader := seedScheduleSession(ctx, t, h, "operator")
	mac := seedScheduleEndpoint(ctx, t, h, owner.UserID)
	kept := seedScheduleEndpoint(ctx, t, h, owner.UserID)
	moved := seedScheduleEndpoint(ctx, t, h, owner.UserID)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux',homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id IN ($1,$2)`, kept, moved); err != nil {
		t.Fatal(err)
	}
	s := newScheduleService(t, h)
	members := []string{mac, kept, moved}
	group, err := s.groups.Create(ctx, groups.CreateInput{
		UserID: owner.UserID, SessionID: owner.ID, Name: "Mixed devices", EndpointIDs: members,
		IdempotencyDigest: scheduleDigest("mixed-group"), RequestFingerprint: scheduleDigest("mixed-group-create"),
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Add(time.Hour)
	input := CreateInput{Session: owner, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:  TargetSelector{GroupID: group.Group.ID, GroupRevision: 1},
		NotBefore: start, NotAfter: start.Add(time.Hour), IdempotencyKey: "mixed-schedule"}
	created, err := s.Create(ctx, input)
	if err != nil || created.Group == nil || len(created.Group.Skipped) != 2 {
		t.Fatalf("initial group = %+v, %v", created.Group, err)
	}
	seedScheduleEndpointAuthority(ctx, t, h, mac)
	seedScheduleEffectivePolicy(ctx, t, h, owner.UserID, mac)
	forceScheduleDue(ctx, t, h, created.ID)
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	if worked, err := s.RunNextDue(dispatchCtx); err != nil || !worked {
		t.Fatalf("dispatch = (%t, %v)", worked, err)
	}
	rollout, err := s.campaigns.CreateResolved(ctx, campaign.CreateInput{
		OwnerUserID: owner.UserID, SessionID: owner.ID, Operation: input.Operation, Target: input.Target,
		IdempotencyDigest: scheduleDigest("mixed-campaign"), RequestFingerprint: scheduleDigest("mixed-campaign-create"),
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	}, func(context.Context, pgx.Tx) ([]string, *campaign.GroupProvenance, error) {
		return members, &campaign.GroupProvenance{GroupID: group.Group.ID, Name: created.Group.Name, Revision: 1, MembershipDigest: created.Group.MembershipDigest}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.groups.Revise(ctx, groups.ReviseInput{
		UserID: owner.UserID, SessionID: owner.ID, GroupID: group.Group.ID, Name: "Mixed devices", EndpointIDs: []string{mac, kept},
		IdempotencyDigest: scheduleDigest("mixed-revise"), RequestFingerprint: scheduleDigest("mixed-revise-request"),
	}); err != nil {
		t.Fatal(err)
	}
	scopeScheduleUser(ctx, t, h, owner.UserID, reader.UserID, uuid.MustParse(group.Group.ID))
	check := func(source string, skipped []targetplatform.Skipped) {
		t.Helper()
		if len(skipped) != 1 || skipped[0].EndpointID != kept || skipped[0].Reason != targetplatform.SkipReasonPlatform {
			t.Errorf("%s skipped members = %+v, want only the currently visible Linux member", source, skipped)
		}
	}
	page, err := s.List(ctx, ListInput{Session: reader})
	if err != nil || len(page.Items) != 1 || page.Items[0].Group == nil {
		t.Fatalf("list = %+v, %v", page, err)
	}
	check("schedule list", page.Items[0].Group.Skipped)
	detail, err := s.Read(ctx, reader, created.ID)
	if err != nil || detail.Group == nil || detail.OperationID == nil {
		t.Fatalf("schedule = %+v, %v", detail, err)
	}
	check("schedule detail", detail.Group.Skipped)
	op, err := s.commands.Read(ctx, command.ReadInput{OwnerUserID: reader.UserID, SessionID: reader.ID, OperationID: *detail.OperationID, PageItems: 8})
	if err != nil || op.Group == nil {
		t.Fatalf("operation group = %+v, %v", op.Group, err)
	}
	check("operation detail", op.Group.Skipped)
	view, err := s.campaigns.Read(ctx, reader.UserID, reader.ID, rollout.CampaignID)
	if err != nil || view.Group == nil {
		t.Fatalf("campaign group = %+v, %v", view.Group, err)
	}
	check("campaign detail", view.Group.Skipped)
	full, err := s.Read(ctx, owner, created.ID)
	if err != nil || full.Group == nil || len(full.Group.Skipped) != 2 {
		t.Fatalf("fleet-wide historical group = %+v, %v", full.Group, err)
	}
}

func TestRunNextDueCarriesFrozenGroupProvenanceIntoOperation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	groupService := newScheduleGroupService(harness)
	group, err := groupService.Create(ctx, groups.CreateInput{
		UserID: owner.UserID, SessionID: owner.ID, Name: "Materialized group",
		EndpointIDs: []string{endpointID}, IdempotencyDigest: scheduleDigest("materialized-group"), RequestFingerprint: scheduleDigest("materialized-group-request"),
	})
	if err != nil {
		t.Fatalf("create materialized group: %v", err)
	}
	service := newScheduleServiceWithGroups(t, harness, groupService)
	notBefore := time.Now().UTC().Add(time.Hour)
	created, err := service.Create(ctx, CreateInput{
		Session: owner, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:  TargetSelector{GroupID: group.Group.ID, GroupRevision: 1},
		NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour), IdempotencyKey: "materialize-group-schedule",
	})
	if err != nil {
		t.Fatalf("create group schedule: %v", err)
	}
	seedScheduleEndpointAuthority(ctx, t, harness, endpointID)
	seedScheduleEffectivePolicy(ctx, t, harness, owner.UserID, endpointID)
	forceScheduleDue(ctx, t, harness, created.ID)
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	if worked, err := service.RunNextDue(dispatchCtx); err != nil || !worked {
		t.Fatalf("RunNextDue() = (%t, %v)", worked, err)
	}
	materialized, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil || materialized.OperationID == nil {
		t.Fatalf("load materialized group schedule = (%#v, %v)", materialized, err)
	}
	var groupID string
	var revision, membershipCount int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT group_id::text,revision,membership_count
		FROM operation_device_group_provenance WHERE operation_id=$1`, *materialized.OperationID).Scan(&groupID, &revision, &membershipCount); err != nil {
		t.Fatalf("read operation group provenance: %v", err)
	}
	if groupID != group.Group.ID || revision != 1 || membershipCount != 1 {
		t.Fatalf("operation group provenance = %s/%d/%d, want %s/1/1", groupID, revision, membershipCount, group.Group.ID)
	}
}

func TestListReturnsQueryBoundSummaryPages(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	groupService := newScheduleGroupService(harness)
	group, err := groupService.Create(ctx, groups.CreateInput{
		UserID: owner.UserID, SessionID: owner.ID, Name: "Lab Macs",
		EndpointIDs: []string{endpointID}, IdempotencyDigest: scheduleDigest("list-group"), RequestFingerprint: scheduleDigest("list-group-request"),
	})
	if err != nil {
		t.Fatalf("create list group: %v", err)
	}
	service := newScheduleServiceWithLimits(t, harness, groupService, 1)
	base := time.Now().UTC().Add(time.Hour)
	explicit, err := service.Create(ctx, CreateInput{
		Session: owner, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:   protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector: TargetSelector{EndpointIDs: []string{endpointID}}, NotBefore: base, NotAfter: base.Add(time.Hour), IdempotencyKey: "list-explicit",
	})
	if err != nil {
		t.Fatalf("create explicit list schedule: %v", err)
	}
	grouped, err := service.Create(ctx, CreateInput{
		Session: owner, Operation: protocol.HomebrewPolicyOperationV1Upgrade,
		Target:   protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/jq"},
		Selector: TargetSelector{GroupID: group.Group.ID, GroupRevision: 1}, NotBefore: base.Add(time.Hour), NotAfter: base.Add(2 * time.Hour), IdempotencyKey: "list-grouped",
	})
	if err != nil {
		t.Fatalf("create grouped list schedule: %v", err)
	}
	first, err := service.List(ctx, ListInput{Session: owner, Search: "homebrew/core", Sort: ListSortNotBefore, Direction: SortAscending})
	if err != nil || len(first.Items) != 1 || first.Items[0].ID != explicit.ID || first.Items[0].TargetCount != 1 || first.NextCursor == nil {
		t.Fatalf("first List() = (%#v, %v), want explicit summary and cursor", first, err)
	}
	second, err := service.List(ctx, ListInput{Session: owner, Search: "homebrew/core", Sort: ListSortNotBefore, Direction: SortAscending, Cursor: *first.NextCursor})
	if err != nil || len(second.Items) != 1 || second.Items[0].ID != grouped.ID || second.Items[0].Group == nil || second.Items[0].Group.Name != "Lab Macs" {
		t.Fatalf("second List() = (%#v, %v), want grouped summary", second, err)
	}
	groupSearch, err := service.List(ctx, ListInput{Session: owner, Search: "lab", Sort: ListSortCreatedAt, Direction: SortDescending})
	if err != nil || len(groupSearch.Items) != 1 || groupSearch.Items[0].ID != grouped.ID {
		t.Fatalf("group-name List() = (%#v, %v), want grouped schedule", groupSearch, err)
	}
	if _, err := service.List(ctx, ListInput{Session: owner, Search: "changed", Sort: ListSortNotBefore, Direction: SortAscending, Cursor: *first.NextCursor}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("List() query-mismatched cursor error = %v, want invalid", err)
	}
	if _, err := service.Cancel(ctx, owner, explicit.ID, "list-cancel"); err != nil {
		t.Fatalf("cancel listed schedule: %v", err)
	}
	cancelled, err := service.List(ctx, ListInput{Session: owner, State: "cancelled", Sort: ListSortState, Direction: SortAscending})
	if err != nil || len(cancelled.Items) != 1 || cancelled.Items[0].ID != explicit.ID {
		t.Fatalf("cancelled List() = (%#v, %v), want explicit schedule", cancelled, err)
	}
	for _, test := range []struct {
		name      string
		sort      ListSort
		direction SortDirection
		wantFirst string
		wantNext  string
	}{
		{name: "not-before-ascending", sort: ListSortNotBefore, direction: SortAscending, wantFirst: explicit.ID, wantNext: grouped.ID},
		{name: "not-before-descending", sort: ListSortNotBefore, direction: SortDescending, wantFirst: grouped.ID, wantNext: explicit.ID},
		{name: "created-at-ascending", sort: ListSortCreatedAt, direction: SortAscending, wantFirst: explicit.ID, wantNext: grouped.ID},
		{name: "created-at-descending", sort: ListSortCreatedAt, direction: SortDescending, wantFirst: grouped.ID, wantNext: explicit.ID},
		{name: "package-ascending", sort: ListSortPackageIdentity, direction: SortAscending, wantFirst: grouped.ID, wantNext: explicit.ID},
		{name: "package-descending", sort: ListSortPackageIdentity, direction: SortDescending, wantFirst: explicit.ID, wantNext: grouped.ID},
		{name: "state-ascending", sort: ListSortState, direction: SortAscending, wantFirst: explicit.ID, wantNext: grouped.ID},
		{name: "state-descending", sort: ListSortState, direction: SortDescending, wantFirst: grouped.ID, wantNext: explicit.ID},
	} {
		t.Run(test.name, func(t *testing.T) {
			page, err := service.List(ctx, ListInput{Session: owner, Sort: test.sort, Direction: test.direction})
			if err != nil || len(page.Items) != 1 || page.Items[0].ID != test.wantFirst || page.NextCursor == nil {
				t.Fatalf("List(%s,%s) = (%#v, %v), want first %s", test.sort, test.direction, page, err, test.wantFirst)
			}
			next, err := service.List(ctx, ListInput{Session: owner, Sort: test.sort, Direction: test.direction, Cursor: *page.NextCursor})
			if err != nil || len(next.Items) != 1 || next.Items[0].ID != test.wantNext || next.NextCursor != nil {
				t.Fatalf("continued List(%s,%s) = (%#v, %v), want %s", test.sort, test.direction, next, err, test.wantNext)
			}
		})
	}
}

func TestListShrinksToEncodedResponseBudget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	groupService := newScheduleGroupService(harness)
	creator := newScheduleServiceWithLimits(t, harness, groupService, 8)
	first := createPendingSchedule(ctx, t, creator, owner, endpointID, "response-budget-first")
	second := createPendingSchedule(ctx, t, creator, owner, endpointID, "response-budget-second")

	probe := newScheduleServiceWithLimits(t, harness, groupService, 1)
	probePage, err := probe.List(ctx, ListInput{Session: owner})
	if err != nil || len(probePage.Items) != 1 || probePage.NextCursor == nil {
		t.Fatalf("probe List() = (%#v, %v)", probePage, err)
	}
	probeJSON, err := json.Marshal(probePage)
	if err != nil {
		t.Fatalf("encode probe page: %v", err)
	}
	bounded, err := NewService(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()), groupService, Limits{
		PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: uint64(len(probeJSON)),
		MaximumTargets: 8, MaximumLeadSeconds: 24 * 60 * 60, MaximumWindowSeconds: 8 * 60 * 60,
	}, audit.NewPostgresAppender())
	if err != nil {
		t.Fatalf("NewService(bounded response) error = %v", err)
	}
	page, err := bounded.List(ctx, ListInput{Session: owner})
	if err != nil || len(page.Items) != 1 || page.NextCursor == nil {
		t.Fatalf("bounded List() = (%#v, %v), want one retained item and cursor", page, err)
	}
	encoded, err := json.Marshal(page)
	if err != nil || uint64(len(encoded)) > bounded.limits.ResponseBytes {
		t.Fatalf("bounded List() bytes = %d/%d, encode error = %v", len(encoded), bounded.limits.ResponseBytes, err)
	}
	next, err := bounded.List(ctx, ListInput{Session: owner, Cursor: *page.NextCursor})
	if err != nil || len(next.Items) != 1 || next.NextCursor != nil || next.Items[0].ID == page.Items[0].ID {
		t.Fatalf("continued bounded List() = (%#v, %v)", next, err)
	}
	ids := map[string]bool{page.Items[0].ID: true, next.Items[0].ID: true}
	if !ids[first.ID] || !ids[second.ID] {
		t.Fatalf("bounded pages IDs = %#v, want %s and %s", ids, first.ID, second.ID)
	}
}

func TestReadReturnsFrozenTargetsUnderCurrentReadAuthority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, harness, "owner")
	auditor := seedScheduleSession(ctx, t, harness, "auditor")
	endpointID := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	service := newScheduleService(t, harness)
	created := createPendingSchedule(ctx, t, service, owner, endpointID, "auditor-read")
	read, err := service.Read(ctx, auditor, created.ID)
	if err != nil || read.ID != created.ID || len(read.EndpointIDs) != 1 || read.EndpointIDs[0] != endpointID {
		t.Fatalf("Read() as auditor = (%#v, %v), want frozen target", read, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, auditor.UserID); err != nil {
		t.Fatalf("disable auditor: %v", err)
	}
	if _, err := service.Read(ctx, auditor, created.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Read() after authority loss error = %v, want forbidden", err)
	}
}

func TestCreateRejectsNonUTCWindowCoordinates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)

	offset := time.FixedZone("offset", 60*60)
	notBefore := time.Now().In(offset).Add(time.Hour)
	_, err := service.Create(ctx, CreateInput{
		Session:        session,
		Operation:      protocol.HomebrewPolicyOperationV1Install,
		Target:         protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:       TargetSelector{EndpointIDs: []string{endpointID}},
		NotBefore:      notBefore,
		NotAfter:       notBefore.Add(time.Hour),
		IdempotencyKey: "non-utc-window",
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("Create(non-UTC window) error = %v, want invalid", err)
	}
}

func TestCreateEnforcesLeadAndWindowBounds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	service := newScheduleService(t, harness)
	now := time.Now().UTC()
	for _, test := range []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
	}{
		{name: "past", notBefore: now.Add(-time.Minute), notAfter: now.Add(time.Hour)},
		{name: "lead", notBefore: now.Add(24*time.Hour + time.Minute), notAfter: now.Add(24*time.Hour + 2*time.Minute)},
		{name: "window", notBefore: now.Add(time.Hour), notAfter: now.Add(10 * time.Hour)},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := service.Create(ctx, CreateInput{
				Session: session, Operation: protocol.HomebrewPolicyOperationV1Install,
				Target:    protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
				Selector:  TargetSelector{EndpointIDs: []string{endpointID}},
				NotBefore: test.notBefore, NotAfter: test.notAfter, IdempotencyKey: "invalid-" + test.name,
			})
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Create(%s) error = %v, want invalid", test.name, err)
			}
		})
	}
	var schedules int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operation_schedules`).Scan(&schedules); err != nil {
		t.Fatalf("read invalid schedule effects: %v", err)
	}
	if schedules != 0 {
		t.Fatalf("invalid schedule effects = %d, want zero", schedules)
	}
}

func newScheduleService(t *testing.T, harness *testdb.Harness) *Service {
	t.Helper()
	return newScheduleServiceWithGroups(t, harness, newScheduleGroupService(harness))
}

func newScheduleGroupService(harness *testdb.Harness) *groups.Service {
	return groups.NewService(harness.ApplicationPool(), groups.Limits{
		PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: 4096,
		NameUTF8Bytes: 128, DescriptionUTF8Bytes: 1024, MaximumTargets: 8,
	})
}

func newScheduleServiceWithGroups(t *testing.T, harness *testdb.Harness, groupService *groups.Service) *Service {
	t.Helper()
	return newScheduleServiceWithLimits(t, harness, groupService, 8)
}

func newScheduleServiceWithLimits(t *testing.T, harness *testdb.Harness, groupService *groups.Service, pageItems uint64) *Service {
	t.Helper()
	service, err := NewService(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()), groupService, Limits{
		PageItems: pageItems, CursorUTF8Bytes: 1024, ResponseBytes: 4096,
		MaximumTargets: 8, MaximumLeadSeconds: 24 * 60 * 60, MaximumWindowSeconds: 8 * 60 * 60,
	}, audit.NewPostgresAppender())
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return service
}

func seedScheduleSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed %s user: %v", role, err)
	}
	token, csrf := scheduleDigest("token-"+sessionID), scheduleDigest("csrf-"+sessionID)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions
		(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		VALUES ($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, userID, token, csrf); err != nil {
		t.Fatalf("seed %s session: %v", role, err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedScheduleEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness, approverID string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints
		(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix)
		VALUES ($1,$2,'test','active',$3,1,clock_timestamp(),'macos','/opt/homebrew')`, id, id, approverID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	return id
}

func seedScheduleEndpointAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID string) string {
	t.Helper()
	keyID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys
		(id,device_id,generation,public_key,status,created_at)
		VALUES ($1,$2,1,$3,'active',clock_timestamp())`, keyID, endpointID, []byte("schedule-device-key")); err != nil {
		t.Fatalf("seed endpoint key: %v", err)
	}
	return keyID
}

func seedScheduleDeviceSession(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID, keyID string) string {
	t.Helper()
	sessionID, challengeID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at) VALUES($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour')`, challengeID, endpointID, keyID, scheduleDigest("challenge"+sessionID), scheduleDigest("body"+sessionID)); err != nil {
		t.Fatalf("seed device challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, endpointID, keyID, challengeID, scheduleDigest("session"+sessionID)); err != nil {
		t.Fatalf("seed device session: %v", err)
	}
	return sessionID
}

func seedScheduleEffectivePolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, endpointID string) {
	t.Helper()
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_signing_roots
		(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp()
		FROM brewmdm_instance_identity WHERE singleton`, publicKey, scheduleDigest("schedule-root"), make([]byte, 12), make([]byte, 32), make([]byte, 16)); err != nil {
		t.Fatalf("seed signing root: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_baselines
		(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		VALUES ($1,1,$2,clock_timestamp(),1,$3,$4)`, uuid.NewString(), ownerID, []byte("policy"), scheduleDigest("schedule-baseline")); err != nil {
		t.Fatalf("seed policy baseline: %v", err)
	}
	envelope := scheduleDigest("schedule-envelope-" + endpointID)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_effective_bundles
		(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
		VALUES ($1,1,1,1,clock_timestamp(),$2,$3,$4,$5)`, endpointID, scheduleDigest("schedule-effective-"+endpointID), envelope, []byte("transport"), scheduleDigest("schedule-transport-"+endpointID)); err != nil {
		t.Fatalf("seed effective policy: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`); err != nil {
		t.Fatalf("activate policy state: %v", err)
	}
}

func loadScheduleByID(ctx context.Context, harness *testdb.Harness, scheduleID string) (Schedule, error) {
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		return Schedule{}, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	parsed, err := uuid.Parse(scheduleID)
	if err != nil {
		return Schedule{}, err
	}
	return loadSchedule(ctx, tx, parsed)
}

func scheduleDigest(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}

func startScheduleSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatalf("read schema directory: %v", err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
			continue
		}
		content, err := fs.ReadFile(os.DirFS("../../db/schema"), entry.Name())
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", entry.Name(), err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build schedule schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func TestCreateRefusesALinuxTarget(t *testing.T) {
	ctx := context.Background()
	harness := startScheduleSchema(t)
	session := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, session.UserID)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, endpointID); err != nil {
		t.Fatal(err)
	}
	notBefore := time.Now().UTC().Add(time.Hour)
	_, err := newScheduleService(t, harness).Create(ctx, CreateInput{
		Session: session, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:   protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector: TargetSelector{EndpointIDs: []string{endpointID}}, NotBefore: notBefore, NotAfter: notBefore.Add(time.Hour),
		IdempotencyKey: "schedule-linux-target",
	})
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "Linux") {
		t.Fatalf("Create() for a Linux device error = %v, want a conflict naming Linux", err)
	}
}

// These tests observe the process-wide deferral counter and must run serially.
func scheduleDeferralReader(t *testing.T) *sdkmetric.ManualReader {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	prevProvider := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(prevProvider)
		_ = provider.Shutdown(context.Background())
	})
	return reader
}

func scheduleDeferredCounts(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	counts := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "brewmdm.delivery.deferred" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("brewmdm.delivery.deferred data type = %T", m.Data)
			}
			for _, dp := range sum.DataPoints {
				val, present := dp.Attributes.Value(attribute.Key("reason"))
				if !present || dp.Attributes.Len() != 1 {
					t.Fatalf("brewmdm.delivery.deferred attributes = %v, want only reason", dp.Attributes.ToSlice())
				}
				counts[val.AsString()] += dp.Value
			}
		}
	}
	return counts
}

func seedScheduleGroup(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string, name string, endpointIDs ...string) uuid.UUID {
	t.Helper()
	groupID := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `WITH g AS (
		INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp()) RETURNING id
	) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
	SELECT id,1,$2,$4,$3,clock_timestamp() FROM g`, groupID, name, ownerID, scheduleDigest("rev1-"+groupID.String())); err != nil {
		t.Fatalf("seed group %s: %v", name, err)
	}
	for _, ep := range endpointIDs {
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id)
			VALUES($1,1,$2)`, groupID, ep); err != nil {
			t.Fatalf("seed group member %s: %v", ep, err)
		}
	}
	return groupID
}

func scopeScheduleUser(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, userID string, groupIDs ...uuid.UUID) {
	t.Helper()
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, userID, ownerID); err != nil {
		t.Fatalf("scope user: %v", err)
	}
	for _, groupID := range groupIDs {
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, userID, groupID); err != nil {
			t.Fatalf("scope user group: %v", err)
		}
	}
}

func TestRunNextDueKeepsFleetDueAfterDeliveryTimeout(t *testing.T) {
	ctx := t.Context()
	reader := scheduleDeferralReader(t)
	harness := startScheduleSchema(t)
	_, _, created, _ := dueFleetSchedule(ctx, t, harness)
	checks := &dispatchTrace{batchDelay: 250 * time.Millisecond}
	service, _, err := newFleetScheduleService(tracedDispatchPool(ctx, t, harness, checks))
	if err != nil {
		t.Fatal(err)
	}
	// The production delivery deadline can expire even with the window open.
	if worked, err := service.RunNextDue(ctx); err != nil || worked {
		t.Fatalf("delayed dispatch = (%t, %v), want no work", worked, err)
	}
	if counts := scheduleDeferredCounts(t, reader); counts["timeout"] != 1 {
		t.Fatalf("delivery deferrals = %v, want one timeout", counts)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM operation_schedules WHERE id=$1 AND state='pending'
		AND not_before <= clock_timestamp() AND not_after > clock_timestamp()`, created.ID).Scan(nil); err != nil {
		t.Fatalf("schedule must still be due after timeout: %v", err)
	}
	if campaigns, operations, targets := startedByFleet(ctx, t, harness); campaigns != 0 || operations != 0 || targets != 0 {
		t.Fatalf("timeout started %d campaigns, %d operations and %d targets", campaigns, operations, targets)
	}
	// Keep the same delay on the poll which proves materialisation.
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	if worked, err := service.RunNextDue(dispatchCtx); err != nil || !worked {
		t.Fatalf("dispatch after timeout = (%t, %v), want materialisation", worked, err)
	}
	if campaigns, operations, targets := startedByFleet(ctx, t, harness); campaigns != 1 || operations != 3 || targets != fleetTargets {
		t.Fatalf("retry started %d campaigns, %d operations and %d targets", campaigns, operations, targets)
	}
}

// TestRunNextDueDefersOnGroupLockAndRefusesAfterMove implements the primary
// acceptance proof for step 06: hold the protected group lock while a due
// schedule tries to release, verify one bounded jittered retry and a single
// counted pending deferral with no delivery, then release the lock after
// moving the device out of scope and verify the next check-in closes the
// schedule permanently (never restarting when access is restored), plus a
// successful later check-in when access remains intact and expiry handling.
func TestRunNextDueDefersOnGroupLockAndRefusesAfterMove(t *testing.T) {
	ctx := t.Context()
	reader := scheduleDeferralReader(t)

	harness := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, harness, "owner")
	operator := seedScheduleSession(ctx, t, harness, "operator")
	ep1 := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	ep2 := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	seedScheduleEndpointAuthority(ctx, t, harness, ep1)
	seedScheduleEndpointAuthority(ctx, t, harness, ep2)
	seedScheduleEffectivePolicy(ctx, t, harness, owner.UserID, ep1)

	groupA := seedScheduleGroup(ctx, t, harness, owner.UserID, "Team Alpha", ep1)
	scopeScheduleUser(ctx, t, harness, owner.UserID, operator.UserID, groupA)

	service := newScheduleService(t, harness)
	notBefore := time.Now().UTC().Add(time.Hour)
	created, err := service.Create(ctx, CreateInput{
		Session: operator, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:         protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:       TargetSelector{GroupID: groupA.String(), GroupRevision: 1},
		NotBefore:      notBefore,
		NotAfter:       notBefore.Add(time.Hour),
		IdempotencyKey: "deferred-due-schedule-1",
	})
	if err != nil {
		t.Fatalf("Create scoped schedule: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE operation_schedules SET not_before=clock_timestamp()-interval '1 second' WHERE id=$1`, created.ID); err != nil {
		t.Fatalf("make schedule due: %v", err)
	}

	// AC2: Adding ep2 to Group A later must never expand the one-off schedule.
	if _, err := harness.MigrationPool().Exec(ctx, `WITH rev AS (
		INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		VALUES($1,2,1,'Team Alpha',$2,$3,clock_timestamp()) RETURNING group_id
	) UPDATE device_groups SET current_revision=2 FROM rev WHERE id=rev.group_id`, groupA, scheduleDigest("rev2"), owner.UserID); err != nil {
		t.Fatalf("publish rev 2: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,2,$2)`, groupA, ep2); err != nil {
		t.Fatalf("add ep2 to groupA: %v", err)
	}

	// AC4 & AC5: Hold LockGroupWriter while RunNextDue tries to release.
	writerTx, err := harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writerTx.Rollback(context.Background()) }()
	if err := secrettarget.LockGroupWriter(ctx, writerTx); err != nil {
		t.Fatalf("LockGroupWriter: %v", err)
	}

	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	start := time.Now()
	worked, err := service.RunNextDue(dispatchCtx)
	elapsed := time.Since(start)
	if err != nil || worked {
		t.Fatalf("RunNextDue under group lock = (%t, %v), want (false, nil)", worked, err)
	}
	if elapsed < 10*time.Millisecond {
		t.Fatalf("RunNextDue elapsed %v, want >= 10ms bounded jitter retry", elapsed)
	}
	counts := scheduleDeferredCounts(t, reader)
	if counts["busy"] != 1 {
		t.Fatalf("brewmdm.delivery.deferred busy = %d, want 1", counts["busy"])
	}
	pending, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil || pending.State != "pending" || pending.OperationID != nil {
		t.Fatalf("schedule after deferral = %#v (err=%v), want still pending", pending, err)
	}

	// Move ep1 out of Group A while holding the writer lease, then commit.
	if _, err := writerTx.Exec(ctx, `WITH rev AS (
		INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		VALUES($1,3,2,'Team Alpha',$2,$3,clock_timestamp()) RETURNING group_id
	) UPDATE device_groups SET current_revision=3 FROM rev WHERE id=rev.group_id`, groupA, scheduleDigest("rev3"), owner.UserID); err != nil {
		t.Fatalf("publish rev 3: %v", err)
	}
	if _, err := writerTx.Exec(ctx, `UPDATE device_group_membership_spans SET removed_revision=3 WHERE group_id=$1 AND endpoint_id=$2`, groupA, ep1); err != nil {
		t.Fatalf("remove ep1: %v", err)
	}
	if err := writerTx.Commit(ctx); err != nil {
		t.Fatalf("commit group move: %v", err)
	}

	// Next check-in refuses the former requester and closes permanently.
	worked, err = service.RunNextDue(dispatchCtx)
	if err != nil || !worked {
		t.Fatalf("RunNextDue after move = (%t, %v), want (true, nil)", worked, err)
	}
	closed, err := loadScheduleByID(ctx, harness, created.ID)
	if err != nil || closed.State != "failed" || closed.TerminalReason == nil || *closed.TerminalReason != "creator-authority-unavailable" {
		t.Fatalf("schedule after move = %#v (err=%v), want failed/creator-authority-unavailable", closed, err)
	}
	var auditReason string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT data->>'reason' FROM audit_events WHERE event_type='access.delivery.decision' AND subject_id=$1`, created.ID).Scan(&auditReason); err != nil || auditReason != "scope-ended" {
		t.Fatalf("delivery audit reason = %q (%v), want scope-ended", auditReason, err)
	}

	// AC3: Restoring access later must never restart the closed schedule.
	if _, err := harness.MigrationPool().Exec(ctx, `WITH rev AS (
		INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		VALUES($1,4,3,'Team Alpha',$2,$3,clock_timestamp()) RETURNING group_id
	) UPDATE device_groups SET current_revision=4 FROM rev WHERE id=rev.group_id`, groupA, scheduleDigest("rev4"), owner.UserID); err != nil {
		t.Fatalf("publish rev 4: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,4,$2)`, groupA, ep1); err != nil {
		t.Fatalf("re-add ep1: %v", err)
	}
	if worked, err := service.RunNextDue(dispatchCtx); err != nil || worked {
		t.Fatalf("RunNextDue after restore = (%t, %v), want (false, nil)", worked, err)
	}

	// AC5: Verify a successful later check-in after deferral when access remains.
	second, err := service.Create(ctx, CreateInput{
		Session: operator, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:         protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/jq"},
		Selector:       TargetSelector{EndpointIDs: []string{ep1}},
		NotBefore:      notBefore,
		NotAfter:       notBefore.Add(time.Hour),
		IdempotencyKey: "deferred-due-schedule-2",
	})
	if err != nil {
		t.Fatalf("Create second schedule: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE operation_schedules SET not_before=clock_timestamp()-interval '1 second' WHERE id=$1`, second.ID); err != nil {
		t.Fatal(err)
	}
	holdTx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holdTx.Rollback(context.Background()) }()
	if err := secrettarget.LockGroupWriter(ctx, holdTx); err != nil {
		t.Fatal(err)
	}
	if worked, err := service.RunNextDue(dispatchCtx); err != nil || worked {
		t.Fatalf("second RunNextDue under lock = (%t, %v), want deferred", worked, err)
	}
	_ = holdTx.Rollback(ctx)
	if worked, err := service.RunNextDue(dispatchCtx); err != nil || !worked {
		t.Fatalf("second RunNextDue after unlock = (%t, %v), want materialized", worked, err)
	}
	mat, err := loadScheduleByID(ctx, harness, second.ID)
	if err != nil || mat.State != "materialized" || mat.OperationID == nil {
		t.Fatalf("second schedule after unlock = %#v (%v), want materialized", mat, err)
	}
	// Verify one-off schedule only materialized its single frozen target (never ep2).
	var targetCount int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operation_targets WHERE operation_id=$1`, *mat.OperationID).Scan(&targetCount); err != nil || targetCount != 1 {
		t.Fatalf("materialized target count = %d (%v), want 1", targetCount, err)
	}
}

// TestScheduleScopedReadListAndCancelEnforceStoredTargets verifies AC1 for
// stored operation schedules: reads show only permitted targets and hide
// invisible schedules as 404, while cancellation requires every affected device.
func TestScheduleScopedReadListAndCancelEnforceStoredTargets(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, harness, "owner")
	opA := seedScheduleSession(ctx, t, harness, "operator")
	opAB := seedScheduleSession(ctx, t, harness, "operator")
	opC := seedScheduleSession(ctx, t, harness, "operator")

	ep1 := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	ep2 := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	ep3 := seedScheduleEndpoint(ctx, t, harness, owner.UserID)

	groupA := seedScheduleGroup(ctx, t, harness, owner.UserID, "Group A", ep1)
	groupB := seedScheduleGroup(ctx, t, harness, owner.UserID, "Group B", ep2)
	groupC := seedScheduleGroup(ctx, t, harness, owner.UserID, "Group C", ep3)

	scopeScheduleUser(ctx, t, harness, owner.UserID, opA.UserID, groupA)
	scopeScheduleUser(ctx, t, harness, owner.UserID, opAB.UserID, groupA, groupB)
	scopeScheduleUser(ctx, t, harness, owner.UserID, opC.UserID, groupC)

	service := newScheduleService(t, harness)
	notBefore := time.Now().UTC().Add(time.Hour)
	mixed, err := service.Create(ctx, CreateInput{
		Session: owner, Operation: protocol.HomebrewPolicyOperationV1Install,
		Target:         protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"},
		Selector:       TargetSelector{EndpointIDs: []string{ep1, ep2}},
		NotBefore:      notBefore,
		NotAfter:       notBefore.Add(time.Hour),
		IdempotencyKey: "scoped-mixed-schedule",
	})
	if err != nil {
		t.Fatalf("Create mixed schedule: %v", err)
	}

	// opA sees only ep1 in Read and TargetCount==1 in List.
	readA, err := service.Read(ctx, opA, mixed.ID)
	if err != nil {
		t.Fatalf("opA Read: %v", err)
	}
	if len(readA.EndpointIDs) != 1 || readA.EndpointIDs[0] != ep1 {
		t.Fatalf("opA Read endpoints = %v, want [%s]", readA.EndpointIDs, ep1)
	}
	listA, err := service.List(ctx, ListInput{Session: opA})
	if err != nil || len(listA.Items) != 1 || listA.Items[0].TargetCount != 1 {
		t.Fatalf("opA List = %#v (%v), want 1 item with targetCount=1", listA, err)
	}

	// opC sees nothing in List and gets ErrNotFound on Read and Cancel.
	listC, err := service.List(ctx, ListInput{Session: opC})
	if err != nil || len(listC.Items) != 0 {
		t.Fatalf("opC List = %#v (%v), want empty", listC, err)
	}
	if _, err := service.Read(ctx, opC, mixed.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opC Read err = %v, want ErrNotFound", err)
	}
	if _, err := service.Cancel(ctx, opC, mixed.ID, "cancel-by-c"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opC Cancel err = %v, want ErrNotFound", err)
	}

	// opA cannot cancel the parent schedule because ep2 is outside opA's scope.
	if _, err := service.Cancel(ctx, opA, mixed.ID, "cancel-by-a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("opA Cancel err = %v, want ErrForbidden", err)
	}

	// opAB covers both ep1 and ep2 and cancels cleanly.
	cancelled, err := service.Cancel(ctx, opAB, mixed.ID, "cancel-by-ab")
	if err != nil || cancelled.State != "cancelled" {
		t.Fatalf("opAB Cancel = (%#v, %v), want cancelled", cancelled, err)
	}
}
