package schedule

import (
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/command/commandtest"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestLinuxFormulaScheduleCannotUseDirectAuthority(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startScheduleSchema(t)
	actor := seedScheduleSession(ctx, t, h, "owner")
	id := seedScheduleEndpoint(ctx, t, h, actor.UserID)
	key := seedScheduleEndpointAuthority(ctx, t, h, id)
	session := seedScheduleDeviceSession(ctx, t, h, id, key)
	seedScheduleEffectivePolicy(ctx, t, h, actor.UserID, id)
	service := newScheduleService(t, h)
	// Model a saved selection that predates the Linux check. A due job
	// must independently enforce the same restriction as schedule creation.
	pending := createPendingSchedule(ctx, t, service, actor, id, "saved")
	commandtest.LinuxExecutor(t, h, id, session, "homebrew/core/tree")
	start := time.Now().UTC().Add(time.Hour)
	target := protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/tree"}
	_, err := service.Create(ctx, CreateInput{Session: actor, Operation: protocol.HomebrewPolicyOperationV1Install, Target: target, Selector: TargetSelector{EndpointIDs: []string{id}}, NotBefore: start, NotAfter: start.Add(time.Hour), IdempotencyKey: "automatic"})
	if !errors.Is(err, ErrConflict) || !errors.Is(err, targetplatform.ErrLinux) {
		t.Errorf("schedule creation = %v, want Linux conflict", err)
	}
	forceScheduleDue(ctx, t, h, pending.ID)
	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	if ok, err := service.RunNextDue(dispatchCtx); err != nil || !ok {
		t.Fatalf("due schedule = %t, %v", ok, err)
	}
	assertTerminalSchedule(ctx, t, h, pending.ID, "failed", "materialization-conflict")
	assertScheduleOperationEffects(ctx, t, h, pending.ID, 0, 1)
	if _, err := command.NewStore(h.ApplicationPool()).Create(ctx, command.CreateInput{OwnerUserID: actor.UserID, SessionID: actor.ID,
		Operation: protocol.HomebrewPolicyOperationV1Install, Target: target, TargetEndpointIDs: []string{id}, IdempotencyDigest: scheduleDigest("direct"), RequestFingerprint: scheduleDigest("request")}); err != nil {
		t.Fatalf("direct operation on same target: %v", err)
	}
}
