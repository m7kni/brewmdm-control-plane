package command

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/policykeytest"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// After a lost key is replaced, a Mac that still holds it has no policy for the
// next revision. New work must leave out that Mac alone and say why.
func TestNewWorkLeavesOutOnlyTheMacsOnALostKey(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, pool := context.Background(), harness.ApplicationPool()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	session := auth.Session{UserID: ownerID, ID: sessionID, Scope: auth.GeneralSession}
	lost := seedOperationEndpoint(ctx, t, harness, ownerID).endpointID
	served := seedOperationEndpoint(ctx, t, harness, ownerID).endpointID
	seedOperationEffectivePolicy(ctx, t, harness, lost, 1)
	policykeytest.Replace(ctx, t, pool)
	if _, err := pool.Exec(ctx, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
			VALUES($1,2,$2,clock_timestamp(),2,$3,$4);
		INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
			VALUES($5,2,2,2,clock_timestamp(),$6,$7,$8,$9);
		UPDATE policy_state SET current_baseline_revision=2 WHERE singleton`, pgx.QueryExecModeSimpleProtocol,
		uuid.New(), ownerID, []byte("policy"), digestBytes("baseline-2"), served, digestBytes("effective"+served), digestBytes("envelope"+served), []byte("transport"), digestBytes("transport"+served)); err != nil {
		t.Fatal(err)
	}
	service := NewStore(pool)
	both := []string{lost, served}

	// The old key still signs, so its Mac only waits for its policy.
	if _, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, both, "waiting")); !errors.Is(err, ErrConflict) || errors.Is(err, policy.ErrPolicyKeyLost) {
		t.Fatalf("a Mac that waits for policy = %v, want a plain conflict", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policy_key_changes(from_epoch,to_epoch,document,changed_at) VALUES(1,2,NULL,clock_timestamp())`); err != nil {
		t.Fatal(err)
	}

	want := []policy.LeftOutMac{{EndpointID: lost, Reason: "policy-key-lost"}}
	created, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, both, "lost"))
	if err != nil || len(created.Targets) != 1 || created.Targets[0].TargetBinding.EndpointID != served || !slices.Equal(created.LeftOut, want) {
		t.Fatalf("operation targets %+v, left out %+v, %v", created.Targets, created.LeftOut, err)
	}
	invocation, err := service.CreateCommand(ctx, session, CommandDoctor, nil, both)
	if err != nil || !slices.Equal(invocation.TargetEndpointIDs, []string{served}) || !slices.Equal(invocation.LeftOut, want) {
		t.Fatalf("command = %+v, %v", invocation, err)
	}
	var scheduled CommandInvocation
	if err := storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		scheduled, err = service.CreateScheduledReadOnlyCommandInTx(ctx, tx, now, ownerID, CommandDoctor, nil, both)
		return err
	}); err != nil || !slices.Equal(scheduled.TargetEndpointIDs, []string{served}) || !slices.Equal(scheduled.LeftOut, want) {
		t.Fatalf("scheduled command = %+v, %v", scheduled, err)
	}

	// A Linux device is judged first, so each device is named for its own reason.
	linux := seedOperationEndpoint(ctx, t, harness, ownerID).endpointID
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux',homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, linux); err != nil {
		t.Fatal(err)
	}
	mixed, err := service.CreateGroupCommand(ctx, session, CommandDoctor, nil, []string{linux, lost, served})
	if err != nil || !slices.Equal(mixed.TargetEndpointIDs, []string{served}) || !slices.Equal(mixed.LeftOut, want) ||
		!slices.Equal(mixed.SkippedTargets, []targetplatform.Skipped{{EndpointID: linux, Reason: targetplatform.SkipReasonPlatform}}) {
		t.Fatalf("command for a mixed group = %+v, %v", mixed, err)
	}
	if _, err := service.CreateGroupCommand(ctx, session, CommandDoctor, nil, []string{linux, lost}); !errors.Is(err, policy.ErrPolicyKeyLost) || errors.Is(err, targetplatform.ErrLinux) {
		t.Fatalf("command for a group with a Linux device and a lost key = %v, want the lost key", err)
	}
	if _, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{linux, lost}, "linux named")); !errors.Is(err, targetplatform.ErrLinux) || errors.Is(err, policy.ErrPolicyKeyLost) {
		t.Fatalf("operation that names a Linux device = %v, want the Linux refusal", err)
	}

	if _, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{lost}, "all lost")); !errors.Is(err, policy.ErrPolicyKeyLost) || !errors.Is(err, ErrConflict) {
		t.Fatalf("operation with no Mac left = %v", err)
	}
	if _, err := service.CreateCommand(ctx, session, CommandDoctor, nil, []string{lost}); !errors.Is(err, policy.ErrPolicyKeyLost) {
		t.Fatalf("command with no Mac left = %v", err)
	}
}

// The change from the first key was signed and only the next one was not. The
// Macs on both keys are cut off, and neither may stop the work for the rest.
func TestNewWorkLeavesOutTheMacsOnEveryKeyBeforeALostOne(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, pool := context.Background(), harness.ApplicationPool()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	first := seedOperationEndpoint(ctx, t, harness, ownerID).endpointID
	second := seedOperationEndpoint(ctx, t, harness, ownerID).endpointID
	served := seedOperationEndpoint(ctx, t, harness, ownerID).endpointID
	bundle := func(mac string, baseline, epoch int64) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
			VALUES($1,$2,$2,$3,clock_timestamp(),$4,$5,$6,$7)`, mac, baseline, epoch, digestBytes("effective"+mac), digestBytes("envelope"+mac), []byte("transport"), digestBytes("transport"+mac)); err != nil {
			t.Fatal(err)
		}
	}
	changed := func(from int64, document []byte) {
		t.Helper()
		policykeytest.Replace(ctx, t, pool)
		if _, err := pool.Exec(ctx, `INSERT INTO policy_key_changes(from_epoch,to_epoch,document,changed_at) VALUES($1::bigint,$1::bigint+1,$2,clock_timestamp())`, from, document); err != nil {
			t.Fatal(err)
		}
	}
	seedOperationEffectivePolicy(ctx, t, harness, first, 1)
	changed(1, []byte("signed"))
	bundle(second, 1, 2)
	service := NewStore(pool)
	earlier := operationCreateInput(ownerID, sessionID, []string{second}, "before the loss")
	before, err := service.Create(ctx, earlier)
	if err != nil {
		t.Fatal(err)
	}
	changed(2, nil)
	if _, err := pool.Exec(ctx, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		VALUES($1,2,$2,clock_timestamp(),3,$3,$4)`, uuid.New(), ownerID, []byte("policy"), digestBytes("baseline-2")); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE policy_state SET current_baseline_revision=2 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	bundle(served, 2, 3)

	created, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{first, second, served}, "after the loss"))
	leftOut := map[string]string{}
	for _, mac := range created.LeftOut {
		leftOut[mac.EndpointID] = mac.Reason
	}
	if err != nil || len(created.Targets) != 1 || created.Targets[0].TargetBinding.EndpointID != served ||
		!maps.Equal(leftOut, map[string]string{first: "policy-key-lost", second: "policy-key-lost"}) {
		t.Errorf("operation targets %+v, left out %v, %v; want the Macs on both old keys left out", created.Targets, leftOut, err)
	}
	// A repeat of a request answers as it did, whatever has happened to its Macs.
	if again, err := service.Create(ctx, earlier); err != nil || !again.Replayed || again.Request.OperationID != before.Request.OperationID {
		t.Errorf("repeat of an earlier request = %+v, %v, want the same operation", again.Request, err)
	}
}
