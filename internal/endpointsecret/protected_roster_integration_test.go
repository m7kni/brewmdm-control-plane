package endpointsecret

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestPublishedGroupEligibilityControlsSecretAdmission(t *testing.T) {
	t.Parallel()
	h, service, session, endpoint, _ := endpointSecretFixture(t)
	ctx := context.Background()
	group := uuid.New()
	if err := seedSecretTargetRoster(ctx, h, group, endpoint, session.UserID); err != nil {
		t.Fatal(err)
	}
	input := SetInput{DisplayName: "Ineligible group", EnvironmentVariableName: "GROUP_TEST", Value: "fixture-value", Targets: Target{GroupIDs: []string{group.String()}}}
	// Admission must acquire an exclusive writer lease, even when the
	// revision is already published. Hold only a shared lease here.
	ineligible := beginSecretRosterWrite(ctx, t, h, group)
	if err := ineligible.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	lease, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Rollback(ctx) }()
	if _, err := lease.Exec(ctx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR SHARE`); err != nil {
		t.Fatal(err)
	}
	if err := runWhileLeaseHeld(t, h, lease, func(ctx context.Context) error {
		_, err := service.Set(ctx, session, input)
		return err
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Set with an ineligible roster = %v, want refusal", err)
	}
	var exists bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM endpoint_secrets WHERE environment_variable_name=$1)`, input.EnvironmentVariableName).Scan(&exists); err != nil || exists {
		t.Fatalf("refused secret exists = %t, %v", exists, err)
	}
}

func TestPublishedGroupEligibilityControlsNewSecretDelivery(t *testing.T) {
	t.Parallel()
	h, service, session, endpoint, key := endpointSecretFixture(t)
	ctx := context.Background()
	group := uuid.New()
	if err := seedSecretTargetRoster(ctx, h, group, endpoint, session.UserID); err != nil {
		t.Fatal(err)
	}
	groupSecret, err := service.Set(ctx, session, SetInput{DisplayName: "Group selection", EnvironmentVariableName: "GROUP_TEST", Value: "fixture-group-value", Targets: Target{GroupIDs: []string{group.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	directSecret, err := service.Set(ctx, session, SetInput{DisplayName: "Direct selection", EnvironmentVariableName: "DIRECT_TEST", Value: "fixture-direct-value", Targets: Target{EndpointIDs: []string{endpoint.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	first := seedSecretOperation(t, h, endpoint, key, uuid.NewString(), uuid.NewString(), 0x41)
	reader, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Rollback(ctx) }()
	if _, err := reader.Exec(ctx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR SHARE`); err != nil {
		t.Fatal(err)
	}
	readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	delivery, err := service.Deliver(readCtx, endpoint.String(), first)
	cancel()
	if err != nil || delivery == nil || len(delivery.Bindings) != 2 || delivery.Bindings[0].SecretID != directSecret.ID || delivery.Bindings[1].SecretID != groupSecret.ID {
		t.Fatalf("eligible roster and direct target should both deliver with another reader: %v", err)
	}
	if err := reader.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	second := seedSecretOperation(t, h, endpoint, key, uuid.NewString(), uuid.NewString(), 0x42)
	writer := beginSecretRosterWrite(ctx, t, h, group)
	defer func() { _ = writer.Rollback(ctx) }()
	err = runWhileLeaseHeld(t, h, writer, func(ctx context.Context) error {
		var err error
		delivery, err = service.Deliver(ctx, endpoint.String(), second)
		return err
	})
	if err != nil || delivery == nil || len(delivery.Bindings) != 1 || delivery.Bindings[0].SecretID != directSecret.ID {
		t.Fatalf("only the direct target should deliver after the new roster: %v", err)
	}
}

func seedSecretTargetRoster(ctx context.Context, h *testdb.Harness, group, endpoint uuid.UUID, owner string) error {
	return store.WithTx(ctx, h.MigrationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups (id,name,current_revision,created_by_user_id,created_at,updated_at)
			VALUES ($1,'Fixture group',1,$2,statement_timestamp(),statement_timestamp())`, group, owner); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions (group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
			VALUES ($1,1,'Fixture group',decode(repeat('44',32),'hex'),$2,statement_timestamp())`, group, owner); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans (group_id,added_revision,endpoint_id) VALUES ($1,1,$2)`, group, endpoint)
		return err
	})
}

// Stage a second revision with exactly the same roster. The saved rule is
// irrelevant to the decision; admission and delivery must read the revision.
func beginSecretRosterWrite(ctx context.Context, t *testing.T, h *testdb.Harness, group uuid.UUID) pgx.Tx {
	t.Helper()
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if _, err := tx.Exec(ctx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions (group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,protected_target_eligible,previous_revision)
		SELECT group_id,2,name_snapshot,membership_digest,created_by_user_id,statement_timestamp(),false,1 FROM device_group_revisions WHERE group_id=$1 AND revision=1`, group); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=2,updated_at=statement_timestamp() WHERE id=$1`, group); err != nil {
		t.Fatal(err)
	}
	return tx
}

func runWhileLeaseHeld(t *testing.T, h *testdb.Harness, lease pgx.Tx, run func(context.Context) error) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var pid int32
	if err := lease.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	var result error
	done := make(chan struct{})
	go func() {
		defer close(done)
		result = run(ctx)
	}()
	defer func() { cancel(); <-done }()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-done:
			t.Fatalf("selector did not wait for the conflicting roster lease: %v", result)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if err := lease.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	<-done
	return result
}
