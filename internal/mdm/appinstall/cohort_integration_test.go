package appinstall_test

import (
	"errors"
	"github.com/google/uuid"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"testing"
)

func TestCohortApplicationTxRollsBackAllEarlierEffects(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	before := agentEffects(t, f)
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	scope, err := mdm.LockTargetMutationScope(f.ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{uuid.MustParse(f.input.EnrolmentID)}})
	if err != nil {
		t.Fatal(err)
	}
	created, err := f.service.CreateTx(f.ctx, tx, scope, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err = tx.QueryRow(f.ctx, `SELECT count(*) FROM mdm_enterprise_application_deliveries WHERE id=$1`, created.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("provisional delivery=%d err=%v", count, err)
	}
	if got := agentEffects(t, f); got != before {
		t.Fatalf("uncommitted effects visible: %v before=%v", got, before)
	}
	invalid := f.input
	invalid.BundleIdentifier = ""
	if _, err = f.service.CreateTx(f.ctx, tx, scope, f.session, invalid); err == nil {
		t.Fatal("last workload validation accepted invalid package")
	}
	if err = tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := agentEffects(t, f); got != before {
		t.Fatalf("failed publication leaked effects: %v before=%v", got, before)
	}
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_commands WHERE command_uuid=$1`, created.CommandUUID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rolled-back command=%d err=%v", count, err)
	}
	// Scope ownership is mandatory; the application adapter never opens a
	// separately committed transaction when it is used by a cohort publisher.
	if _, err = f.service.CreateTx(f.ctx, nil, nil, f.session, f.input); !errors.Is(err, appinstall.ErrInvalidDelivery) {
		t.Fatalf("missing publication scope=%v", err)
	}
}
