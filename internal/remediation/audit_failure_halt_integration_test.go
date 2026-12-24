package remediation

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

type acceptingAuditDispatcher struct{ calls int }

func (dispatcher *acceptingAuditDispatcher) Dispatch(context.Context, outbox.Delivery) error {
	dispatcher.calls++
	return nil
}

func TestAutomaticOperationTerminalFailurePersistsOneFailureHalt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, device := seedRemediationFinding(ctx, t, harness)
	request := UpgradeRequest{Ring: RingCanary, DeviceID: device, AdvisoryID: "synthetic", FindingID: "terminal-failure", PackageIdentity: "homebrew/core/curl"}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	operationID, err := (&databaseUpgradeMaterializer{}).MaterializeAutomaticUpgrade(ctx, tx, actor, request, time.Now().UTC())
	if err == nil {
		_, err = tx.Exec(ctx, `INSERT INTO remediation_automatic_actions(operation_id,ring,device_id,advisory_id,finding_id,package_identity,operation_kind) VALUES($1,'canary',$2,$3,$4,$5,'upgrade')`, operationID, device, request.AdvisoryID, request.FindingID, request.PackageIdentity)
	}
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	auditID, deliveryID := uuid.New(), uuid.New()
	if _, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,'operation.target.terminal',$2,clock_timestamp(),jsonb_build_object('operationId',$3::text,'targetState','failed','terminalDisposition','policy-changed'))`, auditID, device, operationID); err != nil {
		t.Fatal(err)
	}
	delegate := &acceptingAuditDispatcher{}
	dispatcher, err := NewAuditFailureHaltDispatcher(harness.ApplicationPool(), delegate)
	if err != nil {
		t.Fatal(err)
	}
	delivery := outbox.Delivery{ID: deliveryID.String(), Topic: outbox.TopicAuditEventRecorded, AuditEventID: auditID.String()}
	for range 2 {
		if err = dispatcher.Dispatch(ctx, delivery); err != nil {
			t.Fatal(err)
		}
	}
	var halted bool
	var audits int
	if err = harness.ApplicationPool().QueryRow(ctx, `SELECT failure_halted,(SELECT count(*) FROM remediation_configuration_audit WHERE action='automatic-failure-halt' AND subject=$1) FROM remediation_global_settings WHERE singleton`, auditID.String()).Scan(&halted, &audits); err != nil {
		t.Fatal(err)
	}
	if !halted || audits != 1 || delegate.calls != 2 {
		t.Fatalf("halted=%t audits=%d delegateCalls=%d", halted, audits, delegate.calls)
	}
}

var _ outbox.Dispatcher = (*acceptingAuditDispatcher)(nil)
