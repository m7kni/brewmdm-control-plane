package schema_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestDeliveryRequesterUpgrade(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "319")
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, before)
	const oldWriter = `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 VALUES(gen_random_uuid(),gen_random_uuid()::text,'DeviceInformation','example',now()+interval '1 hour')`
	mustExec(ctx, t, h.ApplicationPool(), oldWriter)
	fingerprinttest.Apply(ctx, t, h, auditSchemaAfter(t, current, index))
	mustExec(ctx, t, h.ApplicationPool(), oldWriter)
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_commands WHERE requested_by_user_id IS NULL AND request_authority IS NULL`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("system commands = %d, %v", count, err)
	}
}
