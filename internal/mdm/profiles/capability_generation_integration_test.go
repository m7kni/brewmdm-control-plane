package profiles

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Direct capability fixtures need an accepted synthetic report, not just a
// stored enrolment document. No production reader may infer this provenance.
func seedProfileCapabilityReport(ctx context.Context, t *testing.T, h *testdb.Harness, id uuid.UUID) {
	t.Helper()
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=COALESCE(authentication_generation,gen_random_uuid()) WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id); err != nil {
		t.Fatal(err)
	}
	report := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $2,e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256($2::uuid::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, id, report); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT id,'management.client-capabilities','management.client-capabilities',ddm_client_capabilities,$2,clock_timestamp() FROM mdm_enrolments WHERE id=$1 ON CONFLICT(enrolment_id,path) DO UPDATE SET value=EXCLUDED.value,report_id=EXCLUDED.report_id,observed_at=EXCLUDED.observed_at`, id, report); err != nil {
		t.Fatal(err)
	}
}
