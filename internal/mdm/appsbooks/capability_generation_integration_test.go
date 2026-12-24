package appsbooks

import (
	"github.com/google/uuid"
	"testing"
)

func (f ledgerFixture) capabilityReport(t *testing.T, id uuid.UUID) {
	t.Helper()
	report := uuid.New()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $2,e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256($2::uuid::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, id, report); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT id,'management.client-capabilities','management.client-capabilities',ddm_client_capabilities,$2,clock_timestamp() FROM mdm_enrolments WHERE id=$1 ON CONFLICT(enrolment_id,path) DO UPDATE SET value=EXCLUDED.value,report_id=EXCLUDED.report_id,observed_at=EXCLUDED.observed_at`, id, report); err != nil {
		t.Fatal(err)
	}
}
