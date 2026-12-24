package schema_test

import (
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
)

func TestMigration254ScrubsCredentialStatusWithMixedShapes(t *testing.T) {
	const from = "5680994945bd5ff5a27f26520046afeab6e10fec0ab934fa4bc46a101821c7d4"
	prior, target, _ := savedReceiptStep(t, "254", "253", from)
	ctx := t.Context()
	h := startEmptyParallel(t)
	fpApply(ctx, t, h, prior)
	pool := h.MigrationPool()
	enrolment, generation := uuid.New(), uuid.New()
	channel := "fixture-scrub-" + enrolment.String()
	mustExec(ctx, t, pool, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
        VALUES($1,'macos','Mac','macOS','26.0',$2)`, channel, generation)
	mustExec(ctx, t, pool, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,$2,$2,'device')`, enrolment, channel)
	const masked = `{"Errors":[],"StatusItems":{"mdm":[],"mdm.push-token":"[masked]"}}`
	reports := []struct{ before, after string }{
		{masked, masked},
		{`{"StatusItems":{"mdm":{"push-token":"fixture","push-magic":"fixture","keep":true},"enhanced-logging":[],"enhanced-logging.applecare-token":"fixture"}}`,
			`{"StatusItems":{"mdm":{"push-token":"[masked]","push-magic":"[masked]","keep":true},"enhanced-logging":[],"enhanced-logging.applecare-token":"[masked]"}}`},
		{`{"StatusItems":{"mdm":[],"mdm.push-magic":"fixture","mdm.push-token":"fixture","enhanced-logging":{"applecare-token":"fixture"}}}`,
			`{"StatusItems":{"mdm":[],"mdm.push-magic":"[masked]","mdm.push-token":"[masked]","enhanced-logging":{"applecare-token":"[masked]"}}}`},
	}
	for _, report := range reports {
		digest := sha256.Sum256([]byte(report.before))
		mustExec(ctx, t, pool, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
            VALUES(gen_random_uuid(),$1,$2::jsonb,$3,$4)`, enrolment, report.before, digest[:], generation)
	}
	fpApply(ctx, t, h, target)
	for i, report := range reports {
		digest := sha256.Sum256([]byte(report.before))
		var matches bool
		if err := pool.QueryRow(ctx, `SELECT report=$3::jsonb FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND report_digest=$2`, enrolment, digest[:], report.after).Scan(&matches); err != nil || !matches {
			t.Errorf("report %d did not retain its digest and expected masked document: %v", i, err)
		}
	}
}
