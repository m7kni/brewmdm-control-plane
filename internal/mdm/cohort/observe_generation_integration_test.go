package cohort

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

func TestDeclarationObservationRejectsRetainedEarlierGenerationFact(t *testing.T) {
	t.Parallel()
	s, h, _, request, id := publicationFixture(t)
	ctx := t.Context()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	body := Body{Proposal: request.Workloads[0], DeclarationID: request.Workloads[0].SourceID}
	var token string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT current_revision_id::text,identifier FROM mdm_declarations WHERE id=$1`, body.DeclarationID).Scan(&body.DeclarationRevisionID, &body.DeclarationIdentifier); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT server_token FROM mdm_declaration_revisions WHERE id=$1`, body.DeclarationRevisionID).Scan(&token); err != nil {
		t.Fatal(err)
	}
	value, _ := json.Marshal(map[string]any{"activations": []any{map[string]any{"identifier": body.DeclarationIdentifier, "server-token": token, "active": true, "valid": "valid"}}})
	report := uuid.New()
	exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $1,$2,'{"StatusItems":{},"Errors":[]}',sha256($1::uuid::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, report, id)
	exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) VALUES($1,'management.declarations','management.declarations',$2,$3,clock_timestamp())`, id, value, report)
	// The typed projection is independently current, so the raw reader must
	// qualify its own retained row, not rely only on typed-document availability.
	projection, _ := json.Marshal(statusfacts.Unreported())
	seedProjection := func(r uuid.UUID) {
		exec(`INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,authentication_generation,updated_at) SELECT $1,$2,$3,$4,authentication_generation,clock_timestamp() FROM mdm_declaration_status_reports WHERE id=$4 ON CONFLICT(enrolment_id) DO UPDATE SET last_applied_report_id=EXCLUDED.last_applied_report_id,authentication_generation=EXCLUDED.authentication_generation`, id, statusfacts.CurrentSchemaVersion, projection, r)
	}
	seedProjection(report)
	expect := func(want string) {
		t.Helper()
		tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var gen uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, id).Scan(&gen); err != nil {
			t.Fatal(err)
		}
		got, err := s.observeTx(ctx, tx, id, gen, body, true, time.Now().Add(-time.Minute))
		if err != nil || got.State != want {
			t.Fatalf("observation=%+v err=%v want=%s", got, err, want)
		}
	}
	expect("present")
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id)
	current := uuid.New()
	exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $1,$2,'{"StatusItems":{},"Errors":[]}',sha256($1::uuid::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, current, id)
	seedProjection(current)
	expect("unknown")
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_declaration_status_facts SET report_id=$2 WHERE enrolment_id=$1`, id, current); err != nil {
		t.Fatal(err)
	}
	expect("present")
}
