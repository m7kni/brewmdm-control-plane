package statusfacts_test

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A batch must not accept stale-generation or foreign witnesses, invent missing
// observations, or let a malformed device erase another device's evidence.
func TestReadEnrolmentsMatchesCanonicalGenerationAndDecoding(t *testing.T) {
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	var ids []uuid.UUID
	seed := func(generation any, document bool) uuid.UUID {
		t.Helper()
		id, report := uuid.New(), uuid.New()
		channel := "batch-" + id.String()
		exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,authentication_generation) VALUES($1,'iOS','27.0',$2)`, channel, generation)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','topic','magic','aa',true,1)`, id, channel)
		if document {
			at := time.Now().UTC()
			doc, err := statusfacts.Apply(statusfacts.Unreported(), []statusfacts.ItemValue{{Name: "passcode.is-present", Value: json.RawMessage(`false`)}}, false, report, at, []string{"passcode.is-present"})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES($1,$2,'{"Errors":[],"StatusItems":{}}',sha256($3),$4)`, report, id, []byte(report.String()), generation)
			exec(`INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at,authentication_generation) VALUES($1,$2,$3,$4,clock_timestamp(),$5)`, id, statusfacts.CurrentSchemaVersion, raw, report, generation)
		}
		ids = append(ids, id)
		return id
	}
	good := seed(uuid.New(), true)
	zero := seed(uuid.Nil, true) // Present zero is not SQL NULL.
	legacy := seed(nil, true)
	stale := seed(uuid.New(), true)
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, stale)
	missing := seed(uuid.New(), false)
	foreign := seed(uuid.New(), true)
	exec(`UPDATE mdm_enrolment_device_facts SET device_facts=replace(device_facts::text,last_applied_report_id::text,(SELECT last_applied_report_id::text FROM mdm_enrolment_device_facts WHERE enrolment_id=$2))::jsonb WHERE enrolment_id=$1`, foreign, good)
	staleWitness := seed(uuid.New(), true)
	exec(`UPDATE mdm_declaration_status_reports SET authentication_generation=gen_random_uuid() WHERE enrolment_id=$1`, staleWitness)
	malformed := seed(uuid.New(), true)
	exec(`UPDATE mdm_enrolment_device_facts SET device_facts=jsonb_set(device_facts,'{items,0,reportId}','"not-a-uuid"') WHERE enrolment_id=$1`, malformed)
	absent := uuid.New()
	ids = append(ids, absent)
	tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	batch, err := statusfacts.ReadEnrolments(ctx, tx, ids)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		// Malformed UUIDs abort the canonical SQL statement; isolate it so the
		// remaining direct comparisons still observe the same snapshot.
		sp, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		single, singleErr := statusfacts.ReadEnrolment(ctx, sp, id)
		if singleErr != nil {
			_ = sp.Rollback(ctx)
		} else if err := sp.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		got, ok := batch[id]
		if !ok || (got.Err != nil) != (singleErr != nil) || (singleErr == nil && !reflect.DeepEqual(got.DeviceFacts, single)) {
			t.Fatalf("batch/direct %s: %+v / %+v (%v)", id, got, single, singleErr)
		}
	}
	for _, id := range []uuid.UUID{good, zero} {
		found := false
		for _, item := range batch[id].DeviceFacts.Items {
			if item.StatusItem == "passcode.is-present" {
				found = item.State == "reported" && string(item.Value) == "false" && item.ReportID != nil
			}
		}
		if !found {
			t.Fatalf("lost reported false/current zero generation for %s", id)
		}
	}
	for _, id := range []uuid.UUID{legacy, stale, missing, absent} {
		if !reflect.DeepEqual(batch[id].DeviceFacts, statusfacts.Unreported()) || batch[id].Err != nil {
			t.Fatalf("unavailable projection accepted for %s: %+v", id, batch[id])
		}
	}
	for _, id := range []uuid.UUID{foreign, staleWitness, malformed} {
		if batch[id].Err == nil {
			t.Fatalf("unproven/malformed projection accepted for %s", id)
		}
	}
}
