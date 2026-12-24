package cohort

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// declarationFixture is publicationFixture with a declaration of the caller's
// class as its one workload.
func declarationFixture(t *testing.T, class, kind, payload string) (*Service, *testdb.Harness, auth.Session, Request, uuid.UUID) {
	t.Helper()
	s, h, owner, request, enrolment := publicationFixture(t)
	s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), true).WithStatusSubscriptionsEnabled(true)})
	declaration, revision := uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,$2,$3,$4)`, []any{declaration, class, kind, "com.example.cohort." + declaration.String()}},
		{`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3::jsonb)`, []any{revision, declaration, payload}},
		{`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, []any{declaration, revision}},
	} {
		if _, err := h.ApplicationPool().Exec(t.Context(), statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	request.Workloads[0].SourceID = declaration.String()
	return s, h, owner, request, enrolment
}

// A management declaration always reports inactive, so a cohort that published
// one converges on its validity. A configuration's inactive report still holds.
func TestPublishedManagementDeclarationConverges(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, class, kind, payload, key, valid, state, delivery string
	}{
		{"valid management", "management", "com.apple.management.properties", `{"groups":["teacher"]}`, "management", "valid", "present", "delivered"},
		{"invalid management", "management", "com.apple.management.properties", `{"groups":["teacher"]}`, "management", "invalid", "unknown", "pending"},
		{"inactive activation", "activation", "com.apple.activation.simple", `{"StandardConfigurations":[]}`, "activations", "valid", "unknown", "pending"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, h, owner, request, enrolment := declarationFixture(t, test.class, test.kind, test.payload)
			ctx := t.Context()
			exec := func(sql string, args ...any) {
				t.Helper()
				if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
					t.Fatal(err)
				}
			}
			publication, item := acceptRegression(t, s, owner, request, "")
			if err := s.MaterialisePending(ctx); err != nil {
				t.Fatal(err)
			}
			var identifier, token string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT d.identifier,r.server_token FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id JOIN mdm_declaration_assignments a ON a.declaration_id=d.id WHERE d.id=$1 AND a.enrolment_id=$2`, request.Workloads[0].SourceID, enrolment).Scan(&identifier, &token); err != nil {
				t.Fatal(err)
			}
			value, err := json.Marshal(map[string]any{test.key: []any{map[string]any{"identifier": identifier, "server-token": token, "active": false, "valid": test.valid}}})
			if err != nil {
				t.Fatal(err)
			}
			report := uuid.New()
			exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $1,$2,'{"StatusItems":{},"Errors":[]}',sha256($1::uuid::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, report, enrolment)
			exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) VALUES($1,'management.declarations','management.declarations',$2,$3,clock_timestamp())`, enrolment, value, report)
			projection, err := json.Marshal(statusfacts.Unreported())
			if err != nil {
				t.Fatal(err)
			}
			exec(`INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,authentication_generation,updated_at) SELECT $1,$2,$3,$4,authentication_generation,clock_timestamp() FROM mdm_declaration_status_reports WHERE id=$4`, enrolment, statusfacts.CurrentSchemaVersion, projection, report)
			if err := s.RefreshObservations(ctx, publication.ID); err != nil {
				t.Fatal(err)
			}
			var state, delivery string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT observation_state,delivery_state FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state, &delivery); err != nil || state != test.state || delivery != test.delivery {
				t.Fatalf("observation %s, delivery %s, %v; want %s, %s", state, delivery, err, test.state, test.delivery)
			}
		})
	}
}

// The server derives its own capabilities, so a server-capabilities row stored
// before the type was reserved is no cohort workload: the preview says the
// target refuses it and nothing can be published.
func TestCohortRefusesAStoredServerCapabilitiesRow(t *testing.T) {
	t.Parallel()
	s, h, owner, request, enrolment := declarationFixture(t, "management", "com.apple.management.server-capabilities", `{"Version":"1.0.0","SupportedFeatures":{}}`)
	ctx := t.Context()
	preview, err := s.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Publishable || preview.Counts.Included != 0 || preview.Counts.Unknown != 1 {
		t.Fatalf("preview = %+v", preview)
	}
	reasons := previewReasons(t, s, preview.ID, owner)
	if _, found := reasons["workload-target-unavailable"]; !found {
		t.Fatalf("reasons = %+v", reasons)
	}
	if _, err := s.Publish(ctx, owner, preview.ID, ""); err == nil {
		t.Fatal("a stored server-capabilities row was published")
	}
	var assigned int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$1`, enrolment).Scan(&assigned); err != nil || assigned != 0 {
		t.Fatalf("assignments = %d, %v", assigned, err)
	}
}
