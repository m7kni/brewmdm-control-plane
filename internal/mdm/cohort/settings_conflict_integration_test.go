package cohort

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

func TestCohortSettingsRefuseNativeSaveAndAssignCompetitors(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"assign", "create", "revise"} {
		t.Run(operation, func(t *testing.T) {
			s, h, owner, _, enrolment := publicationFixture(t)
			engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
			s.WithMaterializer(Materializer{Declarations: engine})
			source := updateDeclaration(t, s.pool, softwareupdate.SettingsDeclarationType, "com.example.cohort.settings", `{"Notifications":true}`)
			request := Request{Workloads: []Proposal{updateProposal(source, "server")}}
			_, item := acceptRegression(t, s, owner, request, "")
			if err := s.MaterialiseOne(t.Context(), item); err != nil {
				t.Fatal(err)
			}
			incoming := updateDeclaration(t, s.pool, softwareupdate.SettingsDeclarationType, "com.example.native.settings", `{"Notifications":false}`)
			var err error
			switch operation {
			case "assign":
				err = engine.Assign(t.Context(), incoming, enrolment)
			case "create":
				_, err = engine.Save(t.Context(), declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: softwareupdate.SettingsDeclarationType, Identifier: "com.example.native.new", Payload: []byte(`{"Notifications":false}`), EnrolmentIDs: []uuid.UUID{enrolment}})
			case "revise":
				_, err = engine.Save(t.Context(), declarative.SaveRequest{DeclarationID: incoming, DeclarationType: softwareupdate.SettingsDeclarationType, Identifier: "com.example.native.settings", Payload: []byte(`{"Notifications":true}`), EnrolmentIDs: []uuid.UUID{enrolment}})
			}
			if !errors.Is(err, declarative.ErrSecondUpdateSettings) || !errors.Is(err, declarative.ErrOperatorConflict) {
				t.Fatalf("%s beside cohort settings: %v, want settings conflict", operation, err)
			}
			var count int
			if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$1`, enrolment).Scan(&count); err != nil || count != 1 {
				t.Fatalf("refusal assignment count=%d err=%v", count, err)
			}
			if err := engine.Assign(t.Context(), source, enrolment); err != nil {
				t.Fatalf("same identity Assign: %v", err)
			}
			_, err = engine.Save(t.Context(), declarative.SaveRequest{DeclarationID: source, DeclarationType: softwareupdate.SettingsDeclarationType, Identifier: "com.example.cohort.settings", Payload: []byte(`{"Notifications":false,"Deferrals":{"MajorPeriodInDays":10}}`), EnrolmentIDs: []uuid.UUID{enrolment}})
			if err != nil {
				t.Fatalf("same identity Save: %v", err)
			}
			enforcement := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.native.enforcement", enforcementPayload("27.1", "2026-12-01T18:00:00"))
			if err := engine.Assign(t.Context(), enforcement, enrolment); err != nil {
				t.Fatalf("settings plus enforcement: %v", err)
			}
		})
	}
}

func TestNativeSettingsHoldCohortCompetitorAtPreviewAndMaterialisation(t *testing.T) {
	t.Parallel()
	s, h, owner, _, enrolment := publicationFixture(t)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	s.WithMaterializer(Materializer{Declarations: engine})
	cohortSettings := updateDeclaration(t, s.pool, softwareupdate.SettingsDeclarationType, "com.example.cohort.settings", `{"Notifications":true}`)
	request := Request{Workloads: []Proposal{updateProposal(cohortSettings, "server")}}
	// Accept first, then introduce a native claim: preview alone cannot enforce
	// the invariant because native assignments may arrive before the worker runs.
	_, item := acceptRegression(t, s, owner, request, "")
	native := updateDeclaration(t, s.pool, softwareupdate.SettingsDeclarationType, "com.example.native.settings", `{"Notifications":false}`)
	if err := engine.Assign(t.Context(), native, enrolment); err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(t.Context(), owner, request)
	if err != nil || p.Publishable || p.Counts.Conflicting != 1 {
		t.Fatalf("cohort settings beside native: %+v %v", p, err)
	}
	if _, ok := previewReasons(t, s, p.ID, owner)["workload-resource-conflict"]; !ok {
		t.Fatal("missing settings resource conflict")
	}
	if err := s.MaterialiseOne(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := s.pool.QueryRow(t.Context(), `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state); err != nil || state != "blocked" {
		t.Fatalf("stale accepted settings state=%s err=%v, want blocked", state, err)
	}
	var count int
	if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$1`, enrolment).Scan(&count); err != nil || count != 1 {
		t.Fatalf("materialisation left %d assignments: %v", count, err)
	}
}
