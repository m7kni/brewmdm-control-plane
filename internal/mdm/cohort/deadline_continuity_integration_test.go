package cohort

import (
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"testing"
)

func previewAcknowledgements(t *testing.T, p Preview) []updateenforcement.Acknowledgement {
	t.Helper()
	if len(p.DeadlineExtensions) == 0 || p.DeadlineMutationFingerprint == "" {
		t.Fatalf("missing exact preview obligations: %+v", p)
	}
	var acks []updateenforcement.Acknowledgement
	for _, e := range p.DeadlineExtensions {
		acks = append(acks, updateenforcement.Acknowledgement{Extension: e, Reason: "Named maintenance window for this exact extension", MutationFingerprint: p.DeadlineMutationFingerprint})
	}
	return acks
}

func TestDeadlineAcknowledgementCohortAuthorityAndReadOnlyPreview(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"owner", "admin", "operator", "auditor"} {
		t.Run(role, func(t *testing.T) {
			s, h, o, _, _ := publicationFixture(t)
			source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.ack.authority", enforcementPayload("27.1", "2026-12-01T18:00:00"))
			request := Request{Workloads: []Proposal{updateProposal(source, "server")}}
			acceptRegression(t, s, o, request, "")
			actor := cohortSession(t, h, role)
			reviseUpdateDeclaration(t, s.pool, source, enforcementPayload("27.1", "2026-12-20T18:00:00"))
			var before, after int
			if err := s.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_update_deadline_acknowledgements)+(SELECT count(*) FROM mdm_cohort_publications)`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			p, err := s.Preview(t.Context(), actor, request)
			if err != nil {
				t.Fatal(err)
			}
			acks := previewAcknowledgements(t, p)
			if err = s.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_update_deadline_acknowledgements)+(SELECT count(*) FROM mdm_cohort_publications)`).Scan(&after); err != nil || before != after {
				t.Fatalf("preview spent or audited approval: %d -> %d %v", before, after, err)
			}
			bad := append([]updateenforcement.Acknowledgement(nil), acks...)
			bad[0].Reason = " "
			if _, err = s.PublishAcknowledged(t.Context(), actor, p.ID, "", bad); err == nil {
				t.Fatal("blank reason authorized publication")
			}
			_, err = s.PublishAcknowledged(t.Context(), actor, p.ID, "", acks)
			if role == "owner" || role == "admin" {
				if err != nil {
					t.Fatalf("%s: %v", role, err)
				}
			} else if !errors.Is(err, ErrForbidden) {
				t.Fatalf("%s approval err=%v want forbidden", role, err)
			}
		})
	}
}

func TestDeadlineContinuityEngineBoundariesAndNewEnrolment(t *testing.T) {
	t.Parallel()
	s, h, o, _, enrolment := publicationFixture(t)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	early, late := "2026-12-01T18:00:00", "2026-12-20T18:00:00"
	base := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.engine.base", enforcementPayload("27.1", early))
	companion := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.engine.companion", buildPayload("27.1", "25B100", late))
	if err := engine.Assign(t.Context(), base, enrolment); err != nil {
		t.Fatal(err)
	}
	if err := engine.Assign(t.Context(), companion, enrolment); err != nil {
		t.Fatal(err)
	}
	err := engine.Unassign(t.Context(), base, enrolment)
	var conflict *updateenforcement.Conflict
	if !errors.As(err, &conflict) || len(conflict.Required) != 1 {
		t.Fatalf("engine withdrawal bypass: %v", err)
	}
	key := "engine-exact-withdrawal"
	ack := updateenforcement.Acknowledgement{Extension: conflict.Required[0], Reason: "Exact engine-boundary maintenance exception", MutationFingerprint: declarative.DeadlineAssignmentFingerprint("unassign", base, enrolment, key)}
	if err = engine.WithDeadlineAcknowledgements(o, key, []updateenforcement.Acknowledgement{ack}).Unassign(t.Context(), base, enrolment); err != nil {
		t.Fatal(err)
	}
	if err = engine.Unassign(t.Context(), companion, enrolment); err != nil {
		t.Fatal(err)
	}
	// Removing the last enforcement is allowed, but cannot erase the floor.
	reviseUpdateDeclaration(t, s.pool, base, enforcementPayload("27.1", "2027-01-01T18:00:00"))
	if err = engine.Assign(t.Context(), base, enrolment); !errors.Is(err, declarative.ErrUpdateDeadlineExtended) {
		t.Fatalf("engine re-add bypass: %v", err)
	}
	fresh := additionalRoleTarget(t, h, o, "laptop")
	if err = engine.Assign(t.Context(), base, fresh); err != nil {
		t.Fatalf("a new enrolment identity must start fresh: %v", err)
	}
}

func TestDeadlineContinuityCrossPathWithdrawal(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"native-unassign-refused-for-cohort-owned-row", "cohort-removes-native-pair"} {
		t.Run(operation, func(t *testing.T) {
			s, h, o, _, enrolment := publicationFixture(t)
			engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
			s.WithMaterializer(Materializer{Declarations: engine})
			base := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cross.base", enforcementPayload("27.1", "2026-12-01T18:00:00"))
			proposal := updateProposal(base, "server")
			_, item := acceptRegression(t, s, o, Request{Workloads: []Proposal{proposal}}, "")
			if err := s.MaterialiseOne(t.Context(), item); err != nil {
				t.Fatal(err)
			}
			native := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cross.native", buildPayload("27.1", "25B100", "2026-12-20T18:00:00"))
			if err := engine.Assign(t.Context(), native, enrolment); err != nil {
				t.Fatal(err)
			}
			if operation == "native-unassign-refused-for-cohort-owned-row" {
				// A direct unassignment cannot reach the cohort-owned row at all, so it
				// cannot bypass deadline continuity; the row survives the refusal.
				if err := engine.Unassign(t.Context(), base, enrolment); !errors.Is(err, declarative.ErrCohortOwnedAssignment) {
					t.Fatalf("direct unassignment of a cohort-owned row = %v, want ErrCohortOwnedAssignment", err)
				}
				var remaining int
				if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 AND cohort_workload_id IS NOT NULL`, base, enrolment).Scan(&remaining); err != nil || remaining != 1 {
					t.Fatalf("refused direct unassignment changed the cohort-owned row: remaining=%d err=%v", remaining, err)
				}
			} else {
				proposal.Roles = []string{"laptop"}
				p, err := s.Preview(t.Context(), o, Request{Workloads: []Proposal{proposal}})
				if err != nil || p.Publishable || len(p.DeadlineExtensions) != 1 {
					t.Fatalf("cohort withdrawal bypass: %+v %v", p, err)
				}
				if _, err = s.PublishAcknowledged(t.Context(), o, p.ID, "", previewAcknowledgements(t, p)); err != nil {
					t.Fatalf("acknowledged cross-path withdrawal: %v", err)
				}
			}
		})
	}
}

func TestDeadlineContinuityHoldsEitherPairAndRoundTrips(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"withdraw-base", "withdraw-build", "retarget-base", "retarget-build", "round-trip", "revised-companion"} {
		t.Run(operation, func(t *testing.T) {
			s, _, o, _, _ := publicationFixture(t)
			early := "2026-12-01T18:00:00"
			late := "2026-12-20T18:00:00"
			base := enforcementPayload("27.1", early)
			build := `{"TargetOSVersion":"27.1","TargetBuildVersion":"25B100","TargetLocalDateTime":"` + late + `"}`
			if operation == "withdraw-build" || operation == "retarget-build" {
				base = enforcementPayload("27.1", late)
				build = `{"TargetOSVersion":"27.1","TargetBuildVersion":"25B100","TargetLocalDateTime":"` + early + `"}`
			}
			a := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.continuity.base", base)
			b := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.continuity.build", build)
			pa, pb := updateProposal(a, "server"), updateProposal(b, "server")
			request := Request{Workloads: []Proposal{pa, pb}}
			acceptRegression(t, s, o, request, "")
			switch operation {
			case "withdraw-base", "revised-companion":
				request.Workloads[0].Roles = []string{"laptop"}
			case "withdraw-build":
				request.Workloads[1].Roles = []string{"laptop"}
			case "retarget-base", "round-trip":
				reviseUpdateDeclaration(t, s.pool, a, enforcementPayload("27.2", "2027-01-01T18:00:00"))
			case "retarget-build":
				reviseUpdateDeclaration(t, s.pool, b, enforcementPayload("27.2", "2027-01-01T18:00:00"))
			}
			if operation == "revised-companion" {
				reviseUpdateDeclaration(t, s.pool, b, `{"TargetOSVersion":"27.1","TargetBuildVersion":"25B100","TargetLocalDateTime":"2026-12-15T18:00:00"}`)
			}
			if operation == "round-trip" {
				// Remove the companion first without changing the effective early date.
				request.Workloads[1].Roles = []string{"laptop"}
				// Retargeting the last enforcement may withdraw 27.1, but cannot erase continuity.
				acceptRegression(t, s, o, request, "")
				reviseUpdateDeclaration(t, s.pool, a, enforcementPayload("27.1.0", late))
			}
			p, err := s.Preview(t.Context(), o, request)
			if err != nil {
				t.Fatal(err)
			}
			if p.Publishable {
				t.Fatalf("%s silently relaxed the per-version deadline: %+v", operation, p)
			}
			if _, ok := previewReasons(t, s, p.ID, o)["update-deadline-extended"]; !ok {
				t.Fatalf("%s lacks exact extension hold", operation)
			}
			acks := previewAcknowledgements(t, p)
			if _, err = s.PublishAcknowledged(t.Context(), o, p.ID, "", acks); err != nil {
				t.Fatalf("%s exact acknowledgement refused: %v", operation, err)
			}
			var count int
			if err = s.pool.QueryRow(t.Context(), `SELECT count(*) FROM mdm_update_deadline_acknowledgements WHERE actor_user_id=$1 AND mutation_fingerprint=$2`, o.UserID, p.DeadlineMutationFingerprint).Scan(&count); err != nil || count != len(acks) {
				t.Fatalf("%s audit count=%d want=%d err=%v", operation, count, len(acks), err)
			}
			if _, err = s.PublishAcknowledged(t.Context(), o, p.ID, "", acks); !errors.Is(err, ErrConflict) {
				t.Fatalf("%s replayed approval: %v", operation, err)
			}
		})
	}
}
