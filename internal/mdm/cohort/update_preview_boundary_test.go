package cohort

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

func TestUpdatePreviewPairedEnforcementTargets(t *testing.T) {
	t.Parallel()
	s, _, owner, _, _ := publicationFixture(t)
	base := updateProposal(updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.preview.base", enforcementPayload("27.1", "2026-12-01T18:00:00")), "server")
	supplemental := updateProposal(updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.preview.supplemental", `{"TargetOSVersion":"27.1","TargetBuildVersion":"26B21a","TargetLocalDateTime":"2026-12-02T18:00:00"}`), "server")
	acceptRegression(t, s, owner, Request{Workloads: []Proposal{base, supplemental}}, "")
	view, err := s.UpdatePreview(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	d := view.Devices[0]
	if d.Enforcement.State != "multiple" || d.Deadline != nil || len(d.Targets) != 2 {
		t.Fatalf("paired enforcement: %+v", d)
	}
	deadlines := map[string]bool{}
	for _, target := range d.Targets {
		deadlines[target.Deadline.LocalDateTime] = true
		if target.TargetOSVersion != "27.1" || target.Applicability.State != "unknown" || target.Policy.WorkloadID == "" {
			t.Fatalf("target evidence: %+v", target)
		}
	}
	if !deadlines["2026-12-01T18:00:00"] || !deadlines["2026-12-02T18:00:00"] || len(view.Roles[1].Deadlines) != 2 || view.Roles[1].EnforcementConflicts != 0 {
		t.Fatalf("paired deadlines lost: %+v", view)
	}
	// Workloads bounds a publication/head list, not all retained grants on a device.
	s.limits.Workloads = 1
	view, err = s.UpdatePreview(t.Context(), owner)
	if err != nil {
		t.Fatalf("retained grants beyond the head bound must remain readable: %v", err)
	}
	if view.Complete || len(view.Devices[0].Targets) != 2 || len(view.Policies) != 2 {
		t.Fatalf("retained grants lost: %+v", view)
	}
}

func TestUpdatePreviewTruncatedHeadsRemainHeads(t *testing.T) {
	t.Parallel()
	s, h, owner, _, _ := publicationFixture(t)
	additionalRoleTarget(t, h, owner, "laptop")
	server := updateProposal(updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.preview.server", enforcementPayload("27.1", "2026-12-01T18:00:00")), "server")
	laptop := updateProposal(updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.preview.laptop", enforcementPayload("27.1", "2026-12-01T18:00:00")), "laptop")
	acceptRegression(t, s, owner, Request{Workloads: []Proposal{server, laptop}}, "")
	s.limits.Workloads = 1 // One head omitted; each device still has only one workload.
	view, err := s.UpdatePreview(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	if view.Complete || len(view.Policies) != 2 {
		t.Fatalf("truncation setup: %+v", view)
	}
	for _, p := range view.Policies {
		if !p.Head {
			t.Fatalf("effective desired head mislabelled: %+v", p)
		}
	}
}

func TestUpdatePreviewPropagatesMidReadDatabaseAndCancellationErrors(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"permission", "cancellation"} {
		t.Run(failure, func(t *testing.T) {
			s, h, owner, _, _ := publicationFixture(t)
			ctx := t.Context()
			if failure == "permission" {
				if _, err := h.AdminPool().Exec(ctx, `REVOKE SELECT ON mdm_enrolment_device_facts FROM brewmdm_app`); err != nil {
					t.Fatal(err)
				}
			} else {
				tx, err := h.AdminPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(context.Background()) }()
				if _, err = tx.Exec(ctx, `LOCK TABLE mdm_enrolment_device_facts IN ACCESS EXCLUSIVE MODE`); err != nil {
					t.Fatal(err)
				}
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Second)
				defer cancel()
			}
			view, err := s.UpdatePreview(ctx, owner)
			if failure == "permission" {
				var pg *pgconn.PgError
				if !errors.As(err, &pg) || pg.Code != "42501" {
					t.Fatalf("database error swallowed: %v", err)
				}
			} else if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("cancellation swallowed: %v", err)
			}
			if len(view.Devices) != 0 || len(view.Policies) != 0 {
				t.Fatalf("partial successful evidence leaked on failure: %+v", view)
			}
		})
	}
}

func TestPreviewSwapAgainstUnreadableRetainedEnforcementIsHeld(t *testing.T) {
	t.Parallel()
	s, _, owner, _, _ := publicationFixture(t)
	source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.preview.unreadable", `{"TargetOSVersion":"27.1 (a)","TargetLocalDateTime":"2026-12-01T18:00:00"}`)
	retained := updateProposal(source, "server")
	acceptRegression(t, s, owner, Request{Workloads: []Proposal{retained}}, "")
	retained.Roles = []string{"laptop"}
	replacement := updateProposal(updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.preview.replacement", enforcementPayload("27.1", "2026-11-01T18:00:00")), "server")
	view, err := s.Preview(t.Context(), owner, Request{Workloads: []Proposal{retained, replacement}})
	if err != nil {
		t.Fatal(err)
	}
	if view.Publishable || view.Counts.Conflicting != 1 {
		t.Fatalf("unreadable retained enforcement allowed swap: %+v", view)
	}
	if _, ok := previewReasons(t, s, view.ID, owner)["update-deadline-unverifiable"]; !ok {
		t.Fatal("unverifiable deadline reason missing")
	}
}
