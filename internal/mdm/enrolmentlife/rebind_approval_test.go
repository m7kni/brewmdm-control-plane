package enrolmentlife_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
)

func TestEnrolmentReturnApproval(t *testing.T) {
	for _, mode := range []string{"retired", "released", "changed"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			h, owner, s, target, authenticate := enrolmentlife.ReturnApprovalFixture(t)
			if mode == "retired" {
				if _, err := s.Retire(ctx, enrolmentlife.RetirementRequest{IssueRequest: owner, EnrolmentID: target}); err != nil {
					t.Fatal(err)
				}
			} else {
				release := owner
				release.IdempotencyDigest, release.RequestFingerprint = enrolmentlife.ReleaseDigests(uuid.NewString(), target)
				if _, err := s.Release(ctx, enrolmentlife.ReleaseRequest{IssueRequest: release, EnrolmentID: target}); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if err := authenticate(t); !errors.Is(err, checkin.ErrChannelRebindRefused) {
					t.Fatalf("pending: %v", err)
				}
			}
			limits, err := adminapi.LimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			read, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, limits.PageItems)
			if err != nil {
				t.Fatal(err)
			}
			session := auth.Session{ID: owner.SessionID.String(), UserID: owner.OwnerUserID.String(), Scope: auth.GeneralSession}
			page, err := read.RebindRefusals(ctx, session, "", limits)
			if err != nil || len(page.Refusals) != 1 || page.Refusals[0].ApprovalState != "pending" || page.Refusals[0].SubjectID != target.String() {
				t.Fatalf("read pending request: %+v %v", page, err)
			}
			id := uuid.MustParse(page.Refusals[0].RequestID)
			approve := func() error { return s.ApproveRebind(ctx, owner, target, id) }
			role := func(value string) {
				t.Helper()
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role=$2 WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`, owner.OwnerUserID, value); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "released" {
				role("operator")
				if err := approve(); !errors.Is(err, enrolmentlife.ErrForbidden) {
					t.Fatalf("operator: %v", err)
				}
				role("admin")
			}
			for range 2 {
				if err := approve(); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "changed" {
				if _, err := s.Retire(ctx, enrolmentlife.RetirementRequest{IssueRequest: owner, EnrolmentID: target}); err != nil {
					t.Fatal(err)
				}
				if err := approve(); !errors.Is(err, enrolmentlife.ErrConflict) {
					t.Fatalf("previous state: %v", err)
				}
				if err := authenticate(t); !errors.Is(err, checkin.ErrChannelRebindRefused) {
					t.Fatalf("new retirement: %v", err)
				}
				return
			}
			if err := authenticate(t); err != nil {
				t.Fatal(err)
			}
			if err := approve(); !errors.Is(err, enrolmentlife.ErrConflict) {
				t.Fatalf("consumed: %v", err)
			}
			var ok bool
			err = h.ApplicationPool().QueryRow(ctx, `SELECT r.consumed_at IS NOT NULL AND r.approved_by=$2 AND NOT e.checked_out
 AND (SELECT count(DISTINCT event_type)=3 AND count(*)=3 FROM audit_events WHERE subject_id=e.id AND data->>'requestId'=r.id::text)
 FROM mdm_enrolment_rebind_requests r JOIN mdm_enrolments e ON e.id=r.enrolment_id WHERE r.id=$1`, id, owner.OwnerUserID).Scan(&ok)
			if err != nil || !ok {
				t.Fatalf("return and audit: %t %v", ok, err)
			}
		})
	}
}
