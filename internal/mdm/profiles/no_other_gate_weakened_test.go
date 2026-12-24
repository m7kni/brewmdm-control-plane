package profiles

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// TestNoOtherGateWeakened covers direct profile writes. Layer authoring is
// added to this matrix with the C1b routes that own those writes.
func TestNoOtherGateWeakened(t *testing.T) {
	t.Parallel()
	t.Run("operator may write PPPC with ordinary profile authority", func(t *testing.T) {
		ctx := context.Background()
		h := startProfileSchema(t)
		operator := seedProfileOwnerWithRole(ctx, t, h, "operator")
		enrolment := seedProfileDeliveryTarget(ctx, t, h)
		service := directGateService(t, h)
		assigned, err := service.Upload(ctx, operator, enrolment.String(), []byte(validProfileXML()), "gate-matrix-operator-upload")
		if err != nil {
			t.Fatalf("ordinary PPPC upload authority: %v", err)
		}
		editor := PPPCEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "Privacy", ProfileIdentifier: "com.example.gate-matrix-operator-editor", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}
		if _, err := service.SavePPPCEditor(ctx, operator, editor, "gate-matrix-operator-editor"); err != nil {
			t.Fatalf("ordinary PPPC editor authority: %v", err)
		}
		if _, err := service.Remove(ctx, operator, enrolment.String(), assigned.ProfileIdentifier, "gate-matrix-operator-remove"); err != nil {
			t.Fatalf("ordinary assigned removal authority: %v", err)
		}
		var otherAuthority int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_intent_receipts WHERE authority <> 'operations.create'`).Scan(&otherAuthority); err != nil || otherAuthority != 0 {
			t.Fatalf("other profile authority receipts=%d error=%v", otherAuthority, err)
		}
	})

	for _, candidate := range []struct {
		name   string
		role   string
		adjust func(context.Context, *testing.T, *testdb.Harness, auth.Session)
	}{
		{name: "auditor", role: "auditor"},
		// Raw upload is routine (#1550): a day-old proof alone no
		// longer refuses it, so the refused Operator is an idled-out one.
		{name: "idled-out operator", role: "operator", adjust: func(ctx context.Context, t *testing.T, h *testdb.Harness, session auth.Session) {
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day', idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, session.ID); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "owner session without an identity", role: "owner", adjust: func(ctx context.Context, t *testing.T, h *testdb.Harness, session auth.Session) {
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, session.ID); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			ctx := context.Background()
			h := startProfileSchema(t)
			owner := seedProfileOwner(ctx, t, h)
			enrolment := seedProfileDeliveryTarget(ctx, t, h)
			service := directGateService(t, h)
			assigned, err := service.Upload(ctx, owner, enrolment.String(), []byte(validProfileXML()), "gate-matrix-owner-seed")
			if err != nil {
				t.Fatal(err)
			}
			session := seedProfileOwnerWithRole(ctx, t, h, candidate.role)
			if candidate.adjust != nil {
				candidate.adjust(ctx, t, h, session)
			}
			before, err := rawProfileEffectCounts(ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "gate-matrix-upload-"+candidate.name); !errors.Is(err, ErrForbidden) {
				t.Fatalf("upload = %v, want forbidden", err)
			}
			editor := PPPCEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "Privacy", ProfileIdentifier: "com.example.gate-matrix-editor", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}
			if _, err := service.SavePPPCEditor(ctx, session, editor, "gate-matrix-editor-"+candidate.name); !errors.Is(err, ErrForbidden) {
				t.Fatalf("editor = %v, want forbidden", err)
			}
			if _, err := service.Remove(ctx, session, enrolment.String(), assigned.ProfileIdentifier, "gate-matrix-remove-"+candidate.name); !errors.Is(err, ErrForbidden) {
				t.Fatalf("assigned removal = %v, want forbidden", err)
			}
			if candidate.name == "auditor" {
				if _, err := service.Remove(ctx, session, enrolment.String(), "com.example.unassigned", "gate-matrix-arbitrary-remove-auditor"); !errors.Is(err, ErrForbidden) {
					t.Fatalf("arbitrary removal = %v, want forbidden", err)
				}
			}
			after, err := rawProfileEffectCounts(ctx, h)
			if err != nil || before != after {
				t.Fatalf("refused write effects before=%v after=%v error=%v", before, after, err)
			}
		})
	}

	t.Run("issued installation and removal right", func(t *testing.T) {
		ctx := context.Background()
		h := startProfileSchema(t)
		operator := seedProfileOwnerWithRole(ctx, t, h, "operator")
		enrolment := seedProfileDeliveryTarget(ctx, t, h)
		service := directGateService(t, h)
		assigned, err := service.Upload(ctx, operator, enrolment.String(), []byte(validProfileXML()), "gate-matrix-right-seed")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=0 WHERE enrolment_id=$1`, enrolment); err != nil {
			t.Fatal(err)
		}
		before, err := rawProfileEffectCounts(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.Upload(ctx, operator, enrolment.String(), []byte(validProfileXML()), "gate-matrix-right-upload"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("install without right = %v", err)
		}
		if _, err := service.Remove(ctx, operator, enrolment.String(), assigned.ProfileIdentifier, "gate-matrix-right-remove"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("remove without right = %v", err)
		}
		after, err := rawProfileEffectCounts(ctx, h)
		if err != nil || before != after {
			t.Fatalf("rights refusal effects before=%v after=%v error=%v", before, after, err)
		}
	})

	t.Run("delayed authorised set digest", func(t *testing.T) {
		ctx := context.Background()
		h := startProfileSchema(t)
		operator := seedProfileOwnerWithRole(ctx, t, h, "operator")
		enrolment := seedProfileDeliveryTarget(ctx, t, h)
		service := directGateService(t, h)
		assigned, err := service.Upload(ctx, operator, enrolment.String(), []byte(validProfileXML()), "gate-matrix-digest-seed")
		if err != nil {
			t.Fatal(err)
		}
		assignmentID := uuid.MustParse(assigned.AssignmentID)
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_intent_receipts SET authorised_profile_set_digest=$2 WHERE id=(SELECT authority_receipt_id FROM mdm_profile_assignments WHERE id=$1)`, assignmentID, bytes.Repeat([]byte{0xab}, 32)); err != nil {
			t.Fatal(err)
		}
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if err != nil {
			t.Fatal(err)
		}
		valid, err := service.store.(*PostgresStore).validateDelayedAssignmentTx(ctx, tx, scope, enrolment, assignmentID)
		if err != nil || valid {
			t.Fatalf("digest mismatch valid=%t error=%v", valid, err)
		}
	})

	t.Run("reserved enrolment identity", func(t *testing.T) {
		ctx := context.Background()
		h := startProfileSchema(t)
		operator := seedProfileOwnerWithRole(ctx, t, h, "operator")
		enrolment := seedProfileDeliveryTarget(ctx, t, h)
		service := directGateService(t, h)
		raw := strings.Replace(validProfileXML(), "com.example.profile", "app.brewmdm.enrollment", 1)
		if _, err := service.Upload(ctx, operator, enrolment.String(), []byte(raw), "gate-matrix-reserved-upload"); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("reserved upload = %v", err)
		}
		assertNoProfileDeliveryEffects(ctx, t, h)
	})
}

func directGateService(t *testing.T, h *testdb.Harness) *Service {
	t.Helper()
	service, err := NewService(NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	return service
}
