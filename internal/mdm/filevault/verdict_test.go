package filevault

import (
	"testing"
	"time"
)

func TestFileVaultVerdictTransitions(t *testing.T) {
	now := time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)
	recent := now.Add(-time.Hour)
	old := now.Add(-8 * 24 * time.Hour)
	cases := []struct {
		name        string
		input       VerdictEvidence
		want        string
		recoverable bool
	}{
		{"server excluded", VerdictEvidence{Excluded: true}, "excluded_by_policy", false},
		{"untargeted", VerdictEvidence{}, "not_targeted", false},
		{"assigned not effective", VerdictEvidence{Assigned: true}, "profile_pending", false},
		{"deferred enablement", VerdictEvidence{Assigned: true, Effective: true}, "enablement_deferred", false},
		{"newly encrypted awaiting CMS", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, EffectiveAt: recent}, "escrow_pending", false},
		{"adoption required", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, EffectiveAt: old}, "adoption_required", false},
		{"no personal key", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true}, "no_personal_key", false},
		{"rejection", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, EffectiveAt: recent, LastRejectionReason: "malformed_cms"}, "escrow_unusable", false},
		{"confirmed", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, CurrentAcceptedAt: recent, ConfirmedAt: recent, ConfirmedOnCurrentEnrolment: true}, "escrowed_verified", true},
		{"old confirmation", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, CurrentAcceptedAt: old, ConfirmedAt: old, ConfirmedOnCurrentEnrolment: true}, "stale", false},
		{"reenrolled", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, CurrentAcceptedAt: recent, ConfirmedAt: recent}, "stale", false},
		{"pending rotation", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, CurrentAcceptedAt: recent, ConfirmedAt: recent, ConfirmedOnCurrentEnrolment: true, Rotation: "queued"}, "rotation_pending", true},
		{"awaiting confirmation", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, CurrentAcceptedAt: recent, ConfirmedAt: recent, ConfirmedOnCurrentEnrolment: true, Rotation: "awaiting_confirmation"}, "rotation_awaiting_confirmation", true},
		{"unknown rotation", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, CurrentAcceptedAt: recent, ConfirmedAt: recent, ConfirmedOnCurrentEnrolment: true, Rotation: "unknown_outcome"}, "rotation_unknown_outcome", false},
		{"unrecognized rotation fail closed", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, CurrentAcceptedAt: recent, ConfirmedAt: recent, ConfirmedOnCurrentEnrolment: true, Rotation: "unexpected"}, "rotation_unknown_outcome", false},
		{"capacity latch newer than key", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, CurrentAcceptedAt: old, ConfirmedAt: recent, ConfirmedOnCurrentEnrolment: true, CapacityRejectedAt: recent}, "escrow_unusable", false},
		{"old capacity rejection cleared by newer key", VerdictEvidence{Assigned: true, Effective: true, Encrypted: true, HasPersonalKey: true, CurrentAcceptedAt: recent, ConfirmedAt: recent, ConfirmedOnCurrentEnrolment: true, CapacityRejectedAt: old}, "escrowed_verified", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateVerdict(tc.input, now)
			if got.State != tc.want || got.Recoverable != tc.recoverable {
				t.Fatalf("got=%+v want state=%s recoverable=%t", got, tc.want, tc.recoverable)
			}
		})
	}
}
