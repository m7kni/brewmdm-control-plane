package filevault

import (
	"time"

	"github.com/google/uuid"
)

// VerdictEvidence is a snapshot of device-effective policy, SecurityInfo and
// committed custody evidence. A caller must establish the enrolment binding;
// presence of a key alone is never evidence of current recoverability.
type VerdictEvidence struct {
	Excluded, Assigned, Effective, Encrypted, HasPersonalKey bool
	EffectiveAt                                              time.Time
	CurrentAcceptedAt, ConfirmedAt                           time.Time
	ConfirmedOnCurrentEnrolment                              bool
	LastRejectionReason                                      string
	CapacityRejectedAt                                       time.Time
	Rotation                                                 string
	// DocumentID is the device-effective FileVault document; uuid.Nil when
	// none is assigned or FileVault is excluded.
	DocumentID uuid.UUID
}

type Verdict struct {
	State                 string `json:"state"`
	Recoverable           bool   `json:"recoverable"`
	AnomalyOpen           bool   `json:"anomalyOpen"`
	RevealedSinceRotation bool   `json:"revealedSinceRotation"`
	LastRejectionReason   string `json:"lastRejectionReason,omitempty"`
	// RotationIntervalMonths is the scheduled rotation interval the
	// device-effective FileVault document carries; nil means no schedule.
	RotationIntervalMonths *int `json:"rotationIntervalMonths"`
	// NextRotationDueAt is when the current escrowed key is due for its
	// scheduled rotation: the instant it was escrowed plus the interval. Nil
	// without a schedule or without a current escrowed key.
	NextRotationDueAt *time.Time `json:"nextRotationDueAt"`
	// RotationOverdue reports a due rotation that has still not replaced the
	// key the overdue grace after its due instant.
	RotationOverdue bool `json:"rotationOverdue"`
	// DocumentID is the device-effective FileVault document the schedule was
	// read from; server-side only, never serialised.
	DocumentID uuid.UUID `json:"-"`
}

const confirmationFreshness = 7 * 24 * time.Hour

// EvaluateVerdict never exposes recovery material. Unknown rotation is
// deliberately stronger than a recently confirmed old key.
func EvaluateVerdict(e VerdictEvidence, now time.Time) Verdict {
	result := func(state string, recoverable bool) Verdict { return Verdict{State: state, Recoverable: recoverable} }
	if e.Excluded {
		return result("excluded_by_policy", false)
	}
	if !e.Assigned {
		return result("not_targeted", false)
	}
	if !e.Effective {
		return result("profile_pending", false)
	}
	if !e.Encrypted {
		return result("enablement_deferred", false)
	}
	if !e.HasPersonalKey {
		return result("no_personal_key", false)
	}
	if e.Rotation == "unknown_outcome" {
		return result("rotation_unknown_outcome", false)
	}
	if !e.CurrentAcceptedAt.IsZero() && e.CapacityRejectedAt.After(e.CurrentAcceptedAt) {
		return result("escrow_unusable", false)
	}
	if e.CurrentAcceptedAt.IsZero() {
		if e.LastRejectionReason != "" && e.LastRejectionReason != "unknown_recipient" {
			return result("escrow_unusable", false)
		}
		if e.LastRejectionReason == "unknown_recipient" || e.EffectiveAt.IsZero() || !now.Before(e.EffectiveAt.Add(24*time.Hour)) {
			return result("adoption_required", false)
		}
		return result("escrow_pending", false)
	}
	if !e.ConfirmedOnCurrentEnrolment || e.ConfirmedAt.IsZero() || !now.Before(e.ConfirmedAt.Add(confirmationFreshness)) {
		return result("stale", false)
	}
	switch e.Rotation {
	case "queued", "in_flight":
		return result("rotation_pending", true)
	case "awaiting_confirmation":
		return result("rotation_awaiting_confirmation", true)
	case "":
		return result("escrowed_verified", true)
	default:
		return result("rotation_unknown_outcome", false)
	}
}
