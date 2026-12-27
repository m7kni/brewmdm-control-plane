package mirrormaterialization

import (
	"math"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// ValidateMaterialisationJobClaim validates the authenticated coordination
// response before a customer tool performs any artifact I/O. The job digest is
// an opaque server identity; this does not claim to recompute it from wire times.
func ValidateMaterialisationJobClaim(claim MaterialisationJobClaim, now time.Time) error {
	if now.IsZero() || !validJobInput(claim.Job.MaterialisationJobInput) ||
		!canonicalid.Valid(claim.Job.ID) || !validDigest43(claim.Job.Digest) ||
		!canonicalid.Valid(claim.LeaseID) || claim.LeaseGeneration == 0 || claim.LeaseGeneration > math.MaxInt64 ||
		!claim.Job.ValidUntil.After(now) || !claim.LeaseExpiresAt.After(now) {
		return ErrInvalidInput
	}
	return nil
}
