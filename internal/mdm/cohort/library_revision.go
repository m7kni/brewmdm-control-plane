package cohort

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// libraryRevisionRetainedReason marks a profile target that keeps its exact
// earlier library revision while the workload moves to a later one.
const libraryRevisionRetainedReason = "library-revision-retained"

// retainsLibraryRevision reports whether a target that holds the prior source
// keeps it when the workload publishes the next source. Both must be revisions
// of one library profile, the next one later, and no revision after the prior
// one up to the next was saved to reinstall on existing targets. Revisions are
// insert-only and numbered in order, so the answer for two given sources never
// changes. A source outside the library lineage is never retained.
func retainsLibraryRevision(ctx context.Context, tx pgx.Tx, prior, next string) (bool, error) {
	var retained bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM mdm_profile_library_revisions held
 JOIN mdm_profile_library_revisions proposed ON proposed.profile_identifier=held.profile_identifier AND proposed.revision>held.revision
 WHERE held.profile_id=$1::uuid AND proposed.profile_id=$2::uuid
  AND NOT EXISTS(SELECT 1 FROM mdm_profile_library_revisions later
   WHERE later.profile_identifier=held.profile_identifier AND later.reinstall
    AND later.revision>held.revision AND later.revision<=proposed.revision))`, prior, next).Scan(&retained)
	return retained, err
}

// retainLibraryRevision keeps an included target on its prior desired
// revision. Publication writes no new grant for it.
func retainLibraryRevision(d *Decision) {
	if d.Class != Included || d.PreviousRevision == "" {
		return
	}
	d.DesiredRevision = d.PreviousRevision
	d.Delta = Unchanged
	d.Reasons = append(d.Reasons, Reason{libraryRevisionRetainedReason, d.WorkloadID, d.PreviousRevision, "This target keeps its exact earlier library revision: the replacement reaches newly assigned targets only."})
}

func libraryRevisionRetained(d Decision) bool {
	if d.Class != Included || d.Delta != Unchanged || d.DesiredRevision == "" || d.DesiredRevision != d.PreviousRevision {
		return false
	}
	for _, reason := range d.Reasons {
		if reason.Code == libraryRevisionRetainedReason {
			return true
		}
	}
	return false
}
