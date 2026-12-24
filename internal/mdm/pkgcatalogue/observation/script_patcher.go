package observation

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// App Auto-Patch 3.x is a script, so an app list never shows it. Its scheduler
// is a launch daemon with this label and property list, which version 4 does not
// use and removes. See
// https://appautopatch.app/admin/migrating-from-3-5/#installing-40-on-a-mac-that-has-3x.
const (
	scriptPatcherLabel = "xyz.techitout.aap"
	scriptPatcherPlist = "/Library/LaunchDaemons/" + scriptPatcherLabel + ".plist"
)

// ScriptPatcherReportedTx reports whether the Mac's own background task status,
// for its current enrolment, lists the 3.x scheduler. False is also the answer
// for a Mac that has not reported its background tasks, so it does not prove
// that there is no script install.
func ScriptPatcherReportedTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
	facts, err := statusfacts.ReadEnrolment(ctx, tx, enrolment)
	if err != nil {
		return false, err
	}
	for _, item := range facts.Items {
		if item.Kind != "background-tasks" || item.State == "unreported" {
			continue
		}
		var tasks []statusfacts.BackgroundTask
		if err := json.Unmarshal(item.Value, &tasks); err != nil {
			return false, err
		}
		for _, task := range tasks {
			if task.Type == "daemon" && (task.Path == scriptPatcherPlist || task.Launchd != nil && task.Launchd.Label == scriptPatcherLabel) {
				return true, nil
			}
		}
	}
	return false, nil
}
