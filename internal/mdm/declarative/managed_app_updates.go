package declarative

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// automaticUpdateValues maps an assignment's saved choice to Apple's
// UpdateBehavior.AutomaticAppUpdates value.
var automaticUpdateValues = map[string]string{
	"always-on":      "AlwaysOn",
	"always-off":     "AlwaysOff",
	"store-settings": "StoreSettings",
}

// Several assignments can cover one app on one device. A direct assignment
// decides over every group. Otherwise always on wins, then the device's store
// settings, then always off, so the order rows were written in never matters.
const automaticUpdatesSQL = `WITH choices AS (
 SELECT 0 AS reach,a.automatic_updates FROM mdm_apps_books_installs i
 JOIN mdm_apps_books_enrolment_assignments a ON a.adam_id=i.adam_id AND a.enrolment_id=i.enrolment_id AND a.removed_at IS NULL
 WHERE i.enrolment_id=$1 AND i.id=$2
 UNION ALL
 SELECT 1,a.automatic_updates FROM mdm_apps_books_installs i
 JOIN mdm_apps_books_group_assignments a ON a.adam_id=i.adam_id AND a.removed_at IS NULL
 WHERE i.enrolment_id=$1 AND i.id=$2 AND EXISTS (
  WITH groups AS (SELECT id,current_revision FROM device_groups WHERE id=a.group_id)
  SELECT 1 FROM (` + appconfig.AssignmentMembersSQL + `) members WHERE members.enrolment_id=$1)
) SELECT automatic_updates FROM choices
 ORDER BY reach,array_position(ARRAY['always-on','store-settings','always-off'],automatic_updates) LIMIT 1`

// withUpdateBehavior sets the assignments' automatic update choice on an app's
// payload and reports whether that changed it. A device whose OS does not
// support the key keeps its payload, and so does one with a pinned version: the
// pin turns updates off. Apple documents no default for a missing key, so a
// payload without one always differs from the choice.
//
// The device gets a changed payload as an update of the same declaration.
// Apple does not say that the app then keeps its data, so a payload that
// already carries the choice must stay byte for byte the same.
func withUpdateBehavior(ctx context.Context, tx pgx.Tx, enrolment, install uuid.UUID, raw []byte) ([]byte, bool, error) {
	var app map[string]any
	if json.Unmarshal(raw, &app) != nil || app == nil {
		return nil, false, ErrManagedAppUnavailable
	}
	if behavior, _ := app["InstallBehavior"].(map[string]any); behavior["Version"] != nil {
		return raw, false, nil
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return nil, false, err
	}
	if schema.ValidateKey(schema.FamilyDeclaration, managedAppDeclarationType, "UpdateBehavior.AutomaticAppUpdates", target) != nil {
		return raw, false, nil
	}
	var choice string
	err = tx.QueryRow(ctx, automaticUpdatesSQL, enrolment, install).Scan(&choice)
	if errors.Is(err, pgx.ErrNoRows) {
		return raw, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	want := automaticUpdateValues[choice]
	if current, _ := app["UpdateBehavior"].(map[string]any); current["AutomaticAppUpdates"] == want {
		return raw, false, nil
	}
	app["UpdateBehavior"] = map[string]any{"AutomaticAppUpdates": want}
	next, err := json.Marshal(app)
	return next, true, err
}
