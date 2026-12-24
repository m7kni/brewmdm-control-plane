package command

import (
	"bytes"
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

// A queued Settings command can outlive Shared iPad mode or an OS downgrade.
// Reject the whole item if it has lost eligibility, so an acknowledgement
// cannot imply that an omitted setting was applied.
func guestSettingsCanSend(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, raw []byte) (bool, error) {
	// The Settings producer stores XML plists. Avoid decoding large unrelated
	// items such as wallpaper on every delivery attempt.
	if !bytes.Contains(raw, []byte("AuthenticatedTemporarySession")) {
		return true, nil
	}
	var wire struct {
		Command struct{ Settings []map[string]any }
	}
	if plist.Unmarshal(raw, &wire) != nil {
		return false, nil
	}
	for _, item := range wire.Command.Settings {
		if _, present := item["AuthenticatedTemporarySession"]; !present || item["Item"] != "SharedDeviceConfiguration" {
			continue
		}
		target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
		if err != nil {
			return false, err
		}
		var rights int64
		err = tx.QueryRow(ctx, `SELECT rights_mask FROM mdm_issued_access_rights WHERE enrolment_id=$1`, enrolment).Scan(&rights)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return schema.AllowsAccessRight(rights, "AllowSettings") &&
			schema.ValidateKey(schema.FamilyCommand, "Settings", "Settings.SharedDeviceConfiguration", target) == nil &&
			schema.ValidateKey(schema.FamilyCommand, "Settings", "Settings.SharedDeviceConfiguration.AuthenticatedTemporarySession", target) == nil, err
	}
	return true, nil
}
