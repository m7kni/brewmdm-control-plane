package checkin

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	"github.com/micromdm/plist"
)

// A pairing authorises only the Watch that signed MachineInfo. Check the
// certificate's reserved lineage before binding or replacing a channel.
func requirePairedWatchChannel(ctx context.Context, tx pgx.Tx, channel mdm.EnrolmentChannel, digest [32]byte, raw []byte) error {
	var udid string
	err := tx.QueryRow(ctx, `SELECT pairing.watch_udid
 FROM mdm_watch_pairings pairing
 JOIN mdm_issued_profile_identities identity USING(challenge_sha256)
 WHERE identity.certificate_sha256=$1`, digest[:]).Scan(&udid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if channel.DeviceChannelID != udid || channel.Type != "device" || channel.UserChannelID != "" {
		return ErrUnauthenticated
	}
	var fields map[string]any
	if plist.Unmarshal(raw, &fields) != nil {
		return ErrUnauthenticated
	}
	if value, present := fields["ProductName"]; present {
		product, _ := value.(string)
		model, _ := fields["Model"].(string)
		os, _, _, ok := platform.ClassifyProduct(product, model)
		if !ok || os != platform.WatchOS {
			return ErrUnauthenticated
		}
	}
	return nil
}
