package inventory

import (
	"context"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmplatform "github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

// errEnrolmentInformationMetadata marks a generated-metadata fault: the
// producer's own DeviceInformation schema entry is missing or ambiguous. It
// fails the TokenUpdate; it is never a target refusal.
var errEnrolmentInformationMetadata = errors.New("enrolment DeviceInformation metadata fault")

// deviceInformationMetadata positively checks the generated schema this
// producer depends on, independently of any target: exactly one
// DeviceInformation command root with exactly one support row for the OS
// family. Without it, Validate's refusals cannot be told from a fault.
func deviceInformationMetadata(platform string) error {
	family := mdmplatform.OperatingSystem(platform)
	roots, rows := 0, 0
	for _, item := range mdmschema.Items {
		if item.Family != mdmschema.FamilyCommand || item.Name != "DeviceInformation" || item.Path != "" {
			continue
		}
		roots++
		for _, support := range item.Support {
			if support.OS == family {
				rows++
			}
		}
	}
	if family == "" || roots != 1 || rows != 1 {
		return fmt.Errorf("%w: %d command roots, %d %q support rows", errEnrolmentInformationMetadata, roots, rows, family)
	}
	return nil
}

// EnqueueEnrolmentInformation runs inside the first TokenUpdate transaction,
// under its existing channel/enrolment locks and immutable issued rights. It
// does not acquire browser authority or open a nested transaction.
func EnqueueEnrolmentInformation(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, now time.Time) error {
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return err
	}
	var rights int64
	if err := tx.QueryRow(ctx, `SELECT rights_mask FROM mdm_issued_access_rights WHERE enrolment_id=$1`, enrolment).Scan(&rights); err != nil {
		return err
	}
	commandUUID := uuid.NewString()
	var raw []byte
	if mdmplatform.Known(target.Platform) && target.OSVersion != "" {
		// A missing or ambiguous DeviceInformation entry is a metadata fault and
		// fails the TokenUpdate, rather than silently dropping every
		// enrolment's first query.
		if err := deviceInformationMetadata(target.Platform); err != nil {
			return err
		}
		// With that entry present, a Validate error is this target's refusal
		// (OS version, channel, enrolment, scope, supervision or a malformed
		// persisted target): this channel cannot take the query, so skip it.
		if mdmschema.Validate(mdmschema.FamilyCommand, "DeviceInformation", target) != nil {
			return nil
		}
		// The target is admitted, so a lookup error is a metadata fault too (an
		// unmapped right, no command support): fail the TokenUpdate.
		right, err := mdmschema.RequiredAccessRight("DeviceInformation", target)
		if err != nil {
			return fmt.Errorf("enrolment DeviceInformation access right: %w", err)
		}
		if !mdmschema.AllowsAccessRight(rights, right) {
			return nil
		}
		raw, err = queryCommand(commandUUID, "DeviceInformation", target, rights)
		if err != nil {
			return err
		}
	} else {
		// Explicit first-token bootstrap for incomplete DEVICE targets only.
		// User Enrollment requires positive generated command/key legality above;
		// missing platform or version is never a witness for that authority.
		// Authenticate can know a model without its version. Do not consume that
		// epoch's refresh merely because generated target validation needs both.
		if (target.Enrollment != "device" && target.Enrollment != "supervised") || target.Channel != "device" || target.Scope != "system" {
			return nil
		}
		if target.Platform != "" && !mdmplatform.Known(target.Platform) {
			return nil
		}
		// This bounded exception asks only common, non-network facts and requires
		// the immutable information bit even where a known OS has a special case.
		// It neither invents target axes nor grants optional/platform-specific keys.
		if !mdmschema.AllowsAccessRight(rights, "AllowQueryDeviceInformation") {
			return nil
		}
		raw, err = plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"Model", "ModelName", "OSVersion", "BuildVersion", "ProductName", "IsSupervised"}}})
		if err != nil {
			return err
		}
	}
	return insertDeviceInformation(ctx, tx, enrolment, commandUUID, raw, now)
}

func insertDeviceInformation(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, commandUUID string, raw []byte, now time.Time) error {
	commandID := uuid.New()
	if err := commandorigin.Insert(ctx, tx, commandorigin.Automatic("enrolment inventory"), commandID, commandUUID, "DeviceInformation", raw, now.Add(commandTTL)); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), enrolment, commandID)
	return err
}

// EnqueueOSFactRefresh asks an iPhone or iPad for its current OS version ahead
// of a Lock or Erase, inside the caller's locked transaction. It reports
// whether a DeviceInformation answer can be expected: one is already pending,
// or this call queued it. A target or issued right that cannot take the query
// is not an error, because staleness never blocks the destructive command.
func EnqueueOSFactRefresh(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, now time.Time) (bool, error) {
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return false, err
	}
	if target.Platform != "ios" || mdmschema.Validate(mdmschema.FamilyCommand, "DeviceInformation", target) != nil {
		return false, nil
	}
	var rights int64
	if err = tx.QueryRow(ctx, `SELECT rights_mask FROM mdm_issued_access_rights WHERE enrolment_id=$1`, enrolment).Scan(&rights); err != nil {
		return false, err
	}
	// The generated right for this command is "Special Case", which a mask
	// check does not decide. The OSVersion query needs the information bit.
	if !mdmschema.AllowsAccessRight(rights, "AllowQueryDeviceInformation") {
		return false, nil
	}
	var pending bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='DeviceInformation' AND q.state IN ('queued','in_flight') AND c.expires_at>$2)`, enrolment, now).Scan(&pending); err != nil {
		return false, err
	}
	if pending {
		return true, nil
	}
	commandUUID := uuid.NewString()
	raw, err := queryCommand(commandUUID, "DeviceInformation", target, rights)
	if err != nil {
		return false, err
	}
	if err = insertDeviceInformation(ctx, tx, enrolment, commandUUID, raw, now); err != nil {
		return false, err
	}
	return true, nil
}
