package mdm

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// IOSCohortUpdateDDMNotEnabled is the refusal for an otherwise eligible target.
const IOSCohortUpdateDDMNotEnabled = "Declarative management is not enabled on this device."

const iosCohortUpdateNotActive = "No active iPhone or iPad enrolment."

// ReadIOSCohortUpdateTargetTx reads the active iPhone/iPad enrolment used by
// enforce-latest. Mobile targets use device-channel supervision, not a Mac
// profile-role annotation. A non-empty refusal means no new enforcement.
func ReadIOSCohortUpdateTargetTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (generation, refusal string, err error) {
	// Callers run this once per device, so it reads by one key. See
	// ReadCohortLineageTx.
	var ddmEnabled bool
	err = tx.QueryRow(ctx, `SELECT COALESCE(d.authentication_generation::text,''),
 EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state WHERE enrolment_id=e.id)
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 WHERE e.id=$1 AND d.platform='ios' AND e.enabled AND NOT e.checked_out
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)`, enrolment).Scan(&generation, &ddmEnabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", iosCohortUpdateNotActive, nil
	}
	if err != nil {
		return "", "", err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return "", "", err
	}
	return generation, iosCohortUpdateRefusal(generation, ddmEnabled, target), nil
}

// iosCohortUpdateRefusal judges an active iPhone or iPad enrolment.
func iosCohortUpdateRefusal(generation string, ddmEnabled bool, target schema.Target) string {
	switch {
	case target.Channel != "device" || target.Enrollment != "supervised":
		return "Requires a supervised device enrolment. User Enrolment is not eligible."
	case generation == "":
		return "The device has no current authenticated enrolment."
	case schema.Validate(schema.FamilyDeclaration, updateenforcement.DeclarationType, target) != nil:
		return "Requires iOS or iPadOS 17 or later and a known supported OS version."
	case !ddmEnabled:
		return IOSCohortUpdateDDMNotEnabled
	}
	return ""
}

// IOSCohortUpdateTarget is an iPhone or iPad enrolment's authentication
// generation and the reason it takes no new enforcement, empty when it does.
type IOSCohortUpdateTarget struct{ Generation, Refusal string }

// ReadIOSCohortUpdateTargetsTx reads many enrolments in two statements. Every
// requested enrolment has an entry: one that isn't active carries a refusal.
func ReadIOSCohortUpdateTargetsTx(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID) (map[uuid.UUID]IOSCohortUpdateTarget, error) {
	result := make(map[uuid.UUID]IOSCohortUpdateTarget, len(enrolments))
	for _, enrolment := range enrolments {
		result[enrolment] = IOSCohortUpdateTarget{Refusal: iosCohortUpdateNotActive}
	}
	rows, err := tx.Query(ctx, `SELECT e.id,COALESCE(d.authentication_generation::text,''),
 EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state WHERE enrolment_id=e.id)
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 WHERE e.id=ANY($1::uuid[]) AND d.platform='ios' AND e.enabled AND NOT e.checked_out
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)`, enrolments)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type activeEnrolment struct {
		id         uuid.UUID
		generation string
		ddmEnabled bool
	}
	var active []activeEnrolment
	var ids []uuid.UUID
	for rows.Next() {
		var item activeEnrolment
		if err = rows.Scan(&item.id, &item.generation, &item.ddmEnabled); err != nil {
			return nil, err
		}
		active = append(active, item)
		ids = append(ids, item.id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	targets, err := validationtarget.ReadMany(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	for _, item := range active {
		target, found := targets[item.id]
		if !found {
			return nil, pgx.ErrNoRows
		}
		result[item.id] = IOSCohortUpdateTarget{Generation: item.generation, Refusal: iosCohortUpdateRefusal(item.generation, item.ddmEnabled, target)}
	}
	return result, nil
}
