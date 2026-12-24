package command

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/micromdm/plist"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledispatch"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const (
	// ProfileVariableParkReason is the queue park_reason when an InstallProfile
	// template references a variable that cannot be resolved for the target.
	ProfileVariableParkReason = "profile-variable-unresolved"
	// AppConfigVariableParkReason is the queue park_reason when a managed app
	// configuration command references a variable that cannot be resolved.
	AppConfigVariableParkReason = "app-config-variable-unresolved"

	variableEmailTimeout = 2 * time.Second

	selectCommandVariableTargetSQL = `SELECT enrolment.device_channel_id, COALESCE(device.serial_number,''), COALESCE(device.hardware_udid,'')
FROM mdm_enrolments enrolment
JOIN mdm_devices device USING (device_channel_id)
WHERE enrolment.id=$1 AND enrolment.enrolment_type='device'
  AND enrolment.enabled AND NOT enrolment.checked_out
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=enrolment.device_channel_id)`

	parkVariableUnresolvedQueueSQL = `UPDATE mdm_enrolment_queue
SET state='parked', parked_at=$2, park_reason=$3, updated_at=$2
WHERE id=$1 AND state IN ('queued','in_flight')`

	parkProfileRouteActionSQL = `UPDATE mdm_profile_route_actions
SET state='parked', retry_after=NULL, updated_at=$2
WHERE id IN (SELECT action_id FROM mdm_profile_command_ownership WHERE queue_id=$1)
  AND state='pending'`
)

// WithVariableEmailOpener binds verified directory contact custody for
// delivery-time variable substitution in profiles and managed app
// configurations.
func (queue *PostgresQueue) WithVariableEmailOpener(opener configvariable.EmailOpener) *PostgresQueue {
	queue.variableEmailOpener = opener
	return queue
}

type installProfileCommandEnvelope struct {
	CommandUUID string `plist:"CommandUUID"`
	Command     struct {
		RequestType string `plist:"RequestType"`
		Payload     []byte `plist:"Payload"`
	} `plist:"Command"`
}

// The second result is only the inner, newly personalised profile. The
// selection transaction takes ownership of it and clears it on return.
func (queue *PostgresQueue) expandDeliveryVariables(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, requestType, commandUUID string, raw []byte, publication *customattribute.PublicationRead) (wire, profile []byte, parkReason string, err error) {
	switch requestType {
	case "InstallProfile":
		return expandInstallProfile(raw, commandUUID, queue.lazyVariableLookup(ctx, tx, enrolmentID, publication))
	case "Settings", "InstallApplication", "InstallEnterpriseApplication":
		wire, parkReason, err = expandManagedAppConfig(requestType, raw, queue.lazyVariableLookup(ctx, tx, enrolmentID, publication))
		return wire, nil, parkReason, err
	default:
		return raw, nil, "", nil
	}
}

func expandInstallProfile(raw []byte, commandUUID string, lookup configvariable.LookupFunc) (wire, profile []byte, parkReason string, err error) {
	var envelope installProfileCommandEnvelope
	if err := plist.Unmarshal(raw, &envelope); err != nil || len(envelope.Command.Payload) == 0 {
		if configvariable.HasXMLMarker(raw) {
			return nil, nil, ProfileVariableParkReason, nil
		}
		return raw, nil, "", nil
	}
	if !configvariable.HasXMLMarker(envelope.Command.Payload) {
		return raw, nil, "", nil
	}
	if envelope.CommandUUID != commandUUID || envelope.Command.RequestType != "InstallProfile" {
		return nil, nil, ProfileVariableParkReason, nil
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return nil, nil, "", err
	}
	expandedProfile, changed, err := configvariable.ExpandProfilePlist(envelope.Command.Payload, limits.ResponseBytes, lookup)
	if errors.Is(err, configvariable.ErrUnresolved) {
		return nil, nil, ProfileVariableParkReason, nil
	}
	if err != nil {
		return nil, nil, "", err
	}
	if !changed {
		return raw, nil, "", nil
	}
	wire, err = encodePersonalisedInstallProfile(envelope.CommandUUID, expandedProfile)
	if err != nil {
		clear(expandedProfile)
		return nil, nil, ProfileVariableParkReason, nil
	}
	return wire, expandedProfile, "", nil
}

func encodePersonalisedInstallProfile(commandUUID string, payload []byte) ([]byte, error) {
	var envelope installProfileCommandEnvelope
	envelope.CommandUUID = commandUUID
	envelope.Command.RequestType = "InstallProfile"
	envelope.Command.Payload = payload
	return plist.Marshal(envelope)
}

func profileDispatchBinding(next mdmdb.LockNextMDMCommandForEnrolmentRow) brewcrypto.MDMProfileDispatchBinding {
	return brewcrypto.MDMProfileDispatchBinding{
		Queue: fromPGUUID(next.QueueID), Command: fromPGUUID(next.CommandID), Enrolment: fromPGUUID(next.EnrolmentID), Attempt: next.Attempts,
	}
}

func (queue *PostgresQueue) openProfileDispatchReplay(ctx context.Context, tx pgx.Tx, next mdmdb.LockNextMDMCommandForEnrolmentRow) ([]byte, error) {
	payload, err := profiledispatch.Open(ctx, tx, queue.profileDispatchCustody, profileDispatchBinding(next))
	if err != nil {
		return nil, err
	}
	defer clear(payload)
	return encodePersonalisedInstallProfile(next.CommandUuid, payload)
}

func expandManagedAppConfig(requestType string, raw []byte, lookup configvariable.LookupFunc) ([]byte, string, error) {
	if !configvariable.HasXMLMarker(raw) {
		return raw, "", nil
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return nil, "", err
	}
	expanded, changed, err := configvariable.ExpandManagedAppConfigCommand(requestType, raw, limits.ResponseBytes, lookup)
	if errors.Is(err, configvariable.ErrUnresolved) {
		return nil, AppConfigVariableParkReason, nil
	}
	if err != nil {
		return nil, "", err
	}
	if !changed {
		return raw, "", nil
	}
	return expanded, "", nil
}

func (queue *PostgresQueue) lazyVariableLookup(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, publication *customattribute.PublicationRead) configvariable.LookupFunc {
	var target *configvariable.Target
	return func(name string) (string, error) {
		if strings.HasPrefix(name, "custom_attribute:") {
			if err := publication.Observe(ctx, tx); err != nil {
				return "", err
			}
		}
		if target == nil {
			var err error
			target, err = readCommandVariableTarget(ctx, tx, enrolmentID, queue.variableEmailOpener)
			if err != nil {
				return "", err
			}
		}
		return target.Lookup(ctx, tx, name)
	}
}

func readCommandVariableTarget(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, opener configvariable.EmailOpener) (*configvariable.Target, error) {
	var channel, serial, udid string
	err := tx.QueryRow(ctx, selectCommandVariableTargetSQL, enrolmentID).Scan(&channel, &serial, &udid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, configvariable.ErrUnresolved
	}
	if err != nil {
		return nil, err
	}
	return configvariable.NewTarget(enrolmentID, channel, serial, udid, opener, variableEmailTimeout), nil
}

func parkVariableUnresolved(ctx context.Context, tx pgx.Tx, queueID pgtype.UUID, requestType, parkReason string, now time.Time) error {
	tag, err := tx.Exec(ctx, parkVariableUnresolvedQueueSQL, queueID, now, parkReason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("variable-unresolved park did not apply")
	}
	if requestType == "InstallProfile" {
		if _, err := tx.Exec(ctx, parkProfileRouteActionSQL, queueID, now); err != nil {
			return err
		}
	}
	return nil
}

func logVariablePark(ctx context.Context, enrolmentID uuid.UUID, requestType, parkReason string) {
	obs.Logger(ctx).WarnContext(ctx, "MDM command variable unresolved", "reason", parkReason, "request_type", requestType, "enrolment_id", enrolmentID)
}
