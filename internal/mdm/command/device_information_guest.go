package command

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

var authenticatedGuestKeys = []string{"AuthenticatedTemporarySession", "UseManagedAccountPasswordAsDevicePasscode"}

// authenticatedGuestEligible binds OS version and Shared iPad mode to the same accepted
// device-channel DeviceInformation version observation in this authentication
// generation. It does not turn on Shared iPad or infer it from ADE alone.
func authenticatedGuestEligible(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
	var rights int64
	var version string
	err := tx.QueryRow(ctx, `SELECT rights.rights_mask, target.os_version
 FROM mdm_enrolment_validation_target target
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=target.enrolment_id
 JOIN mdm_devices device USING (device_channel_id)
 JOIN mdm_device_os_observations observation ON observation.device_channel_id=target.device_channel_id
   AND observation.authentication_generation=device.authentication_generation
   AND observation.os_version=target.os_version AND observation.source_kind='device_information'
 JOIN mdm_inventory_facts multiuser ON multiuser.enrolment_id=target.enrolment_id
   AND multiuser.path='DeviceInformation/QueryResponses/IsMultiUser' AND multiuser.command_id=observation.source_id
 WHERE target.enrolment_id=$1 AND target.enabled AND NOT target.checked_out
   AND target.platform='ios' AND target.model_family='iPad' AND target.shared_ipad
   AND target.channel='device' AND target.scope='system' AND target.enrollment='supervised' AND target.ade
   AND multiuser.value='true'::jsonb`, enrolment).Scan(&rights, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return schema.Apple27_3OrLater(schema.Target{OSVersion: version}) && schema.AllowsAccessRight(rights, "AllowQueryDeviceInformation"), err
}

// deviceInformationWire adds the queries at the last send boundary. The
// stored release template stays unchanged and remains usable after a version
// change, even for a command queued before the change.
func deviceInformationWire(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, raw []byte) ([]byte, error) {
	var envelope map[string]any
	if plist.Unmarshal(raw, &envelope) != nil {
		return raw, nil
	}
	command, ok := envelope["Command"].(map[string]any)
	if !ok || command["RequestType"] != "DeviceInformation" {
		return raw, nil
	}
	queries, ok := command["Queries"].([]any)
	if !ok {
		return raw, nil
	}
	eligible, err := authenticatedGuestEligible(ctx, tx, enrolment)
	if err != nil {
		return nil, err
	}
	before := len(queries)
	if eligible {
		for _, key := range authenticatedGuestKeys {
			if !slices.Contains(queries, any(key)) {
				queries = append(queries, key)
			}
		}
	} else {
		queries = slices.DeleteFunc(queries, func(query any) bool {
			key, ok := query.(string)
			return ok && slices.Contains(authenticatedGuestKeys, key)
		})
	}
	if len(queries) == before {
		return raw, nil
	}
	command["Queries"] = queries
	return plist.Marshal(envelope)
}

func authenticatedGuestFacts(raw []byte) []inventory.Fact {
	var reply struct{ QueryResponses map[string]any }
	if plist.Unmarshal(raw, &reply) != nil {
		return nil
	}
	var facts []inventory.Fact
	for _, key := range authenticatedGuestKeys {
		if value, ok := reply.QueryResponses[key].(bool); ok {
			facts = append(facts, inventory.Fact{Path: "DeviceInformation/QueryResponses/" + key, Value: value})
		}
	}
	return facts
}
