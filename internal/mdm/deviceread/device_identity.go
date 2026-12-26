package deviceread

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// DeviceIdentity identifies the single verified device-channel enrolment, if
// there is one. It says nothing about enrolment state or action eligibility.
type DeviceIdentity struct {
	DeviceID    string  `json:"deviceId"`
	EnrolmentID *string `json:"enrolmentId"`
}

// DeviceIdentity reads only the correlation and its enrolment identity under
// the same endpoint admission and read snapshot as the full MDM view.
func (service *Service) DeviceIdentity(ctx context.Context, session auth.Session, deviceID string) (DeviceIdentity, error) {
	device, err := parseUUID(deviceID)
	if err != nil {
		return DeviceIdentity{}, ErrInvalidInput
	}
	result := DeviceIdentity{DeviceID: device.String()}
	err = service.withFleetRead(ctx, session, func(tx pgx.Tx) error {
		scoped, err := admitDeviceRead(ctx, tx, session, device)
		if err != nil {
			return err
		}
		link, err := readDeviceCorrelation(ctx, tx, device, scoped)
		if err != nil {
			return err
		}
		if link == nil || link.Status != mdm.CorrelationVerified {
			return nil
		}
		// Read the same channel set as the full declarative projection, including
		// its bound, but none of the declaration, status or action data.
		rows, err := tx.Query(ctx, `SELECT enrolment_id, channel FROM mdm_enrolment_validation_target
			WHERE device_channel_id = $1 LIMIT $2`, link.channelID, service.maximumItems+1)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		var count uint64
		var deviceChannels int
		for rows.Next() {
			var id uuid.UUID
			var channel string
			if err := rows.Scan(&id, &channel); err != nil {
				return ErrUnavailable
			}
			text := id.String()
			if !canonicalid.Valid(text) {
				return ErrUnavailable
			}
			count++
			if channel == "device" {
				deviceChannels++
				result.EnrolmentID = &text
			}
		}
		if rows.Err() != nil || count > service.maximumItems {
			return ErrUnavailable
		}
		if deviceChannels != 1 {
			result.EnrolmentID = nil
		}
		return nil
	})
	if err != nil {
		return DeviceIdentity{}, err
	}
	return result, nil
}

func admitDeviceRead(ctx context.Context, tx pgx.Tx, session auth.Session, device uuid.UUID) (scoped bool, err error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return false, ErrUnavailable
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return false, ErrForbidden
		}
		return false, ErrUnavailable
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("mdm.deviceread.device", authz.FleetRead),
		devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device})
	if err != nil {
		return false, ErrUnavailable
	}
	if decision.Result == auth.Invisible {
		return false, ErrNotFound
	}
	if decision.Result != auth.Permit {
		return false, ErrForbidden
	}
	restricted, err := auth.AccessRestricted(ctx, tx, actor, decision.Qualified)
	if err != nil {
		return false, ErrUnavailable
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM managed_endpoints WHERE id = $1)`, device).Scan(&exists); err != nil {
		return false, ErrUnavailable
	}
	if !exists {
		return false, ErrNotFound
	}
	return restricted || devicescope.Narrowed(ctx), nil
}

type deviceCorrelation struct {
	Correlation
	channelID          string
	model, os, version *string
}

// Both views refuse ambiguous or invalid correlations before using a channel.
func readDeviceCorrelation(ctx context.Context, tx pgx.Tx, device uuid.UUID, scoped bool) (*deviceCorrelation, error) {
	rows, err := tx.Query(ctx, `
		SELECT correlation.device_channel_id, correlation.status, correlation.confidence, correlation.evidence, correlation.evidence_digest, correlation.evaluated_at,
		       mdm_device.model_identifier, mdm_device.operating_system, mdm_device.os_version
		FROM mdm_agent_device_correlations AS correlation
		JOIN mdm_devices AS mdm_device ON mdm_device.device_channel_id = correlation.device_channel_id
		WHERE correlation.agent_device_id = $1
		  AND (correlation.status = 'verified' OR NOT $2)
		ORDER BY correlation.evaluated_at DESC, correlation.device_channel_id
		LIMIT 2`, device, scoped)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return nil, ErrUnavailable
		}
		return nil, nil
	}
	var link deviceCorrelation
	var raw json.RawMessage
	var digest []byte
	if rows.Scan(&link.channelID, &link.Status, &link.Confidence, &raw, &digest, &link.EvaluatedAt, &link.model, &link.os, &link.version) != nil ||
		rows.Next() || rows.Err() != nil || !validCorrelation(link.Status, link.Confidence) {
		return nil, ErrUnavailable
	}
	evidence, err := decodeCorrelationEvidence(raw, digest)
	if err != nil {
		// The signed reader link has no identity tuple to disclose. Only
		// accept its private marker against the current association.
		links, err := readerCorrelations(ctx, tx, &device, 1)
		if err != nil || link.Status != mdm.CorrelationVerified || links[device].paired != link.channelID {
			return nil, ErrUnavailable
		}
		evidence = CorrelationEvidence{Basis: "current-correlation-evaluation", Tuple: "unavailable"}
	}
	link.Evidence = evidence
	link.EvaluatedAt = link.EvaluatedAt.UTC()
	return &link, nil
}
