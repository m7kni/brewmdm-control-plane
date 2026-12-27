package devicemeta

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
)

// ErrUnresolved is a directory user that matched no active SCIM identity, or
// more than one. Nothing was recorded.
var ErrUnresolved = errors.New("directory user is unresolved")

const (
	DirectoryActionAssign = "assign"
	DirectoryActionShared = "shared"
	DirectoryActionClear  = "clear"
)

// DirectoryInput is one operator change to a device's directory assignment:
// assign it to the SCIM user UserName, mark it shared, or clear it.
type DirectoryInput struct {
	Action   string `json:"action"`
	UserName string `json:"userName,omitempty"`
}

func normalizeDirectoryInput(input DirectoryInput, limits Limits) (DirectoryInput, error) {
	switch input.Action {
	case DirectoryActionAssign:
		if !validText(input.UserName, limits.CustodianLabelUTF8Bytes) {
			return DirectoryInput{}, ErrInvalidInput
		}
	case DirectoryActionShared, DirectoryActionClear:
		if input.UserName != "" {
			return DirectoryInput{}, ErrInvalidInput
		}
	default:
		return DirectoryInput{}, ErrInvalidInput
	}
	return input, nil
}

// SetDirectoryAssignment applies input to the device's directory assignment
// (#1587). The user is matched to exactly one active SCIM identity, so the
// assignment is verified; an operator cannot record an unverified user. Every
// change is audited. Retrying with the same idempotency key replays the receipt.
func (service *Service) SetDirectoryAssignment(ctx context.Context, session auth.Session, deviceID, idempotencyKey string, input DirectoryInput) (MutationReceipt, error) {
	input, err := normalizeDirectoryInput(input, service.limits)
	if err != nil || !canonicalid.Valid(deviceID) || !validIdempotencyKey(idempotencyKey) {
		return MutationReceipt{}, ErrInvalidInput
	}
	action := "directory.assign"
	if input.Action == DirectoryActionClear {
		action = "directory.clear"
	}
	return service.mutate(ctx, session, mutationRequest{field: fieldDirectory, action: action, deviceID: deviceID, idempotencyKey: idempotencyKey, fingerprint: mutationFingerprint(action, deviceID, input)}, authz.FleetMetadataManage, func(tx pgx.Tx, now time.Time) (mutationEffect, error) {
		if err := requireDevice(ctx, tx, deviceID, true); err != nil {
			return mutationEffect{}, err
		}
		actor, err := canonicalid.Read(session.UserID)
		if err != nil {
			return mutationEffect{}, ErrForbidden
		}
		device := uuid.MustParse(deviceID)
		if input.Action == DirectoryActionClear {
			ended, found, err := deviceassignment.ClearTx(ctx, tx, deviceID, now)
			if err != nil {
				return mutationEffect{}, directoryError(err)
			}
			if !found || ended.EndedAt == nil {
				return mutationEffect{}, ErrConflict
			}
			if err := appendDirectoryAudit(ctx, tx, audit.DeviceDirectoryAssignmentCleared, actor, device, uuid.MustParse(ended.ID), "", *ended.EndedAt); err != nil {
				return mutationEffect{}, err
			}
			return mutationEffect{subjectID: ended.ID, recordedAt: *ended.EndedAt}, nil
		}
		assign := deviceassignment.Input{DeviceID: deviceID, Source: deviceassignment.SourceManual, ActorUserID: session.UserID}
		holder := "user"
		if input.Action == DirectoryActionShared {
			assign.Shared, holder = true, "shared"
		} else {
			assign.UserName = input.UserName
		}
		result, err := deviceassignment.AssignTx(ctx, tx, assign, now)
		if err != nil {
			return mutationEffect{}, directoryError(err)
		}
		if result.Outcome == deviceassignment.OutcomeRecorded {
			if err := appendDirectoryAudit(ctx, tx, audit.DeviceDirectoryAssignmentSet, actor, device, uuid.MustParse(result.Assignment.ID), holder, result.Assignment.StartedAt); err != nil {
				return mutationEffect{}, err
			}
		}
		return mutationEffect{subjectID: result.Assignment.ID, recordedAt: result.Assignment.StartedAt}, nil
	})
}

func appendDirectoryAudit(ctx context.Context, tx pgx.Tx, event audit.FoundationEventName, actor, device, assignment uuid.UUID, holder string, at time.Time) error {
	entry, err := audit.NewDeviceDirectoryAssignment(audit.DeviceDirectoryAssignment{Event: event, Actor: actor, Device: device, Assignment: assignment, Holder: holder, At: at.UTC()})
	if err != nil || audit.NewPostgresAppender().Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

func directoryError(err error) error {
	switch {
	case errors.Is(err, deviceassignment.ErrUnresolved), errors.Is(err, deviceassignment.ErrAmbiguous):
		return ErrUnresolved
	case errors.Is(err, deviceassignment.ErrInvalidInput):
		return ErrInvalidInput
	case errors.Is(err, deviceassignment.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, deviceassignment.ErrConflict), errors.Is(err, deviceassignment.ErrVerifiedAssignment):
		return ErrConflict
	default:
		return ErrUnavailable
	}
}
