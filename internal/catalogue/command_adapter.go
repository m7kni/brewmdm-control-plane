package catalogue

import (
	"context"
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/command"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type deviceSelfServiceCommand interface {
	CreateDeviceSelfService(context.Context, command.DeviceSelfServiceCreateInput) (command.DeviceSelfServiceCreateResult, error)
}

// CommandDeviceSelfInstallCreator is the narrow catalogue-to-command adapter.
// It adds no authority: the command store resolves and revalidates every
// security coordinate from the bearer session inside its transaction.
type CommandDeviceSelfInstallCreator struct {
	command deviceSelfServiceCommand
}

func NewCommandDeviceSelfInstallCreator(store *command.Store) (*CommandDeviceSelfInstallCreator, error) {
	if store == nil {
		return nil, ErrUnavailable
	}
	return &CommandDeviceSelfInstallCreator{command: store}, nil
}

func (creator *CommandDeviceSelfInstallCreator) CreateDeviceSelfInstall(ctx context.Context, input DeviceSelfInstallCreateInput) (DeviceSelfInstallCreateResult, error) {
	if creator == nil || creator.command == nil {
		return DeviceSelfInstallCreateResult{}, ErrUnavailable
	}
	result, err := creator.command.CreateDeviceSelfService(ctx, command.DeviceSelfServiceCreateInput{
		SessionTokenDigest: input.SessionTokenDigest,
		Target: protocol.HomebrewPackageReferenceV1{
			Kind:     protocol.HomebrewPackageKindV1(input.Package.Kind),
			Identity: input.Package.Identity,
		},
		RequesterLocalUID:       input.LocalUser.UID,
		RequesterAuditSessionID: input.LocalUser.AuditSessionID,
		IdempotencyDigest:       input.IdempotencyDigest,
		RequestFingerprint:      input.RequestFingerprint,
	})
	if err != nil {
		switch {
		case errors.Is(err, command.ErrUnauthorized):
			return DeviceSelfInstallCreateResult{}, ErrDeviceUnauthorized
		case errors.Is(err, command.ErrPolicyDenied):
			return DeviceSelfInstallCreateResult{}, ErrPolicyDenied
		case errors.Is(err, command.ErrQuotaExceeded):
			return DeviceSelfInstallCreateResult{}, ErrQuotaExceeded
		case errors.Is(err, command.ErrInvalid):
			return DeviceSelfInstallCreateResult{}, ErrInvalidRequest
		case errors.Is(err, command.ErrConflict):
			return DeviceSelfInstallCreateResult{}, ErrConflict
		default:
			return DeviceSelfInstallCreateResult{}, ErrUnavailable
		}
	}
	return DeviceSelfInstallCreateResult{OperationID: result.OperationID}, nil
}
