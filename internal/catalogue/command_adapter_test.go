package catalogue

import (
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

func TestCommandDeviceSelfInstallCreatorMapsOnlyTheFrozenCommandSeam(t *testing.T) {
	input := DeviceSelfInstallCreateInput{
		SessionTokenDigest: endpoint.SessionTokenDigest(make([]byte, 32)),
		Package:            AgentPackage{Kind: "formula", Identity: "homebrew/core/jq"},
		LocalUser:          AgentLocalUser{UID: 501, AuditSessionID: 7},
		IdempotencyDigest:  endpoint.IdempotencyDigest(make([]byte, 32)),
		RequestFingerprint: endpoint.RequestFingerprint(make([]byte, 32)),
	}
	fake := &deviceSelfServiceCommandFake{result: command.DeviceSelfServiceCreateResult{OperationID: "11111111-1111-4111-8111-111111111111"}}
	creator := &CommandDeviceSelfInstallCreator{command: fake}
	result, err := creator.CreateDeviceSelfInstall(context.Background(), input)
	if err != nil || result.OperationID != fake.result.OperationID {
		t.Fatalf("CreateDeviceSelfInstall() = (%#v, %v)", result, err)
	}
	if fake.input.SessionTokenDigest == nil || fake.input.Target.Kind != "formula" || fake.input.Target.Identity != input.Package.Identity || fake.input.RequesterLocalUID != 501 || fake.input.RequesterAuditSessionID != 7 {
		t.Fatalf("command input = %#v", fake.input)
	}

	for commandErr, want := range map[error]error{
		command.ErrUnauthorized:      ErrDeviceUnauthorized,
		command.ErrPolicyDenied:      ErrPolicyDenied,
		command.ErrQuotaExceeded:     ErrQuotaExceeded,
		command.ErrInvalid:           ErrInvalidRequest,
		command.ErrConflict:          ErrConflict,
		errors.New("storage detail"): ErrUnavailable,
	} {
		fake.err = commandErr
		if _, err := creator.CreateDeviceSelfInstall(context.Background(), input); !errors.Is(err, want) {
			t.Errorf("command error %v mapped to %v, want %v", commandErr, err, want)
		}
	}
}

type deviceSelfServiceCommandFake struct {
	input  command.DeviceSelfServiceCreateInput
	result command.DeviceSelfServiceCreateResult
	err    error
}

func (fake *deviceSelfServiceCommandFake) CreateDeviceSelfService(_ context.Context, input command.DeviceSelfServiceCreateInput) (command.DeviceSelfServiceCreateResult, error) {
	fake.input = input
	return fake.result, fake.err
}
