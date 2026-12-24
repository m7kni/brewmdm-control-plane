package catalogue

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

func TestClassifyAgentStoreErrorPreservesRetriableDeviceSessionFailures(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		err  error
	}{
		{name: "resolver serialization", err: device.ErrSessionRetriable},
		{name: "commit serialization", err: fmt.Errorf("commit transaction: %w", &pgconn.PgError{Code: "40001"})},
		{name: "commit deadlock", err: fmt.Errorf("commit transaction: %w", &pgconn.PgError{Code: "40P01"})},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := classifyAgentStoreError(test.err); !errors.Is(got, ErrDeviceRetriable) {
				t.Fatalf("classifyAgentStoreError(%v) = %v, want retriable device authority error", test.err, got)
			}
		})
	}
}

func TestClassifyAgentStoreErrorKeepsInvalidDeviceAuthorityUnauthorized(t *testing.T) {
	t.Parallel()
	if got := classifyAgentStoreError(ErrDeviceUnauthorized); !errors.Is(got, ErrDeviceUnauthorized) {
		t.Fatalf("classifyAgentStoreError() = %v, want unauthorized device authority error", got)
	}
}

func TestAgentSelfInstallDoesNotCreateOperationWithoutDeviceAuthority(t *testing.T) {
	t.Parallel()
	store := &agentCatalogueStoreFake{preflightErr: ErrDeviceUnauthorized}
	creator := &deviceSelfInstallCreatorFake{}
	service, err := NewAgentService(store, creator)
	if err != nil {
		t.Fatal(err)
	}

	_, err = service.SelfInstall(context.Background(), endpoint.SessionTokenDigest(bytes.Repeat([]byte{0x11}, 32)), validAgentSelfInstallInput())
	if !errors.Is(err, ErrDeviceUnauthorized) {
		t.Fatalf("SelfInstall() error = %v, want device authority failure", err)
	}
	if creator.calls != 0 {
		t.Fatalf("operation creator calls = %d, want zero", creator.calls)
	}
}

func TestAgentSelfInstallFailsClosedForCasks(t *testing.T) {
	t.Parallel()
	store := &agentCatalogueStoreFake{}
	creator := &deviceSelfInstallCreatorFake{}
	service, err := NewAgentService(store, creator)
	if err != nil {
		t.Fatal(err)
	}
	input := validAgentSelfInstallInput()
	input.Package.Kind = "cask"

	_, err = service.SelfInstall(context.Background(), endpoint.SessionTokenDigest(bytes.Repeat([]byte{0x11}, 32)), input)
	if !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("SelfInstall() error = %v, want closed cask denial", err)
	}
	if creator.calls != 0 {
		t.Fatalf("operation creator calls = %d, want zero", creator.calls)
	}
}

func TestAgentSelfInstallDoesNotCreateOperationWhenPolicyOrQuotaDenies(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		err  error
	}{{name: "active policy", err: ErrPolicyDenied}, {name: "in-flight quota", err: ErrQuotaExceeded}} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			creator := &deviceSelfInstallCreatorFake{}
			service, err := NewAgentService(&agentCatalogueStoreFake{preflightErr: test.err}, creator)
			if err != nil {
				t.Fatal(err)
			}
			_, err = service.SelfInstall(context.Background(), endpoint.SessionTokenDigest(bytes.Repeat([]byte{0x11}, 32)), validAgentSelfInstallInput())
			if !errors.Is(err, test.err) {
				t.Fatalf("SelfInstall() error = %v, want %v", err, test.err)
			}
			if creator.calls != 0 {
				t.Fatalf("operation creator calls = %d, want zero", creator.calls)
			}
		})
	}
}

func TestAgentSelfInstallInvokesOnlyTheClosedFormulaPipelineInput(t *testing.T) {
	t.Parallel()
	token := endpoint.SessionTokenDigest(bytes.Repeat([]byte{0x11}, 32))
	input := validAgentSelfInstallInput()
	creator := &deviceSelfInstallCreatorFake{}
	service, err := NewAgentService(&agentCatalogueStoreFake{}, creator)
	if err != nil {
		t.Fatal(err)
	}

	result, err := service.SelfInstall(context.Background(), token, input)
	if err != nil {
		t.Fatal(err)
	}
	if result.OperationID != "11111111-1111-4111-8111-111111111111" || creator.calls != 1 {
		t.Fatalf("result=%#v creator calls=%d", result, creator.calls)
	}
	if !bytes.Equal(creator.input.SessionTokenDigest, token) || creator.input.Package != input.Package || creator.input.LocalUser != input.LocalUser ||
		!bytes.Equal(creator.input.IdempotencyDigest, input.IdempotencyDigest) || !bytes.Equal(creator.input.RequestFingerprint, input.RequestFingerprint) {
		t.Fatalf("closed creator input = %#v, want exact authenticated formula mutation", creator.input)
	}
}

type agentCatalogueStoreFake struct {
	preflightCalls int
	preflightErr   error
}

func (fake *agentCatalogueStoreFake) Catalogue(context.Context, endpoint.SessionTokenDigest, AgentLocalUser) (AgentCatalogue, error) {
	return AgentCatalogue{}, nil
}
func (fake *agentCatalogueStoreFake) PreflightSelfInstall(context.Context, endpoint.SessionTokenDigest, AgentPackage) error {
	fake.preflightCalls++
	return fake.preflightErr
}
func (fake *agentCatalogueStoreFake) CreateRequest(context.Context, endpoint.SessionTokenDigest, AgentRequestInput) (Request, error) {
	return Request{}, nil
}

type deviceSelfInstallCreatorFake struct {
	calls int
	input DeviceSelfInstallCreateInput
}

func (fake *deviceSelfInstallCreatorFake) CreateDeviceSelfInstall(_ context.Context, input DeviceSelfInstallCreateInput) (DeviceSelfInstallCreateResult, error) {
	fake.calls++
	fake.input = input
	return DeviceSelfInstallCreateResult{OperationID: "11111111-1111-4111-8111-111111111111"}, nil
}

func validAgentSelfInstallInput() AgentSelfInstallInput {
	return AgentSelfInstallInput{
		Package:            AgentPackage{Kind: "formula", Identity: "homebrew/core/ripgrep"},
		LocalUser:          AgentLocalUser{UID: 501, AuditSessionID: 7},
		IdempotencyDigest:  bytes.Repeat([]byte{0x22}, 32),
		RequestFingerprint: bytes.Repeat([]byte{0x33}, 32),
	}
}
