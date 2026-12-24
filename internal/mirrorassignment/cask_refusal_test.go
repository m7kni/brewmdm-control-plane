package mirrorassignment

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func TestPublishMirrorAssignmentFormulaEntersPublicationTransaction(t *testing.T) {
	repository := newPublicationSpyRepository()
	service := NewService(repository)

	if err := service.PublishMirrorAssignment(
		context.Background(),
		publicationTestSession(),
		assignmentJSON(),
		[]string{defaultTestAuthority().EndpointID},
		bytes.Repeat([]byte{0x31}, 32),
		bytes.Repeat([]byte{0x32}, 32),
	); err != nil {
		t.Fatalf("formula publication: %v", err)
	}
	if repository.calls != 1 {
		t.Fatalf("publication transaction calls = %d, want 1", repository.calls)
	}
	if len(repository.transaction.publication.Assignment.Raw) == 0 {
		t.Fatal("formula publication did not reach the publication transaction")
	}
}

func TestPublishMirrorAssignmentCaskConfigurationRefusesBeforeTransaction(t *testing.T) {
	raw := bytes.Replace(
		assignmentJSON(),
		[]byte(`"packageKind":"formula"`),
		[]byte(`"packageKind":"cask"`),
		1,
	)
	if bytes.Equal(raw, assignmentJSON()) {
		t.Fatal("cask fixture mutation did not change package kind")
	}
	repository := newPublicationSpyRepository()
	service := NewService(repository)

	err := service.PublishMirrorAssignment(
		context.Background(),
		publicationTestSession(),
		raw,
		[]string{defaultTestAuthority().EndpointID},
		bytes.Repeat([]byte{0x41}, 32),
		bytes.Repeat([]byte{0x42}, 32),
	)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("cask publication error = %v, want %v", err, ErrInvalidInput)
	}
	if repository.calls != 0 {
		t.Fatalf("cask publication transaction calls = %d, want 0", repository.calls)
	}
	if repository.transaction.ownerSession != (auth.Session{}) || len(repository.transaction.publication.Assignment.Raw) != 0 {
		t.Fatalf("cask publication changed transaction state = %#v", repository.transaction)
	}
}

type publicationSpyRepository struct {
	transaction *memoryTransaction
	calls       int
}

func newPublicationSpyRepository() *publicationSpyRepository {
	return &publicationSpyRepository{transaction: &memoryTransaction{
		authority:  defaultTestAuthority(),
		assignment: storedTestAssignment(assignmentJSON()),
	}}
}

func (repository *publicationSpyRepository) WithinTransaction(
	_ context.Context,
	operation func(Transaction) error,
) error {
	repository.calls++
	return operation(repository.transaction)
}

func publicationTestSession() auth.Session {
	return auth.Session{
		ID:     "11111111-1111-4111-8111-111111111111",
		UserID: "22222222-2222-4222-8222-222222222222",
		Scope:  auth.GeneralSession,
	}
}
