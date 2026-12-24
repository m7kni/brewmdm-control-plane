package mirrorassignment

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestEffectiveStateClearedRefusesDelayedSelected(t *testing.T) {
	service := NewService(&memoryRepository{})
	digest := protocol.AssignmentDigestV1(assignmentJSON())
	selected := effectiveReportJSON("selected", "11111111-1111-4111-8111-111111111111", digest)
	cleared := effectiveReportJSON("cleared", "22222222-2222-4222-8222-222222222222", digest)

	if err := service.ReportEffective(context.Background(), testToken(), selected); err != nil {
		t.Fatalf("select: %v", err)
	}
	if err := service.ReportEffective(context.Background(), testToken(), cleared); err != nil {
		t.Fatalf("clear: %v", err)
	}
	delayedSelected := effectiveReportJSON("selected", "33333333-3333-4333-8333-333333333333", digest)
	if err := service.ReportEffective(context.Background(), testToken(), delayedSelected); !errors.Is(err, ErrConflict) {
		t.Fatalf("delayed selected error = %v, want %v", err, ErrConflict)
	}
}

func TestEventUUIDCannotCrossKinds(t *testing.T) {
	service := NewService(&memoryRepository{})
	digest := protocol.AssignmentDigestV1(assignmentJSON())
	id := "11111111-1111-4111-8111-111111111111"
	if err := service.ReportEffective(context.Background(), testToken(), effectiveReportJSON("selected", id, digest)); err != nil {
		t.Fatalf("effective report: %v", err)
	}
	if err := service.ReportReceipt(context.Background(), testToken(), receiptJSON(id, digest)); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-kind replay error = %v, want %v", err, ErrConflict)
	}
}

func TestEventUUIDCannotCrossInstances(t *testing.T) {
	events := map[string]StoredEvent{}
	eventID := "11111111-1111-4111-8111-111111111111"
	firstAssignment := storedTestAssignment(assignmentJSON())
	first := NewService(&memoryRepository{tx: &memoryTransaction{
		authority: defaultTestAuthority(), assignment: firstAssignment, events: events,
	}})
	if err := first.ReportEffective(context.Background(), testToken(), effectiveReportJSON("selected", eventID, firstAssignment.Digest)); err != nil {
		t.Fatalf("first instance report: %v", err)
	}

	secondInstance := "99999999-9999-4999-8999-999999999999"
	secondEndpoint := "88888888-8888-4888-8888-888888888888"
	secondRaw := bytes.ReplaceAll(assignmentJSON(), []byte("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"), []byte(secondInstance))
	secondAssignment := storedTestAssignment(secondRaw)
	secondReport := bytes.ReplaceAll(effectiveReportJSON("selected", eventID, secondAssignment.Digest), []byte("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"), []byte(secondInstance))
	secondReport = bytes.ReplaceAll(secondReport, []byte("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"), []byte(secondEndpoint))
	second := NewService(&memoryRepository{tx: &memoryTransaction{
		authority:  AgentAuthority{InstanceID: secondInstance, EndpointID: secondEndpoint, KeyID: "77777777-7777-4777-8777-777777777777"},
		assignment: secondAssignment,
		events:     events,
	}})
	if err := second.ReportEffective(context.Background(), testToken(), secondReport); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-instance replay error = %v, want %v", err, ErrConflict)
	}
}

func TestStaleAssignmentReportCannotBecomeSelected(t *testing.T) {
	stale := storedTestAssignment(assignmentJSON())
	currentID := "ffffffff-ffff-4fff-8fff-ffffffffffff"
	currentRaw := bytes.ReplaceAll(assignmentJSON(), []byte(stale.ID), []byte(currentID))
	currentRaw = bytes.ReplaceAll(currentRaw, []byte(`"assignmentRevision":7`), []byte(`"assignmentRevision":8`))
	current := StoredAssignment{Raw: currentRaw, Digest: protocol.AssignmentDigestV1(currentRaw), ID: currentID, Revision: 8}
	tx := &memoryTransaction{authority: defaultTestAuthority(), assignment: stale, current: current}
	service := NewService(&memoryRepository{tx: tx})

	if err := service.ReportEffective(context.Background(), testToken(), effectiveReportJSON("selected", "11111111-1111-4111-8111-111111111111", stale.Digest)); err != nil {
		t.Fatalf("historical report: %v", err)
	}
	if tx.state.Assignment.Revision == stale.Revision || tx.state.State == protocol.HomebrewMirrorEffectiveStateSelectedV1 {
		t.Fatalf("historical report projected state = %#v, want no stale selection", tx.state)
	}
}

func TestPublishMirrorAssignmentRevalidatesOwnerAndPersistsExactBytes(t *testing.T) {
	tx := &memoryTransaction{authority: defaultTestAuthority(), assignment: storedTestAssignment(assignmentJSON())}
	service := NewService(&memoryRepository{tx: tx})
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	targets := []string{"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}
	idempotencyDigest, requestFingerprint := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)

	if err := service.PublishMirrorAssignment(context.Background(), session, assignmentJSON(), targets, idempotencyDigest, requestFingerprint); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if tx.ownerSession != session {
		t.Fatalf("owner session = %#v, want %#v", tx.ownerSession, session)
	}
	if !bytes.Equal(tx.publication.Assignment.Raw, assignmentJSON()) || tx.publication.Assignment.Digest != protocol.AssignmentDigestV1(assignmentJSON()) || tx.publication.CreatedByOwnerUserID != session.UserID {
		t.Fatalf("publication = %#v, want exact assignment bytes and owner", tx.publication)
	}
	if len(tx.publication.EndpointIDs) != 1 || tx.publication.EndpointIDs[0] != targets[0] {
		t.Fatalf("publication targets = %v, want %v", tx.publication.EndpointIDs, targets)
	}
	if !bytes.Equal(tx.publication.IdempotencyDigest, idempotencyDigest) || !bytes.Equal(tx.publication.RequestFingerprint, requestFingerprint) {
		t.Fatalf("publication replay identity = %x/%x", tx.publication.IdempotencyDigest, tx.publication.RequestFingerprint)
	}
}

type memoryRepository struct{ tx *memoryTransaction }

func (repository *memoryRepository) WithinTransaction(_ context.Context, operation func(Transaction) error) error {
	if repository.tx == nil {
		repository.tx = &memoryTransaction{authority: defaultTestAuthority(), assignment: storedTestAssignment(assignmentJSON())}
	}
	return operation(repository.tx)
}

type memoryTransaction struct {
	authority    AgentAuthority
	assignment   StoredAssignment
	current      StoredAssignment
	state        EndpointState
	events       map[string]StoredEvent
	ownerSession auth.Session
	publication  Publication
}

func (m *memoryTransaction) AuthorizeOwner(_ context.Context, session auth.Session) (string, error) {
	m.ownerSession = session
	return session.UserID, nil
}
func (m *memoryTransaction) PublishAssignment(_ context.Context, publication Publication) error {
	m.publication = publication
	return nil
}

func (*memoryTransaction) WithdrawAssignment(context.Context, auth.Session, WithdrawalRequest) (Withdrawal, error) {
	return Withdrawal{}, ErrUnavailable
}

func (*memoryTransaction) ReadTarget(context.Context, auth.Session, string) (TargetStatus, error) {
	return TargetStatus{}, ErrUnavailable
}

func (*memoryTransaction) ObserveWithdrawalClear(context.Context, StoredEvent, StoredAssignment) error {
	return ErrUnavailable
}

func (m *memoryTransaction) AuthorizeAgent(context.Context, []byte) (AgentAuthority, error) {
	return m.authority, nil
}
func (m *memoryTransaction) CurrentAssignment(context.Context, string) (StoredAssignment, error) {
	if m.current.Revision != 0 {
		return m.current, nil
	}
	return m.assignment, nil
}
func (m *memoryTransaction) Assignment(context.Context, string, string, uint64) (StoredAssignment, error) {
	return m.assignment, nil
}
func (m *memoryTransaction) Event(_ context.Context, id string) (StoredEvent, bool, error) {
	value, ok := m.events[id]
	return value, ok, nil
}
func (m *memoryTransaction) RememberEvent(_ context.Context, event StoredEvent) error {
	if m.events == nil {
		m.events = map[string]StoredEvent{}
	}
	m.events[event.ID] = event
	return nil
}
func (m *memoryTransaction) EndpointState(context.Context, string, StoredAssignment) (EndpointState, error) {
	return m.state, nil
}
func (m *memoryTransaction) SaveEndpointState(_ context.Context, state EndpointState) error {
	m.state = state
	return nil
}

func testToken() []byte { return make([]byte, 32) }

func defaultTestAuthority() AgentAuthority {
	return AgentAuthority{InstanceID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", EndpointID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", KeyID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc"}
}

func storedTestAssignment(raw []byte) StoredAssignment {
	return StoredAssignment{Raw: raw, Digest: protocol.AssignmentDigestV1(raw), ID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Revision: 7}
}

func effectiveReportJSON(state, reportID, digest string) []byte {
	return []byte(`{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-effective-report:v1","protocolVersion":1,"reportId":"` + reportID + `","instanceId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","deviceId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","effectiveState":"` + state + `","assignmentId":"dddddddd-dddd-4ddd-8ddd-dddddddddddd","assignmentRevision":7,"materialisationPlanId":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee","materialisationPlanDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","assignmentDigest":"` + digest + `","transitionedAt":"2026-08-19T12:00:00Z"}`)
}

func assignmentJSON() []byte {
	return []byte(`{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-assignment:v1","protocolVersion":1,"instanceId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","assignmentId":"dddddddd-dddd-4ddd-8ddd-dddddddddddd","assignmentRevision":7,"materialisationPlanId":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee","materialisationPlanDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","configuration":{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-configuration:v1","protocolVersion":1,"apiBaseURL":"https://mirror.example.test/homebrew/api","artifactBaseURL":"https://mirror.example.test/homebrew/v2","packageKind":"formula","artifactDomainNoFallback":true,"publicAPIFallback":"forbidden","publicEgress":"forbidden","sourceBuildFallback":"forbidden"}}`)
}

func receiptJSON(receiptID, digest string) []byte {
	return []byte(`{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-assignment-receipt:v1","protocolVersion":1,"receiptId":"` + receiptID + `","instanceId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","deviceId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","assignmentId":"dddddddd-dddd-4ddd-8ddd-dddddddddddd","assignmentRevision":7,"materialisationPlanId":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee","materialisationPlanDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","assignmentDigest":"` + digest + `","retainedAt":"2026-08-19T12:00:00Z"}`)
}

type noAssignmentTransaction struct{ memoryTransaction }

func (noAssignmentTransaction) CurrentAssignment(context.Context, string) (StoredAssignment, error) {
	return StoredAssignment{}, ErrNoCurrentAssignment
}

type observingRepository struct{ closureErr error }

func (repository *observingRepository) WithinTransaction(_ context.Context, operation func(Transaction) error) error {
	tx := &noAssignmentTransaction{memoryTransaction{authority: defaultTestAuthority()}}
	repository.closureErr = operation(tx)
	return repository.closureErr
}

// The no-assignment sentinel must not escape the transaction closure, or the
// transaction is logged as failed for an ordinary outcome.
func TestResolveReturnsNoAssignmentAfterTransactionCommits(t *testing.T) {
	repository := &observingRepository{}
	raw, err := NewService(repository).Resolve(context.Background(), testToken())
	if !errors.Is(err, ErrNoCurrentAssignment) || raw != nil {
		t.Fatalf("Resolve = %q, %v, want the no-assignment sentinel", raw, err)
	}
	if repository.closureErr != nil {
		t.Fatalf("transaction closure returned %v, want nil so the transaction commits", repository.closureErr)
	}
}
