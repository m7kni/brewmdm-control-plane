package mirrormaterialization

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestAdmissionFailsClosedOnEveryStaleOrMismatchedDeliveryFact(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		mutate func(*admissionTestTransaction, *AdmissionRequest)
		reason string
	}{
		{name: "absent artefact", mutate: func(tx *admissionTestTransaction, _ *AdmissionRequest) { tx.materialisedFound = false }, reason: "no-materialisation-record"},
		{name: "queued target", mutate: func(tx *admissionTestTransaction, _ *AdmissionRequest) { tx.operation.TargetState = "queued" }, reason: "queued"},
		{name: "key mismatch", mutate: func(tx *admissionTestTransaction, _ *AdmissionRequest) {
			tx.operation.ActiveKeyID = "99999999-9999-4999-8999-999999999999"
		}, reason: "authority-key-mismatch"},
		{name: "authority version mismatch", mutate: func(tx *admissionTestTransaction, _ *AdmissionRequest) { tx.operation.AuthorityVersion++ }, reason: "authority-version-mismatch"},
		{name: "stale attempt id", mutate: func(_ *admissionTestTransaction, request *AdmissionRequest) {
			request.DeliveryAttemptID = "99999999-9999-4999-8999-999999999999"
		}, reason: "delivery-attempt-mismatch"},
		{name: "missing attempt", mutate: func(tx *admissionTestTransaction, _ *AdmissionRequest) { tx.operation.AttemptFound = false }, reason: "delivery-attempt-mismatch"},
		{name: "inactive attempt", mutate: func(tx *admissionTestTransaction, _ *AdmissionRequest) { tx.operation.AttemptState = "lease-lost" }, reason: "delivery-attempt-not-active"},
		{name: "offer mismatch", mutate: func(_ *admissionTestTransaction, request *AdmissionRequest) {
			request.OfferDigest = digest43("other-offer")
		}, reason: "offer-mismatch"},
		{name: "expired lease", mutate: func(tx *admissionTestTransaction, _ *AdmissionRequest) { tx.operation.LeaseExpiresAt = now }, reason: "lease-expired"},
		{name: "not eligible", mutate: func(tx *admissionTestTransaction, _ *AdmissionRequest) {
			tx.operation.NextEligibleAt = now.Add(time.Minute)
		}, reason: "not-eligible"},
		{name: "absent assignment", mutate: func(tx *admissionTestTransaction, _ *AdmissionRequest) { tx.assignmentFound = false }, reason: "no-current-assignment"},
		{name: "assignment mismatch", mutate: func(tx *admissionTestTransaction, _ *AdmissionRequest) {
			tx.assignment.Digest = digest43("other-assignment")
		}, reason: "assignment-mismatch"},
		{name: "server job mismatch", mutate: func(_ *admissionTestTransaction, request *AdmissionRequest) {
			request.MaterialisationJobDigest = digest43("other-job")
		}, reason: "artefact-mismatch"},
		{name: "stale materialisation", mutate: func(tx *admissionTestTransaction, _ *AdmissionRequest) { tx.materialised.ValidUntil = now }, reason: "stale"},
	}
	for _, candidate := range cases {
		t.Run(candidate.name, func(t *testing.T) {
			tx := newAdmissionTestTransaction(now)
			request := validAdmissionRequest()
			candidate.mutate(tx, &request)
			if err := NewService(admissionTestRepository{tx: tx}).AdmitArtifactOperation(context.Background(), testAgentDigest(), request); !errors.Is(err, ErrRefused) {
				t.Fatalf("admission error = %v, want fail-closed refusal", err)
			}
			if len(tx.decisions) != 1 || tx.decisions[0].Decision != "refused" || tx.decisions[0].Reason != candidate.reason {
				t.Fatalf("durable decisions = %#v, want one refused/%s decision", tx.decisions, candidate.reason)
			}
		})
	}
}

func TestAdmissionAllowsExactCurrentVerifiedMirrorArtefact(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	tx := newAdmissionTestTransaction(now)
	if err := NewService(admissionTestRepository{tx: tx}).AdmitArtifactOperation(context.Background(), testAgentDigest(), validAdmissionRequest()); err != nil {
		t.Fatalf("exact verified admission: %v", err)
	}
	if len(tx.decisions) != 1 || tx.decisions[0].Decision != "admitted" || tx.decisions[0].Reason != "verified" {
		t.Fatalf("durable decisions = %#v, want one admitted/verified decision", tx.decisions)
	}
}

// Database time sampled after every blocking read decides session validity:
// a session at or past either expiry is refused without a persisted decision.
func TestAdmissionRefusesSessionExpiredAtPostLockTime(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	for _, candidate := range []struct {
		name   string
		mutate func(*AgentAuthority)
	}{
		{name: "idle at now", mutate: func(authority *AgentAuthority) { authority.SessionIdleExpiresAt = now }},
		{name: "idle past", mutate: func(authority *AgentAuthority) { authority.SessionIdleExpiresAt = now.Add(-time.Nanosecond) }},
		{name: "absolute at now", mutate: func(authority *AgentAuthority) { authority.SessionAbsoluteExpiresAt = now }},
		{name: "absolute past", mutate: func(authority *AgentAuthority) { authority.SessionAbsoluteExpiresAt = now.Add(-time.Nanosecond) }},
		{name: "unread expiry", mutate: func(authority *AgentAuthority) { authority.SessionIdleExpiresAt = time.Time{} }},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			tx := newAdmissionTestTransaction(now)
			candidate.mutate(&tx.authority)
			err := NewService(admissionTestRepository{tx: tx}).AdmitArtifactOperation(context.Background(), testAgentDigest(), validAdmissionRequest())
			if !errors.Is(err, ErrUnauthorized) || len(tx.decisions) != 0 {
				t.Fatalf("admission = %v with decisions %#v, want ErrUnauthorized and none persisted", err, tx.decisions)
			}
		})
	}
}

func TestRecordMaterialisationDerivesVerifiedStateFromAuthenticatedReceipt(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	tx := &admissionTestTransaction{now: now, materialiserAuthority: MaterialiserAuthority{InstanceID: testUUID(1), CredentialID: testUUID(2)}}
	receipt := validReceiptForTest(now)
	tx.expectedReceipt = receipt
	if err := NewService(admissionTestRepository{tx: tx}).RecordMaterialisation(context.Background(), testMaterialiserToken(), receipt); err != nil {
		t.Fatalf("record authenticated receipt: %v", err)
	}
	if tx.stored.VerificationState != "verified" || tx.stored.MaterialiserCredentialID != testUUID(2) || tx.stored.RecordedAt.IsZero() || !tx.stored.VerifiedAt.Equal(tx.stored.RecordedAt) {
		t.Fatalf("stored record = %#v, want server-derived verified identity and time", tx.stored)
	}
}

func TestRecordMaterialisationRejectsForgedReceiptIdentity(t *testing.T) {
	receipt := validReceiptForTest(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	receipt.ServedArtefactSHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	tx := &admissionTestTransaction{}
	err := NewService(admissionTestRepository{tx: tx}).RecordMaterialisation(context.Background(), testMaterialiserToken(), receipt)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("forged receipt error = %v, want invalid input", err)
	}
	if tx.stored.ID != "" {
		t.Fatal("forged receipt reached storage")
	}
}

func TestAuthorizationStorageFailuresRemainUnavailable(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	t.Run("owner job creation", func(t *testing.T) {
		tx := &admissionTestTransaction{ownerAuthErr: ErrUnavailable}
		ownerID := testUUID(1)
		_, err := NewService(admissionTestRepository{tx: tx}).CreateMaterialisationJob(context.Background(), auth.Session{UserID: ownerID}, MaterialisationJobInput{
			AssignmentID: testUUID(2), AssignmentRevision: 1, AssignmentDigest: digest43("assignment"),
			MaterialisationPlanID: testUUID(3), MaterialisationDigest: digest43("plan"),
			FormulaName: "homebrew/core/example", BottleTag: "arm64_sonoma", UpstreamURL: "https://upstream.example/bottle",
			ArtefactSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", MirrorURL: "https://mirror.example/bottle",
		})
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("owner authorization storage error = %v, want unavailable", err)
		}
	})
	t.Run("materialiser receipt", func(t *testing.T) {
		tx := newAdmissionTestTransaction(now)
		tx.materialiserAuthErr = ErrUnavailable
		err := NewService(admissionTestRepository{tx: tx}).RecordMaterialisation(context.Background(), testMaterialiserToken(), validReceiptForTest(now))
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("materialiser authorization storage error = %v, want unavailable", err)
		}
	})
	t.Run("agent admission", func(t *testing.T) {
		tx := newAdmissionTestTransaction(now)
		tx.agentAuthErr = ErrUnavailable
		err := NewService(admissionTestRepository{tx: tx}).AdmitArtifactOperation(context.Background(), testAgentDigest(), validAdmissionRequest())
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("agent authorization storage error = %v, want unavailable", err)
		}
	})
}

func TestRevokeMaterialiserCredentialCarriesAuthenticatedOwnerIdentity(t *testing.T) {
	ownerID := testUUID(1)
	credentialID := testUUID(2)
	tx := &admissionTestTransaction{ownerID: ownerID}
	session := auth.Session{UserID: ownerID}
	if err := NewService(admissionTestRepository{tx: tx}).RevokeMaterialiserCredential(context.Background(), session, credentialID); err != nil {
		t.Fatalf("revoke owned credential: %v", err)
	}
	if tx.revokedCredentialID != credentialID || tx.revokedOwnerID != ownerID {
		t.Fatalf("revoke coordinates = credential %q owner %q, want %q %q", tx.revokedCredentialID, tx.revokedOwnerID, credentialID, ownerID)
	}
}

func validOfferRequest() OfferRequest {
	request := validAdmissionRequest()
	return OfferRequest{OperationID: request.OperationID, DeliveryAttemptID: request.DeliveryAttemptID, OfferDigest: request.OfferDigest, BottleTag: request.BottleTag}
}

func TestOfferReturnsTheExactAdmissibleTupleAndPersistsNothing(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	tx := newAdmissionTestTransaction(now)
	service := NewService(admissionTestRepository{tx: tx})
	offer, reason, err := service.OfferArtifactOperation(context.Background(), testAgentDigest(), validOfferRequest())
	if err != nil || reason != "" {
		t.Fatalf("offer = %v reason %q", err, reason)
	}
	if offer != validAdmissionRequest() {
		t.Fatalf("offer = %#v, want %#v", offer, validAdmissionRequest())
	}
	if len(tx.decisions) != 0 {
		t.Fatalf("offer persisted decisions %#v", tx.decisions)
	}
	// The lookup is keyed by the operation's own formula, the endpoint's
	// bottle tag and the current assignment, never by caller-supplied job ids.
	if len(tx.offerLookups) != 1 {
		t.Fatalf("offer lookups = %d", len(tx.offerLookups))
	}
	lookup := tx.offerLookups[0]
	if lookup.FormulaName != tx.operation.PackageIdentity || lookup.BottleTag != "arm64_sonoma" || lookup.AssignmentID != tx.assignment.ID ||
		lookup.AssignmentRevision != tx.assignment.Revision || lookup.AssignmentDigest != tx.assignment.Digest ||
		lookup.MaterialisationPlanID != tx.assignment.MaterialisationPlanID || lookup.MaterialisationDigest != tx.assignment.MaterialisationDigest ||
		lookup.MaterialisationJobID != "" {
		t.Fatalf("offer lookup = %#v", lookup)
	}
	// The offered tuple is admitted unchanged.
	if err := service.AdmitArtifactOperation(context.Background(), testAgentDigest(), offer); err != nil {
		t.Fatalf("admit offered tuple: %v", err)
	}
	if len(tx.decisions) != 1 || tx.decisions[0].Decision != "admitted" {
		t.Fatalf("decisions = %#v", tx.decisions)
	}
}

func TestOfferRefusesWithTheAdmissionReasonAndPersistsNothing(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		mutate  func(*admissionTestTransaction, *OfferRequest)
		reason  string
		lookups int
	}{
		{name: "no verified object", mutate: func(tx *admissionTestTransaction, _ *OfferRequest) { tx.materialisedFound = false }, reason: "no-materialisation-record", lookups: 1},
		{name: "queued target", mutate: func(tx *admissionTestTransaction, _ *OfferRequest) { tx.operation.TargetState = "queued" }, reason: "queued", lookups: 1},
		{name: "unknown operation", mutate: func(tx *admissionTestTransaction, _ *OfferRequest) { tx.operation = OperationAdmission{} }, reason: "operation-not-admissible", lookups: 0},
		{name: "cask operation", mutate: func(tx *admissionTestTransaction, _ *OfferRequest) { tx.operation.PackageKind = "cask" }, reason: "operation-not-admissible", lookups: 1},
		{name: "uninstall", mutate: func(tx *admissionTestTransaction, _ *OfferRequest) { tx.operation.CommandKind = "homebrew-uninstall" }, reason: "operation-not-admissible", lookups: 1},
		{name: "key mismatch", mutate: func(tx *admissionTestTransaction, _ *OfferRequest) {
			tx.operation.ActiveKeyID = "99999999-9999-4999-8999-999999999999"
		}, reason: "authority-key-mismatch", lookups: 1},
		{name: "stale attempt", mutate: func(_ *admissionTestTransaction, request *OfferRequest) {
			request.DeliveryAttemptID = "99999999-9999-4999-8999-999999999999"
		}, reason: "delivery-attempt-mismatch", lookups: 1},
		{name: "offer mismatch", mutate: func(_ *admissionTestTransaction, request *OfferRequest) {
			request.OfferDigest = digest43("other-offer")
		}, reason: "offer-mismatch", lookups: 1},
		{name: "expired lease", mutate: func(tx *admissionTestTransaction, _ *OfferRequest) { tx.operation.LeaseExpiresAt = now }, reason: "lease-expired", lookups: 1},
		{name: "no assignment", mutate: func(tx *admissionTestTransaction, _ *OfferRequest) { tx.assignmentFound = false }, reason: "no-current-assignment", lookups: 0},
		{name: "assignment not selected", mutate: func(tx *admissionTestTransaction, _ *OfferRequest) { tx.assignment.EffectiveState = "retained" }, reason: "assignment-not-selected", lookups: 1},
		{name: "stale object", mutate: func(tx *admissionTestTransaction, _ *OfferRequest) { tx.materialised.ValidUntil = now }, reason: "stale", lookups: 1},
		{name: "other bottle", mutate: func(_ *admissionTestTransaction, request *OfferRequest) { request.BottleTag = "x86_64_linux" }, reason: "artefact-mismatch", lookups: 1},
	}
	for _, candidate := range cases {
		t.Run(candidate.name, func(t *testing.T) {
			tx := newAdmissionTestTransaction(now)
			request := validOfferRequest()
			candidate.mutate(tx, &request)
			offer, reason, err := NewService(admissionTestRepository{tx: tx}).OfferArtifactOperation(context.Background(), testAgentDigest(), request)
			if !errors.Is(err, ErrRefused) || reason != candidate.reason || offer != (AdmissionRequest{}) {
				t.Fatalf("offer = %#v, %q, %v; want refused/%s", offer, reason, err, candidate.reason)
			}
			if len(tx.decisions) != 0 || len(tx.offerLookups) != candidate.lookups {
				t.Fatalf("decisions %#v lookups %d, want none and %d", tx.decisions, len(tx.offerLookups), candidate.lookups)
			}
		})
	}
}

func TestOfferRefusesAnExpiredSessionAndInvalidInput(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	tx := newAdmissionTestTransaction(now)
	tx.authority.SessionIdleExpiresAt = now
	if _, _, err := NewService(admissionTestRepository{tx: tx}).OfferArtifactOperation(context.Background(), testAgentDigest(), validOfferRequest()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired session offer = %v, want unauthorized", err)
	}
	for _, mutate := range []func(*OfferRequest){
		func(request *OfferRequest) { request.OperationID = "not-a-uuid" },
		func(request *OfferRequest) { request.OfferDigest = "short" },
		func(request *OfferRequest) { request.BottleTag = "" },
	} {
		request := validOfferRequest()
		mutate(&request)
		if _, _, err := NewService(admissionTestRepository{tx: newAdmissionTestTransaction(now)}).OfferArtifactOperation(context.Background(), testAgentDigest(), request); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("invalid offer %#v = %v", request, err)
		}
	}
}

func TestMaterialisationJobsUseTheProtocolAdmissionGrammar(t *testing.T) {
	valid := MaterialisationJobInput{
		AssignmentID: testUUID(2), AssignmentRevision: 1, AssignmentDigest: digest43("assignment"),
		MaterialisationPlanID: testUUID(3), MaterialisationDigest: digest43("plan"),
		FormulaName: "homebrew/core/wget", BottleTag: "arm64_tahoe", UpstreamURL: "https://upstream.example/bottle",
		ArtefactSHA256: testArtefactSHA, MirrorURL: "https://mirror.example/v2/homebrew/core/wget/blobs/sha256:" + testArtefactSHA,
	}
	if !validJobInput(valid) {
		t.Fatal("a fully qualified job was refused")
	}
	for name, mutate := range map[string]func(*MaterialisationJobInput){
		"bare formula name":   func(input *MaterialisationJobInput) { input.FormulaName = "wget" },
		"uppercase bottle":    func(input *MaterialisationJobInput) { input.BottleTag = "ARM64_tahoe" },
		"mirror without path": func(input *MaterialisationJobInput) { input.MirrorURL = "https://mirror.example" },
	} {
		input := valid
		mutate(&input)
		if validJobInput(input) {
			t.Fatalf("%s was accepted", name)
		}
	}
}

func newAdmissionTestTransaction(now time.Time) *admissionTestTransaction {
	request := validAdmissionRequest()
	return &admissionTestTransaction{
		authority:         AgentAuthority{InstanceID: testUUID(1), EndpointID: testUUID(2), KeyID: testUUID(3), AuthorityVersion: 7, SessionIdleExpiresAt: now.Add(time.Hour), SessionAbsoluteExpiresAt: now.Add(time.Hour)},
		assignment:        Assignment{ID: testUUID(4), Revision: 7, Digest: request.AssignmentDigest, MaterialisationPlanID: request.MaterialisationPlanID, MaterialisationDigest: request.MaterialisationDigest, EffectiveState: "selected"},
		assignmentFound:   true,
		operation:         OperationAdmission{Found: true, OperationExpiresAt: now.Add(time.Hour), CommandKind: "homebrew-install", PackageKind: "formula", PackageIdentity: request.FormulaName, TargetState: "offered", ActiveKeyID: testUUID(3), AuthorityVersion: 7, NextEligibleAt: now, CurrentDeliveryAttemptID: request.DeliveryAttemptID, AttemptFound: true, AttemptState: "offered", OfferDigest: request.OfferDigest, LeaseExpiresAt: now.Add(time.Hour)},
		materialised:      validMaterialisationRecordForTest(now),
		materialisedFound: true,
		now:               now,
	}
}

func validAdmissionRequest() AdmissionRequest {
	return AdmissionRequest{
		OperationID: testUUID(6), DeliveryAttemptID: testUUID(7), OfferDigest: digest43("offer"), MaterialisationJobID: testUUID(8), MaterialisationJobDigest: digest43("job"), AssignmentID: testUUID(4), AssignmentRevision: 7,
		AssignmentDigest: digest43("assignment"), MaterialisationPlanID: testUUID(5), MaterialisationDigest: digest43("plan"), FormulaName: "wget", BottleTag: "arm64_sonoma",
		ArtefactSHA256: testArtefactSHA, MirrorURL: testMirrorURL,
	}
}

func validMaterialisationRecordForTest(now time.Time) MaterialisationRecord {
	request := validAdmissionRequest()
	return MaterialisationRecord{ID: testUUID(8), ReceiptID: testUUID(9), MaterialisationJobID: request.MaterialisationJobID, MaterialisationJobDigest: request.MaterialisationJobDigest, ClaimLeaseID: testUUID(7), ClaimLeaseGeneration: 1, MaterialisationPlanID: request.MaterialisationPlanID, MaterialisationDigest: request.MaterialisationDigest, FormulaName: request.FormulaName, BottleTag: request.BottleTag, ArtefactSHA256: request.ArtefactSHA256, MirrorURL: request.MirrorURL, UpstreamURL: "https://upstream.example.test/bottle", UpstreamArtefactSHA256: request.ArtefactSHA256, ServedURL: request.MirrorURL, ServedArtefactSHA256: request.ArtefactSHA256, VerificationState: "verified", MaterialiserCredentialID: testUUID(2), RecordedAt: now.Add(-time.Minute), VerifiedAt: now.Add(-time.Minute), ValidUntil: now.Add(time.Hour)}
}

func validReceiptForTest(_ time.Time) MaterialisationReceipt {
	request := validAdmissionRequest()
	return MaterialisationReceipt{ID: testUUID(0), ReceiptID: testUUID(9), MaterialisationJobID: request.MaterialisationJobID, MaterialisationJobDigest: request.MaterialisationJobDigest, ClaimLeaseID: testUUID(7), ClaimLeaseGeneration: 1, MaterialisationPlanID: request.MaterialisationPlanID, MaterialisationDigest: request.MaterialisationDigest, FormulaName: request.FormulaName, BottleTag: request.BottleTag, ArtefactSHA256: request.ArtefactSHA256, MirrorURL: request.MirrorURL, UpstreamURL: "https://upstream.example.test/bottle", UpstreamArtefactSHA256: request.ArtefactSHA256, ServedURL: request.MirrorURL, ServedArtefactSHA256: request.ArtefactSHA256}
}

func digest43(value string) string {
	digest := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func testUUID(number byte) string {
	return "00000000-0000-4000-8000-00000000000" + string(rune('0'+number))
}

const (
	testArtefactSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testMirrorURL   = "https://mirror.example.test/v2/homebrew/core/wget/blobs/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func testAgentDigest() []byte {
	digest := sha256.Sum256([]byte("agent"))
	return digest[:]
}
func testMaterialiserToken() []byte { return []byte("01234567890123456789012345678901") }

type admissionTestRepository struct{ tx Transaction }

func (repository admissionTestRepository) WithinTransaction(_ context.Context, operation func(Transaction) error) error {
	return operation(repository.tx)
}

type admissionTestTransaction struct {
	authority             AgentAuthority
	assignment            Assignment
	assignmentFound       bool
	operation             OperationAdmission
	materialised          MaterialisationRecord
	materialisedFound     bool
	materialiserAuthority MaterialiserAuthority
	materialiserAuthErr   error
	agentAuthErr          error
	now                   time.Time
	decisions             []AdmissionDecision
	stored                MaterialisationRecord
	expectedReceipt       MaterialisationReceipt
	ownerID               string
	ownerAuthErr          error
	revokedCredentialID   string
	revokedOwnerID        string
	offerLookups          []AdmissionRequest
}

func (tx *admissionTestTransaction) AuthorizeOwnerStepUp(ctx context.Context, session auth.Session) (string, error) {
	return tx.AuthorizeOwner(ctx, session)
}

func (tx *admissionTestTransaction) AuthorizeOwner(context.Context, auth.Session) (string, error) {
	if tx.ownerAuthErr != nil {
		return "", tx.ownerAuthErr
	}
	if tx.ownerID == "" {
		return "", errors.New("not used")
	}
	return tx.ownerID, nil
}
func (tx *admissionTestTransaction) AgentCredentialExpiry(context.Context, auth.Session) (time.Time, bool, error) {
	return time.Time{}, false, errors.New("not used")
}
func (tx *admissionTestTransaction) CreateMaterialiserCredential(context.Context, string, []byte, string, time.Time) error {
	return errors.New("not used")
}
func (tx *admissionTestTransaction) RevokeMaterialiserCredential(_ context.Context, credentialID, ownerID string) error {
	tx.revokedCredentialID = credentialID
	tx.revokedOwnerID = ownerID
	return nil
}
func (tx *admissionTestTransaction) CreateMaterialisationJob(context.Context, MaterialisationJob) error {
	return errors.New("not used")
}
func (tx *admissionTestTransaction) AuthorizeMaterialiser(context.Context, []byte) (MaterialiserAuthority, error) {
	if tx.materialiserAuthErr != nil {
		return MaterialiserAuthority{}, tx.materialiserAuthErr
	}
	if tx.materialiserAuthority.CredentialID == "" {
		return MaterialiserAuthority{InstanceID: testUUID(1), CredentialID: testUUID(2)}, nil
	}
	return tx.materialiserAuthority, nil
}
func (*admissionTestTransaction) ReadMirrorPins(context.Context, MaterialiserAuthority, string) (MirrorPins, error) {
	return MirrorPins{}, errors.New("not used")
}
func (tx *admissionTestTransaction) ClaimMaterialisationJob(context.Context, MaterialiserAuthority, string, time.Time, time.Time) (MaterialisationJobClaim, error) {
	return MaterialisationJobClaim{}, errors.New("not used")
}
func (tx *admissionTestTransaction) StoreMaterialisation(_ context.Context, record MaterialisationRecord) error {
	expected := tx.expectedReceipt
	if expected.ID == "" || record.ID != expected.ID || record.ReceiptID != expected.ReceiptID ||
		record.MaterialisationJobID != expected.MaterialisationJobID || record.MaterialisationJobDigest != expected.MaterialisationJobDigest ||
		record.ClaimLeaseID != expected.ClaimLeaseID || record.ClaimLeaseGeneration != expected.ClaimLeaseGeneration ||
		record.MaterialisationPlanID != expected.MaterialisationPlanID || record.MaterialisationDigest != expected.MaterialisationDigest ||
		record.FormulaName != expected.FormulaName || record.BottleTag != expected.BottleTag || record.ArtefactSHA256 != expected.ArtefactSHA256 ||
		record.MirrorURL != expected.MirrorURL || record.UpstreamURL != expected.UpstreamURL || record.UpstreamArtefactSHA256 != expected.UpstreamArtefactSHA256 ||
		record.ServedURL != expected.ServedURL || record.ServedArtefactSHA256 != expected.ServedArtefactSHA256 || record.MaterialiserCredentialID != tx.materialiserAuthority.CredentialID {
		return ErrConflict
	}
	tx.stored = record
	return nil
}
func (tx *admissionTestTransaction) AuthorizeAgent(context.Context, []byte) (AgentAuthority, error) {
	return tx.authority, tx.agentAuthErr
}
func (tx *admissionTestTransaction) AdmissibleOperation(context.Context, string, AdmissionRequest) (OperationAdmission, error) {
	return tx.operation, nil
}
func (tx *admissionTestTransaction) CurrentAssignment(context.Context, string) (Assignment, bool, error) {
	return tx.assignment, tx.assignmentFound, nil
}
func (tx *admissionTestTransaction) FindMaterialisation(context.Context, AdmissionRequest) (MaterialisationRecord, bool, error) {
	return tx.materialised, tx.materialisedFound, nil
}
func (tx *admissionTestTransaction) FindOfferableMaterialisation(_ context.Context, request AdmissionRequest) (MaterialisationRecord, bool, error) {
	tx.offerLookups = append(tx.offerLookups, request)
	return tx.materialised, tx.materialisedFound, nil
}
func (*admissionTestTransaction) LockPolicyState(context.Context) error {
	return errors.New("unused grant surface")
}
func (*admissionTestTransaction) GrantSigningEpoch(context.Context, string) (int64, error) {
	return 0, errors.New("unused grant surface")
}
func (*admissionTestTransaction) SignAdmissionGrant(context.Context, int64, protocol.HomebrewMirrorArtefactAdmissionGrantV1) (string, error) {
	return "", errors.New("unused grant surface")
}
func (*admissionTestTransaction) LockAdmissionHistory(context.Context) error { return nil }
func (tx *admissionTestTransaction) DatabaseNow(context.Context) (time.Time, error) {
	return tx.now, nil
}
func (tx *admissionTestTransaction) RememberAdmission(_ context.Context, decision AdmissionDecision) error {
	tx.decisions = append(tx.decisions, decision)
	return nil
}
