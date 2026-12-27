// Package mirrormaterialization owns the customer-operated mirror receipt and
// endpoint artefact-operation admission boundary.
package mirrormaterialization

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	MaterialiserTokenBytes         = 32
	MaterialiserAudience           = "brewmdm.homebrew-mirror-materialiser/v1"
	materialiserCredentialLifetime = 24 * time.Hour
	materialisationJobLifetime     = 24 * time.Hour
	materialisationClaimLifetime   = 15 * time.Minute
)

var (
	ErrInvalidInput = errors.New("invalid mirror materialisation input")
	ErrUnauthorized = errors.New("mirror materialisation authority refused")
	ErrConflict     = errors.New("mirror materialisation state conflicts")
	ErrRefused      = errors.New("verified mirror artefact unavailable")
	ErrUnavailable  = errors.New("mirror materialisation storage unavailable")
)

type Repository interface {
	WithinTransaction(context.Context, func(Transaction) error) error
}

type Transaction interface {
	// AuthorizeOwner is routine Owner authority; AuthorizeOwnerStepUp adds
	// the passkey window for minting a credential (owner decision P4, #1550).
	AuthorizeOwner(context.Context, auth.Session) (string, error)
	AuthorizeOwnerStepUp(context.Context, auth.Session) (string, error)
	// AgentCredentialExpiry is when an authorised agent credential ends. A
	// browser session has no such limit: ok is false.
	AgentCredentialExpiry(context.Context, auth.Session) (expiresAt time.Time, ok bool, err error)
	CreateMaterialiserCredential(context.Context, string, []byte, string, time.Time) error
	RevokeMaterialiserCredential(context.Context, string, string) error
	CreateMaterialisationJob(context.Context, MaterialisationJob) error
	AuthorizeMaterialiser(context.Context, []byte) (MaterialiserAuthority, error)
	ReadMirrorPins(context.Context, MaterialiserAuthority, string) (MirrorPins, error)
	ClaimMaterialisationJob(context.Context, MaterialiserAuthority, string, time.Time, time.Time) (MaterialisationJobClaim, error)
	StoreMaterialisation(context.Context, MaterialisationRecord) error
	AuthorizeAgent(context.Context, []byte) (AgentAuthority, error)
	AdmissibleOperation(context.Context, string, AdmissionRequest) (OperationAdmission, error)
	CurrentAssignment(context.Context, string) (Assignment, bool, error)
	FindMaterialisation(context.Context, AdmissionRequest) (MaterialisationRecord, bool, error)
	FindOfferableMaterialisation(context.Context, AdmissionRequest) (MaterialisationRecord, bool, error)
	LockPolicyState(context.Context) error
	GrantSigningEpoch(context.Context, string) (int64, error)
	SignAdmissionGrant(context.Context, int64, protocol.HomebrewMirrorArtefactAdmissionGrantV1) (string, error)
	LockAdmissionHistory(context.Context) error
	DatabaseNow(context.Context) (time.Time, error)
	RememberAdmission(context.Context, AdmissionDecision) error
}

type Service struct{ repository Repository }

func NewService(repository Repository) *Service { return &Service{repository: repository} }

type MaterialiserCredential struct {
	ID        string
	Token     []byte
	ExpiresAt time.Time
}

type MaterialiserAuthority struct {
	InstanceID   string
	CredentialID string
}

type MaterialisationJobInput struct {
	AssignmentID          string
	AssignmentRevision    uint64
	AssignmentDigest      string
	MaterialisationPlanID string
	MaterialisationDigest string
	FormulaName           string
	BottleTag             string
	UpstreamURL           string
	ArtefactSHA256        string
	MirrorURL             string
}

type MaterialisationJob struct {
	MaterialisationJobInput
	ID                   string
	Digest               string
	CreatedByOwnerUserID string
	CreatedAt            time.Time
	ValidUntil           time.Time
}

type MaterialisationJobClaim struct {
	Job             MaterialisationJob
	LeaseID         string
	LeaseGeneration uint64
	LeaseExpiresAt  time.Time
}

type AgentAuthority struct {
	InstanceID       string
	EndpointID       string
	KeyID            string
	AuthorityVersion uint64
	// The session expiries as read under the session row lock, which the
	// transaction holds until it ends, so they cannot change under it.
	SessionIdleExpiresAt     time.Time
	SessionAbsoluteExpiresAt time.Time
}

// SessionLiveAt reports whether the agent session is still valid at now: a
// session at or past either expiry is refused.
func (authority AgentAuthority) SessionLiveAt(now time.Time) bool {
	return authority.SessionIdleExpiresAt.After(now) && authority.SessionAbsoluteExpiresAt.After(now)
}

type Assignment struct {
	ID                    string
	Revision              uint64
	Digest                string
	MaterialisationPlanID string
	MaterialisationDigest string
	EffectiveState        string
}

// MaterialisationReceipt is submitted by the customer-operated materialiser.
// Verification is derived only after the dedicated materialiser credential is
// authenticated and both upstream and served identity tuples match the
// requested plan object. There is intentionally no caller-controlled state.
type MaterialisationReceipt struct {
	ID                       string
	ReceiptID                string
	MaterialisationJobID     string
	MaterialisationJobDigest string
	ClaimLeaseID             string
	ClaimLeaseGeneration     uint64
	MaterialisationPlanID    string
	MaterialisationDigest    string
	FormulaName              string
	BottleTag                string
	ArtefactSHA256           string
	MirrorURL                string
	UpstreamURL              string
	UpstreamArtefactSHA256   string
	ServedURL                string
	ServedArtefactSHA256     string
}

type MaterialisationRecord struct {
	ID                       string
	ReceiptID                string
	MaterialisationJobID     string
	MaterialisationJobDigest string
	ClaimLeaseID             string
	ClaimLeaseGeneration     uint64
	MaterialisationPlanID    string
	MaterialisationDigest    string
	FormulaName              string
	BottleTag                string
	ArtefactSHA256           string
	MirrorURL                string
	UpstreamURL              string
	UpstreamArtefactSHA256   string
	ServedURL                string
	ServedArtefactSHA256     string
	VerificationState        string
	MaterialiserCredentialID string
	RecordedAt               time.Time
	VerifiedAt               time.Time
	ValidUntil               time.Time
}

type AdmissionRequest struct {
	OperationID              string
	DeliveryAttemptID        string
	OfferDigest              string
	MaterialisationJobID     string
	MaterialisationJobDigest string
	AssignmentID             string
	AssignmentRevision       uint64
	AssignmentDigest         string
	MaterialisationPlanID    string
	MaterialisationDigest    string
	FormulaName              string
	BottleTag                string
	ArtefactSHA256           string
	MirrorURL                string
}

// OfferRequest names the remote operation an endpoint holds and its own
// Homebrew bottle tag (protocol batch 2026-11-29 offer request).
type OfferRequest struct {
	OperationID       string
	DeliveryAttemptID string
	OfferDigest       string
	BottleTag         string
}

type OperationAdmission struct {
	Found                    bool
	OperationExpiresAt       time.Time
	CommandKind              string
	PackageKind              string
	PackageIdentity          string
	TargetState              string
	ActiveKeyID              string
	AuthorityVersion         uint64
	NextEligibleAt           time.Time
	CurrentDeliveryAttemptID string
	AttemptFound             bool
	AttemptState             string
	OfferDigest              string
	LeaseExpiresAt           time.Time
}

type AdmissionDecision struct {
	Request          AdmissionRequest
	EndpointID       string
	ActiveKeyID      string
	AuthorityVersion uint64
	Decision         string
	Reason           string
	DecidedAt        time.Time
	Grant            *admissionGrantAudit
}

type admissionGrantAudit struct {
	ID                  uuid.UUID
	SigningKeyEpoch     int64
	IssuedAt, ExpiresAt time.Time
	Digest              [sha256.Size]byte
}

func (service *Service) IssueMaterialiserCredential(ctx context.Context, session auth.Session) (MaterialiserCredential, error) {
	if service == nil || service.repository == nil || ctx == nil {
		return MaterialiserCredential{}, ErrInvalidInput
	}
	token := make([]byte, MaterialiserTokenBytes)
	if _, err := rand.Read(token); err != nil {
		return MaterialiserCredential{}, ErrUnavailable
	}
	credential := MaterialiserCredential{ID: uuid.NewString(), Token: token}
	err := service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		actor, err := tx.AuthorizeOwnerStepUp(ctx, session)
		if err != nil {
			return err
		}
		if actor == "" || actor != session.UserID {
			return ErrUnauthorized
		}
		now, err := tx.DatabaseNow(ctx)
		if err != nil {
			return ErrUnavailable
		}
		credential.ExpiresAt = now.UTC().Add(materialiserCredentialLifetime)
		if limit, ok, err := tx.AgentCredentialExpiry(ctx, session); err != nil {
			return ErrUnavailable
		} else if ok && limit.Before(credential.ExpiresAt) {
			credential.ExpiresAt = limit.UTC()
		}
		digest := sha256Digest(token)
		return tx.CreateMaterialiserCredential(ctx, credential.ID, digest[:], actor, credential.ExpiresAt)
	})
	if err != nil {
		return MaterialiserCredential{}, err
	}
	return credential, nil
}

func (service *Service) RevokeMaterialiserCredential(ctx context.Context, session auth.Session, credentialID string) error {
	if service == nil || service.repository == nil || ctx == nil || !canonicalid.Valid(credentialID) {
		return ErrInvalidInput
	}
	return service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		actor, err := tx.AuthorizeOwner(ctx, session)
		if err != nil {
			return err
		}
		if actor == "" || actor != session.UserID {
			return ErrUnauthorized
		}
		return tx.RevokeMaterialiserCredential(ctx, credentialID, actor)
	})
}

func (service *Service) CreateMaterialisationJob(ctx context.Context, session auth.Session, input MaterialisationJobInput) (MaterialisationJob, error) {
	if service == nil || service.repository == nil || ctx == nil || !validJobInput(input) {
		return MaterialisationJob{}, ErrInvalidInput
	}
	job := MaterialisationJob{MaterialisationJobInput: input, ID: uuid.NewString()}
	err := service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		actor, err := tx.AuthorizeOwner(ctx, session)
		if err != nil {
			return err
		}
		if actor == "" || actor != session.UserID {
			return ErrUnauthorized
		}
		now, err := tx.DatabaseNow(ctx)
		if err != nil || now.IsZero() {
			return ErrUnavailable
		}
		job.CreatedByOwnerUserID = actor
		job.CreatedAt = now.UTC()
		job.ValidUntil = job.CreatedAt.Add(materialisationJobLifetime)
		job.Digest = materialisationJobDigest(job)
		return tx.CreateMaterialisationJob(ctx, job)
	})
	return job, err
}

func (service *Service) ClaimMaterialisationJob(ctx context.Context, token []byte) (MaterialisationJobClaim, error) {
	if service == nil || service.repository == nil || ctx == nil || len(token) != MaterialiserTokenBytes {
		return MaterialisationJobClaim{}, ErrInvalidInput
	}
	var claim MaterialisationJobClaim
	err := service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		authority, err := tx.AuthorizeMaterialiser(ctx, token)
		if err != nil {
			return err
		}
		if authority.InstanceID == "" || !canonicalid.Valid(authority.CredentialID) {
			return ErrUnauthorized
		}
		now, err := tx.DatabaseNow(ctx)
		if err != nil || now.IsZero() {
			return ErrUnavailable
		}
		claim, err = tx.ClaimMaterialisationJob(ctx, authority, uuid.NewString(), now.UTC(), now.UTC().Add(materialisationClaimLifetime))
		return err
	})
	return claim, err
}

func (service *Service) RecordMaterialisation(ctx context.Context, token []byte, receipt MaterialisationReceipt) error {
	if service == nil || service.repository == nil || ctx == nil || len(token) != MaterialiserTokenBytes || !validReceipt(receipt) {
		return ErrInvalidInput
	}
	return service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		authority, err := tx.AuthorizeMaterialiser(ctx, token)
		if err != nil {
			return err
		}
		if authority.InstanceID == "" || !canonicalid.Valid(authority.CredentialID) {
			return ErrUnauthorized
		}
		now, err := tx.DatabaseNow(ctx)
		if err != nil || now.IsZero() {
			return ErrUnavailable
		}
		record := MaterialisationRecord{
			ID: receipt.ID, ReceiptID: receipt.ReceiptID, MaterialisationJobID: receipt.MaterialisationJobID,
			MaterialisationJobDigest: receipt.MaterialisationJobDigest, ClaimLeaseID: receipt.ClaimLeaseID,
			ClaimLeaseGeneration: receipt.ClaimLeaseGeneration, MaterialisationPlanID: receipt.MaterialisationPlanID,
			MaterialisationDigest: receipt.MaterialisationDigest, FormulaName: receipt.FormulaName,
			BottleTag: receipt.BottleTag, ArtefactSHA256: receipt.ArtefactSHA256, MirrorURL: receipt.MirrorURL,
			UpstreamURL: receipt.UpstreamURL, UpstreamArtefactSHA256: receipt.UpstreamArtefactSHA256,
			ServedURL: receipt.ServedURL, ServedArtefactSHA256: receipt.ServedArtefactSHA256,
			VerificationState: "verified", MaterialiserCredentialID: authority.CredentialID,
			RecordedAt: now.UTC(), VerifiedAt: now.UTC(),
		}
		return tx.StoreMaterialisation(ctx, record)
	})
}

// AdmitArtifactOperation repeats endpoint authority and evaluates every
// delivery fact in one transaction. A refusal is persisted before ErrRefused
// is returned, so fail-closed decisions are evidence rather than rollbacks.
func (service *Service) AdmitArtifactOperation(ctx context.Context, token []byte, request AdmissionRequest) error {
	_, err := service.admitArtifactOperation(ctx, token, request, false)
	return err
}

// GrantArtifactOperation returns a signed protocol grant only after the same
// admission evaluation and its corresponding audit row have committed.
func (service *Service) GrantArtifactOperation(ctx context.Context, token []byte, request AdmissionRequest) ([]byte, error) {
	return service.admitArtifactOperation(ctx, token, request, true)
}

func (service *Service) admitArtifactOperation(ctx context.Context, token []byte, request AdmissionRequest, signed bool) ([]byte, error) {
	if service == nil || service.repository == nil || ctx == nil || len(token) != sha256.Size || !validAdmission(request) {
		return nil, ErrInvalidInput
	}
	var refused bool
	var encoded []byte
	err := service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		if signed {
			// Policy fetch locks policy state before the device session. Keep
			// that order while pinning the signing keys through commit.
			if err := tx.LockPolicyState(ctx); err != nil {
				return err
			}
		}
		authority, err := tx.AuthorizeAgent(ctx, token)
		if err != nil {
			return err
		}
		if authority.InstanceID == "" || authority.EndpointID == "" || !canonicalid.Valid(authority.KeyID) || authority.AuthorityVersion == 0 {
			return ErrUnauthorized
		}
		operation, err := tx.AdmissibleOperation(ctx, authority.EndpointID, request)
		if err != nil {
			return err
		}
		assignment, assignmentFound, err := tx.CurrentAssignment(ctx, authority.EndpointID)
		if err != nil {
			return err
		}
		record, recordFound, err := tx.FindMaterialisation(ctx, request)
		if err != nil {
			return err
		}
		// Take the table lock the history INSERT needs before sampling time.
		// A wait on that lock must not turn an expired lease into an admission.
		if err := tx.LockAdmissionHistory(ctx); err != nil {
			return err
		}
		now, err := tx.DatabaseNow(ctx)
		if err != nil || now.IsZero() {
			return ErrUnavailable
		}
		// Reads and the history lock may wait past the session's expiry.
		// An expired session is an authentication failure, not an admission
		// decision, so nothing is persisted (#232 AC4).
		if !authority.SessionLiveAt(now.UTC()) {
			return ErrUnauthorized
		}
		decision := AdmissionDecision{Request: request, EndpointID: authority.EndpointID, ActiveKeyID: authority.KeyID, AuthorityVersion: authority.AuthorityVersion, Decision: "admitted", Reason: "verified", DecidedAt: now.UTC()}
		if reason := admissionRefusalReason(request, authority, operation, assignment, assignmentFound, record, recordFound, now.UTC()); reason != "" {
			decision.Decision, decision.Reason = "refused", reason
			refused = true
		} else if signed {
			epoch, epochErr := tx.GrantSigningEpoch(ctx, authority.EndpointID)
			if epochErr != nil {
				return epochErr
			}
			encoded, decision.Grant, err = mintAdmissionGrant(ctx, tx, epoch, request, authority, operation, record, now)
			if err != nil {
				return err
			}
		}
		return tx.RememberAdmission(ctx, decision)
	})
	if err != nil {
		return nil, err
	}
	if refused {
		return nil, ErrRefused
	}
	return encoded, nil
}

// OfferArtifactOperation resolves the exact admission tuple for the newest
// verified, unexpired materialisation of the operation's formula and the
// endpoint's bottle tag under its current selected assignment. It applies the
// same refusal rules as AdmitArtifactOperation at database time and persists
// nothing: the endpoint must still post the tuple to admission, which records
// the decision. A refusal returns ErrRefused with the reason admission would
// record.
func (service *Service) OfferArtifactOperation(ctx context.Context, token []byte, request OfferRequest) (AdmissionRequest, string, error) {
	if service == nil || service.repository == nil || ctx == nil || len(token) != 32 ||
		!canonicalid.Valid(request.OperationID) || !canonicalid.Valid(request.DeliveryAttemptID) || !validDigest43(request.OfferDigest) || !validCoordinate(request.BottleTag) {
		return AdmissionRequest{}, "", ErrInvalidInput
	}
	var offer AdmissionRequest
	var reason string
	err := service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		authority, err := tx.AuthorizeAgent(ctx, token)
		if err != nil {
			return err
		}
		if authority.InstanceID == "" || authority.EndpointID == "" || !canonicalid.Valid(authority.KeyID) || authority.AuthorityVersion == 0 {
			return ErrUnauthorized
		}
		probe := AdmissionRequest{OperationID: request.OperationID, DeliveryAttemptID: request.DeliveryAttemptID, OfferDigest: request.OfferDigest, BottleTag: request.BottleTag}
		operation, err := tx.AdmissibleOperation(ctx, authority.EndpointID, probe)
		if err != nil {
			return err
		}
		assignment, assignmentFound, err := tx.CurrentAssignment(ctx, authority.EndpointID)
		if err != nil {
			return err
		}
		probe.FormulaName = operation.PackageIdentity
		if assignmentFound {
			probe.AssignmentID, probe.AssignmentRevision, probe.AssignmentDigest = assignment.ID, assignment.Revision, assignment.Digest
			probe.MaterialisationPlanID, probe.MaterialisationDigest = assignment.MaterialisationPlanID, assignment.MaterialisationDigest
		}
		var record MaterialisationRecord
		recordFound := false
		if operation.Found && assignmentFound && validCoordinate(probe.FormulaName) {
			record, recordFound, err = tx.FindOfferableMaterialisation(ctx, probe)
			if err != nil {
				return err
			}
		}
		if recordFound {
			probe.MaterialisationJobID, probe.MaterialisationJobDigest = record.MaterialisationJobID, record.MaterialisationJobDigest
			probe.ArtefactSHA256, probe.MirrorURL = record.ArtefactSHA256, record.MirrorURL
		}
		now, err := tx.DatabaseNow(ctx)
		if err != nil || now.IsZero() {
			return ErrUnavailable
		}
		if !authority.SessionLiveAt(now.UTC()) {
			return ErrUnauthorized
		}
		reason = admissionRefusalReason(probe, authority, operation, assignment, assignmentFound, record, recordFound, now.UTC())
		offer = probe
		return nil
	})
	if err != nil {
		return AdmissionRequest{}, "", err
	}
	if reason != "" {
		return AdmissionRequest{}, reason, ErrRefused
	}
	return offer, "", nil
}

func admissionRefusalReason(request AdmissionRequest, authority AgentAuthority, operation OperationAdmission, assignment Assignment, assignmentFound bool, record MaterialisationRecord, recordFound bool, now time.Time) string {
	switch {
	case !operation.Found || !operation.OperationExpiresAt.After(now):
		return "operation-not-admissible"
	case operation.TargetState == "queued":
		return "queued"
	case operation.TargetState != "offered" && operation.TargetState != "acknowledged" && operation.TargetState != "running":
		return "operation-not-admissible"
	case operation.CommandKind != "homebrew-install" && operation.CommandKind != "homebrew-upgrade":
		return "operation-not-admissible"
	case operation.PackageKind != "formula" || operation.PackageIdentity != request.FormulaName:
		return "operation-not-admissible"
	case operation.ActiveKeyID != authority.KeyID:
		return "authority-key-mismatch"
	case operation.AuthorityVersion != authority.AuthorityVersion:
		return "authority-version-mismatch"
	case !operation.NextEligibleAt.IsZero() && operation.NextEligibleAt.After(now):
		return "not-eligible"
	case !operation.AttemptFound || operation.CurrentDeliveryAttemptID != request.DeliveryAttemptID:
		return "delivery-attempt-mismatch"
	case operation.AttemptState != "offered" && operation.AttemptState != "acknowledged" && operation.AttemptState != "running":
		return "delivery-attempt-not-active"
	case operation.OfferDigest != request.OfferDigest:
		return "offer-mismatch"
	case !operation.LeaseExpiresAt.After(now):
		return "lease-expired"
	case !assignmentFound:
		return "no-current-assignment"
	case assignment.EffectiveState != "selected":
		return "assignment-not-selected"
	case assignment.ID != request.AssignmentID || assignment.Revision != request.AssignmentRevision || assignment.Digest != request.AssignmentDigest:
		return "assignment-mismatch"
	case assignment.MaterialisationPlanID != request.MaterialisationPlanID || assignment.MaterialisationDigest != request.MaterialisationDigest:
		return "materialisation-plan-mismatch"
	case !recordFound:
		return "no-materialisation-record"
	case record.MaterialisationPlanID != request.MaterialisationPlanID || record.MaterialisationDigest != request.MaterialisationDigest ||
		record.MaterialisationJobID != request.MaterialisationJobID || record.MaterialisationJobDigest != request.MaterialisationJobDigest ||
		record.FormulaName != request.FormulaName || record.BottleTag != request.BottleTag || record.ArtefactSHA256 != request.ArtefactSHA256 || record.MirrorURL != request.MirrorURL:
		return "artefact-mismatch"
	case record.VerificationState != "verified" || record.VerifiedAt.IsZero():
		return "unverified"
	case record.VerifiedAt.After(now) || !record.ValidUntil.After(now):
		return "stale"
	default:
		return ""
	}
}

func validReceipt(receipt MaterialisationReceipt) bool {
	return canonicalid.Valid(receipt.ID) && canonicalid.Valid(receipt.ReceiptID) && canonicalid.Valid(receipt.MaterialisationJobID) && validDigest43(receipt.MaterialisationJobDigest) &&
		canonicalid.Valid(receipt.ClaimLeaseID) && receipt.ClaimLeaseGeneration > 0 && receipt.ClaimLeaseGeneration <= math.MaxInt64 && canonicalid.Valid(receipt.MaterialisationPlanID) && validDigest43(receipt.MaterialisationDigest) &&
		validCoordinate(receipt.FormulaName) && validCoordinate(receipt.BottleTag) && validSHA256(receipt.ArtefactSHA256) && validMirrorURL(receipt.MirrorURL) &&
		validMirrorURL(receipt.UpstreamURL) && validSHA256(receipt.UpstreamArtefactSHA256) && validMirrorURL(receipt.ServedURL) && validSHA256(receipt.ServedArtefactSHA256) &&
		receipt.ServedURL == receipt.MirrorURL && receipt.UpstreamURL != receipt.ServedURL && receipt.UpstreamArtefactSHA256 == receipt.ArtefactSHA256 && receipt.ServedArtefactSHA256 == receipt.ArtefactSHA256
}

func validRecord(record MaterialisationRecord) bool {
	return canonicalid.Valid(record.ID) && canonicalid.Valid(record.ReceiptID) && canonicalid.Valid(record.MaterialisationJobID) && validDigest43(record.MaterialisationJobDigest) &&
		canonicalid.Valid(record.ClaimLeaseID) && record.ClaimLeaseGeneration > 0 && record.ClaimLeaseGeneration <= math.MaxInt64 && canonicalid.Valid(record.MaterialisationPlanID) && validDigest43(record.MaterialisationDigest) &&
		validCoordinate(record.FormulaName) && validCoordinate(record.BottleTag) && validSHA256(record.ArtefactSHA256) && validMirrorURL(record.MirrorURL) &&
		validMirrorURL(record.UpstreamURL) && validSHA256(record.UpstreamArtefactSHA256) && validMirrorURL(record.ServedURL) && validSHA256(record.ServedArtefactSHA256) &&
		record.VerificationState == "verified" && canonicalid.Valid(record.MaterialiserCredentialID) && !record.RecordedAt.IsZero() && !record.VerifiedAt.IsZero() &&
		record.VerifiedAt.Equal(record.RecordedAt) && record.ServedURL == record.MirrorURL && record.UpstreamURL != record.ServedURL &&
		record.UpstreamArtefactSHA256 == record.ArtefactSHA256 && record.ServedArtefactSHA256 == record.ArtefactSHA256
}

func validAdmission(request AdmissionRequest) bool {
	return canonicalid.Valid(request.OperationID) && canonicalid.Valid(request.DeliveryAttemptID) && validDigest43(request.OfferDigest) && canonicalid.Valid(request.MaterialisationJobID) && validDigest43(request.MaterialisationJobDigest) && canonicalid.Valid(request.AssignmentID) && request.AssignmentRevision > 0 && validDigest43(request.AssignmentDigest) &&
		canonicalid.Valid(request.MaterialisationPlanID) && validDigest43(request.MaterialisationDigest) && validCoordinate(request.FormulaName) && validCoordinate(request.BottleTag) &&
		validSHA256(request.ArtefactSHA256) && validMirrorURL(request.MirrorURL)
}

func validJobInput(input MaterialisationJobInput) bool {
	// The formula, bottle tag and mirror URL use the protocol admission grammar
	// (protocol batch 2026-11-29) so that every job can later be offered to an
	// endpoint: the formula is the fully qualified identity an operation targets.
	return canonicalid.Valid(input.AssignmentID) && input.AssignmentRevision > 0 && input.AssignmentRevision <= math.MaxInt64 && validDigest43(input.AssignmentDigest) &&
		canonicalid.Valid(input.MaterialisationPlanID) && validDigest43(input.MaterialisationDigest) && protocol.ValidHomebrewMirrorArtefactFormulaNameV1(input.FormulaName) &&
		protocol.ValidHomebrewMirrorArtefactBottleTagV1(input.BottleTag) && validMirrorURL(input.UpstreamURL) && validSHA256(input.ArtefactSHA256) &&
		validMirrorURL(input.MirrorURL) && protocol.ValidHomebrewMirrorArtefactURLV1(input.MirrorURL) && input.UpstreamURL != input.MirrorURL
}

func materialisationJobDigest(job MaterialisationJob) string {
	hash := sha256.New()
	for _, value := range []string{"brewmdm.homebrew-mirror-materialisation-job/v1", job.ID, job.AssignmentID,
		strconv.FormatUint(job.AssignmentRevision, 10), job.AssignmentDigest, job.MaterialisationPlanID,
		job.MaterialisationDigest, job.FormulaName, job.BottleTag, job.UpstreamURL, job.ArtefactSHA256,
		job.MirrorURL, job.ValidUntil.UTC().Format(time.RFC3339Nano)} {
		_, _ = hash.Write([]byte(value))
		_, _ = hash.Write([]byte{0})
	}
	return base64.RawURLEncoding.EncodeToString(hash.Sum(nil))
}

func validDigest43(value string) bool {
	if len(value) != 43 {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'A' && character <= 'Z', character >= 'a' && character <= 'z', character >= '0' && character <= '9', character == '_', character == '-':
		default:
			return false
		}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		switch {
		case character >= '0' && character <= '9', character >= 'a' && character <= 'f':
		default:
			return false
		}
	}
	return true
}

func validCoordinate(value string) bool {
	if value == "" || len(value) > 255 || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if character <= 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func validMirrorURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Opaque == "" && parsed.Path != "" && parsed.RawQuery == "" && parsed.Fragment == "" &&
		parsed.String() == value && !strings.Contains(parsed.Host, "@")
}

func sha256Digest(value []byte) [32]byte {
	return sha256.Sum256(value)
}
