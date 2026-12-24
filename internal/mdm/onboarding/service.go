package onboarding

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	ErrConflict    = errors.New("push onboarding conflicts with current state")
	ErrUnavailable = errors.New("push onboarding is unavailable")
)

// Coordinate identifies immutable custody material without exposing it.
type Coordinate struct {
	Reference      string
	VersionLocator string
}

// Custody owns instance push private keys and certificate material. No method
// returns private key bytes.
type Custody interface {
	GenerateAndStore(context.Context, uuid.UUID) (Coordinate, error)
	PublicKey(context.Context, Coordinate) (crypto.PublicKey, error)
	CreateCSR(context.Context, Coordinate) ([]byte, error)
	StoreCertificate(context.Context, uuid.UUID, Coordinate, []byte) (Coordinate, error)
}

type Pending struct {
	ID                uuid.UUID
	IdempotencyDigest [sha256.Size]byte
	Key               Coordinate
	CSRDER            []byte
	CSRDigest         [sha256.Size]byte
	CreatedAt         time.Time
}

type Credential struct{ Topic string }

type Repository interface {
	LookupPending(context.Context) (Pending, error)
	Start(context.Context, Pending) (Pending, error)
	// Complete locks the existing credential, compares its topic and writes the
	// final row in one PostgreSQL transaction. It invokes store while that
	// lock is held. A successful store followed by a failed transaction is an
	// explicit recoverable orphan: retry the same session and custody operation.
	Complete(context.Context, uuid.UUID, CertificateFacts, string, func(context.Context) (Coordinate, error)) error
}

// Service performs secret creation before the conditional database transition.
// Transaction-bound custody rolls back with that transition. When a custody
// adapter retains a key, the deterministic UUID makes retry reuse it.
type Service struct {
	custody Custody
	store   Repository
	signer  *SigningClient
	now     func() time.Time
}

func NewService(custody Custody, store Repository, signer *SigningClient) (*Service, error) {
	if custody == nil || store == nil || signer == nil {
		return nil, errors.New("push onboarding dependencies are required")
	}
	return &Service{custody: custody, store: store, signer: signer, now: time.Now}, nil
}

type StartResult struct {
	ID            uuid.UUID
	SignedRequest []byte
}

// Prepare persists the deterministic pending ceremony. Callers commit their
// transaction before Sign so a slow signer never holds the database lock.
func (service *Service) Prepare(ctx context.Context, idempotencyKey string) (Pending, error) {
	if service == nil || service.custody == nil || service.store == nil || service.signer == nil || !validIdempotencyKey(idempotencyKey) {
		return Pending{}, ErrConflict
	}
	digest := sha256.Sum256([]byte("brewmdm.mdm-push-onboarding.idempotency/v1\x00" + idempotencyKey))
	id := deterministicID(digest)
	key, err := service.custody.GenerateAndStore(ctx, id)
	if err != nil || !validCoordinate(key) {
		return Pending{}, ErrUnavailable
	}
	csr, err := service.custody.CreateCSR(ctx, key)
	if err != nil || len(csr) == 0 || len(csr) > MaxCSRBytes {
		return Pending{}, ErrUnavailable
	}
	pending, err := service.store.Start(ctx, Pending{ID: id, IdempotencyDigest: digest, Key: key, CSRDER: append([]byte(nil), csr...), CSRDigest: sha256.Sum256(csr), CreatedAt: service.now().UTC()})
	if err != nil {
		return Pending{}, classify(err)
	}
	if pending.ID != id || pending.IdempotencyDigest != digest || !validCoordinate(pending.Key) || len(pending.CSRDER) == 0 || len(pending.CSRDER) > MaxCSRBytes || pending.CSRDigest != sha256.Sum256(pending.CSRDER) {
		return Pending{}, ErrUnavailable
	}
	return pending, nil
}

// Sign sends the committed pending CSR only. It performs no custody or database action.
func (service *Service) Sign(ctx context.Context, pending Pending) (StartResult, error) {
	if service == nil {
		return StartResult{}, ErrConflict
	}
	return SignPending(ctx, service.signer, pending)
}

func SignPending(ctx context.Context, signer *SigningClient, pending Pending) (StartResult, error) {
	if signer == nil || pending.ID == uuid.Nil || len(pending.CSRDER) == 0 || len(pending.CSRDER) > MaxCSRBytes || pending.CSRDigest != sha256.Sum256(pending.CSRDER) {
		return StartResult{}, ErrConflict
	}
	artifact, err := signer.Sign(ctx, pending.CSRDER)
	if err != nil {
		return StartResult{}, err
	}
	return StartResult{ID: pending.ID, SignedRequest: artifact}, nil
}

func (service *Service) Start(ctx context.Context, idempotencyKey string) (StartResult, error) {
	pending, err := service.Prepare(ctx, idempotencyKey)
	if err != nil {
		return StartResult{}, err
	}
	return service.Sign(ctx, pending)
}

// Recover returns a signed portal artifact for the committed singleton without
// generating a key or changing custody state.
func (service *Service) Recover(ctx context.Context) (StartResult, error) {
	if service == nil || service.store == nil {
		return StartResult{}, ErrUnavailable
	}
	pending, err := service.store.LookupPending(ctx)
	if err != nil {
		return StartResult{}, classify(err)
	}
	return service.Sign(ctx, pending)
}

func (service *Service) Import(ctx context.Context, id uuid.UUID, pending Pending, certificate []byte, accountHint string) error {
	if service == nil || id == uuid.Nil || !validAccountHint(accountHint) || pending.ID != id || !validCoordinate(pending.Key) {
		return ErrConflict
	}
	publicKey, err := service.custody.PublicKey(ctx, pending.Key)
	if err != nil {
		return ErrUnavailable
	}
	facts, err := ParsePushCertificate(certificate, publicKey, service.now().UTC())
	if err != nil {
		return ErrConflict
	}
	if err := service.store.Complete(ctx, id, facts, accountHint, func(storeCtx context.Context) (Coordinate, error) {
		coordinate, storeErr := service.custody.StoreCertificate(storeCtx, id, pending.Key, facts.DER)
		if storeErr != nil || !validCoordinate(coordinate) {
			return Coordinate{}, ErrUnavailable
		}
		return coordinate, nil
	}); err != nil {
		return classify(err)
	}
	return nil
}

func deterministicID(digest [sha256.Size]byte) uuid.UUID {
	id, _ := uuid.FromBytes(digest[:16])
	id[6] = (id[6] & 0x0f) | 0x50
	id[8] = (id[8] & 0x3f) | 0x80
	return id
}
func validCoordinate(value Coordinate) bool {
	return value.Reference != "" && value.VersionLocator != ""
}
func validIdempotencyKey(value string) bool {
	if len(value) < 16 || len(value) > 512 {
		return false
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}
func validAccountHint(value string) bool {
	if len(value) == 0 || len(value) > 256 {
		return false
	}
	for _, r := range value {
		if r <= 0x1f || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	return true
}
func classify(err error) error {
	if errors.Is(err, ErrConflict) || errors.Is(err, ErrTopicChanged) {
		return err
	}
	return ErrUnavailable
}
