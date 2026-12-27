// Package scriptwork signs the scripts each Mac may run now and records what the
// Mac reports. It serves devices only: an administrator writes, approves and
// assigns a script through internal/managedscript and internal/customattribute.
package scriptwork

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

var (
	// ErrInvalid is input that can never be accepted.
	ErrInvalid = errors.New("script work input is invalid")
	// ErrConflict is a known run ID with different bytes.
	ErrConflict = errors.New("script work run conflicts with a stored run")
	// ErrLimited is a run that a Mac may send again later.
	ErrLimited      = errors.New("script work storage for the day is full")
	ErrUnauthorized = errors.New("script work device is not authorised")
	ErrUnavailable  = errors.New("script work is unavailable")
)

const (
	lifetime     = time.Duration(protocol.ScriptWorkV1LifetimeMilliseconds) * time.Millisecond
	clockSkew    = time.Duration(protocol.ScriptWorkV1FutureSkewMilliseconds) * time.Millisecond
	uploadWindow = time.Duration(protocol.ScriptWorkV1ResultUploadMilliseconds) * time.Millisecond

	// A document is signed again halfway through its life. Additions wait until
	// the last one is a minute old. A withdrawal does not wait.
	refreshAfter  = lifetime / 2
	signingPeriod = time.Minute

	// The Mac's session can send results that no script made, so what one Mac may
	// store is bounded. spareRuns is how many runs of an entry may sit closer
	// together than its schedule allows: a Mac whose clock went back or whose
	// runner was reset starts one early. dailyBytes is what a runner can hold at
	// most, 256 results of the greatest size, so a Mac that was offline for weeks
	// can still send everything at once.
	spareRuns  = 2
	dailyBytes = 256 * int64(protocol.ScriptWorkV1RunBytes)
)

// Signer chooses the policy key for one Mac and signs one payload with the key at
// epoch. It joins the caller's transaction, which holds the policy state lock.
type Signer interface {
	ScriptWorkKey(ctx context.Context, tx pgx.Tx, device uuid.UUID) (epoch int64, hold string, err error)
	SignScriptWork(ctx context.Context, tx pgx.Tx, epoch int64, instanceID uuid.UUID, payload []byte) (string, error)
}

// Service is the device side of script work.
type Service struct {
	pool   *pgxpool.Pool
	signer Signer
	emails boundedOpener
}

func NewService(pool *pgxpool.Pool, signer Signer) *Service {
	return &Service{pool: pool, signer: signer}
}

// Document is the current signed envelope and the digest of its payload.
type Document struct {
	Envelope []byte
	Digest   string
}

// device is one authenticated Mac under the locks that policy delivery takes:
// policy state first, then endpoint, key and session. The policy state lock also
// keeps a signing key from retiring until the transaction ends.
type device struct {
	id        uuid.UUID
	instance  uuid.UUID
	epoch     int64 // the policy key the Mac's runner holds; only Work reads it.
	keyDigest [sha256.Size]byte
	now       time.Time
}

func (s *Service) withDevice(ctx context.Context, token endpoint.SessionTokenDigest, use func(pgx.Tx, device) error) error {
	if s == nil || s.pool == nil || s.signer == nil || ctx == nil || len(token) != sha256.Size {
		return ErrUnavailable
	}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var mac device
		if _, err := policy.LockStateForShare(ctx, tx); err != nil {
			return ErrUnavailable
		}
		session, err := deviceauthority.ResolveActiveSession(ctx, tx, token)
		if errors.Is(err, deviceauthority.ErrUnauthorized) {
			return ErrUnauthorized
		}
		if err != nil {
			return ErrUnavailable
		}
		if mac.id, err = canonicalid.Read(session.DeviceID); err != nil {
			return ErrUnavailable
		}
		var publicKey []byte
		if err := tx.QueryRow(ctx, `SELECT i.instance_id, k.public_key FROM brewmdm_instance_identity i, device_keys k
			WHERE i.singleton AND k.id=$1 AND k.device_id=$2 AND k.status='active'`, session.KeyID, mac.id).Scan(&mac.instance, &publicKey); err != nil {
			return ErrUnavailable
		}
		mac.keyDigest = sha256.Sum256(publicKey)
		if mac.now, err = store.DatabaseNow(ctx, tx); err != nil {
			return ErrUnavailable
		}
		return use(tx, mac)
	})
	for _, known := range []error{ErrInvalid, ErrConflict, ErrLimited, ErrUnauthorized} {
		if errors.Is(err, known) {
			return known
		}
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// current is the document a Mac holds now.
type current struct {
	id                 uuid.UUID
	epoch              int64
	issuedAt, signedAt time.Time
	content, digest    []byte
	payload            []byte
	signature          string
}

func (held current) document() (Document, error) {
	envelope, err := protocol.EncodeScriptWorkEnvelopeV1(held.payload, held.signature)
	if err != nil {
		return Document{}, ErrUnavailable
	}
	return Document{Envelope: envelope, Digest: base64.RawURLEncoding.EncodeToString(held.digest)}, nil
}

// Work returns the device's current document, signing a new one when its content
// or the Mac's key has changed, when it is half used, or when after shows that
// the Mac has seen a later one. It returns nil for a Mac that never had work, for
// a Mac whose agent has not reported a script runner, and for a Mac whose runner
// holds a key that may not sign. The device page gives the reason for the last.
//
// after is the newest issue time the Mac accepted, in milliseconds. A value too
// far ahead of the server means that the Mac's clock is wrong.
func (s *Service) Work(ctx context.Context, token endpoint.SessionTokenDigest, after *uint64) (*Document, error) {
	var answer *Document
	err := s.withDevice(ctx, token, func(tx pgx.Tx, mac device) error {
		var floor time.Time
		if after != nil {
			if *after > protocol.ScriptWorkV1MaximumInteger {
				return ErrInvalid
			}
			floor = time.UnixMilli(int64(*after)) // #nosec G115 -- bounded above.
			if floor.After(mac.now.Add(clockSkew)) {
				return ErrInvalid
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO script_work_devices (device_id,last_requested_at) VALUES ($1,$2)
			ON CONFLICT (device_id) DO UPDATE SET last_requested_at=excluded.last_requested_at`, mac.id, mac.now); err != nil {
			return ErrUnavailable
		}
		var err error
		if mac.epoch, _, err = s.signer.ScriptWorkKey(ctx, tx, mac.id); err != nil {
			return ErrUnavailable
		}
		if mac.epoch == 0 {
			return nil
		}
		var held *current
		var row current
		switch err := tx.QueryRow(ctx, `SELECT id,signing_key_epoch,issued_at,signed_at,content_digest,payload_digest,payload,signature
			FROM script_work_documents WHERE device_id=$1 AND superseded_at IS NULL`, mac.id).Scan(&row.id, &row.epoch, &row.issuedAt, &row.signedAt, &row.content, &row.digest, &row.payload, &row.signature); {
		case err == nil:
			held = &row
		case !errors.Is(err, pgx.ErrNoRows):
			return ErrUnavailable
		}
		// Evaluate pending candidates once per fetch so delivery rechecks,
		// deferral counters and handoff audit events never double-run when a
		// cached document needs withdrawal renewal.
		candidates, err := s.candidates(ctx, tx, mac.id)
		if err != nil {
			return err
		}
		due := held == nil || mac.now.Sub(held.signedAt) >= signingPeriod
		if !due {
			if due, err = s.withdrawnCandidates(ctx, tx, held.id, candidates); err != nil {
				return err
			}
		}
		if due {
			next, err := s.renewWithCandidates(ctx, tx, mac, held, floor, candidates)
			if err != nil {
				return err
			}
			held = next
		}
		// A document for another key waits for its replacement: the Mac would
		// refuse it.
		if held == nil || held.epoch != mac.epoch {
			return nil
		}
		document, err := held.document()
		if err != nil {
			return err
		}
		// The selected document may predate a request or have left it out.
		pending := make(map[string]managedscript.Handoff)
		for _, item := range candidates {
			if len(item.handoff) != 0 {
				pending[item.entry.EntryID] = item.handoff
			}
		}
		if err := managedscript.RecordHandoffs(ctx, tx, held.id, pending); err != nil {
			return ErrUnavailable
		}
		answer = &document
		return nil
	})
	if err != nil {
		return nil, err
	}
	return answer, nil
}

// SetStatus stores what the runner last recorded about itself. It is also how
// the server learns that this Mac has a runner.
func (s *Service) SetStatus(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) error {
	if _, err := protocol.DecodeScriptWorkStatusV1(raw); err != nil {
		return ErrInvalid
	}
	return s.withDevice(ctx, token, func(tx pgx.Tx, mac device) error {
		if _, err := tx.Exec(ctx, `INSERT INTO script_work_devices (device_id,status,status_at) VALUES ($1,$2::text::jsonb,$3)
			ON CONFLICT (device_id) DO UPDATE SET status=excluded.status, status_at=excluded.status_at`, mac.id, string(raw), mac.now); err != nil {
			return ErrUnavailable
		}
		return nil
	})
}
