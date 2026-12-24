package softwareupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// latestReceiptBodyBytes bounds a stored response, and so the receipt table's
// response_json check.
const latestReceiptBodyBytes uint64 = 8388608

// errLatestKeyReused is an Idempotency-Key that already completed a different
// request. It is a conflict, never a replay.
var errLatestKeyReused = fmt.Errorf("%w: the Idempotency-Key was already used for a different request", ErrLatestConflict)

// resolveReceipt is the replay identity of one re-resolution call: the digest
// binds the acting user and key (also the token for a bearer), and the
// fingerprint tells a different request apart from a repeat.
type resolveReceipt struct {
	actor       uuid.UUID
	digest      [sha256.Size]byte
	fingerprint [sha256.Size]byte
}

// receiptFor derives the replay identity. A request with no key has none; a key
// outside the Idempotency-Key bounds is invalid.
func receiptFor(actor uuid.UUID, session auth.Session, request LatestResolveRequest) (*resolveReceipt, error) {
	if request.Key == "" {
		return nil, nil
	}
	if len(request.Key) < 16 || len(request.Key) > 128 {
		return nil, ErrLatestRequestInvalid
	}
	type acknowledgement struct {
		Role                                   string
		Version, BeforeDeadline, AfterDeadline string
		Reason                                 string
	}
	// Keep the v1 order of the built-in roles so existing receipts still
	// replay. Append every other validated scope in a stable order.
	scopes := make([]string, 0, len(request.Acknowledgements))
	for _, role := range LatestRoles {
		if _, present := request.Acknowledgements[role]; present {
			scopes = append(scopes, role)
		}
	}
	defaultCount := len(scopes)
	for scope := range request.Acknowledgements {
		if !knownLatestRole(scope) {
			scopes = append(scopes, scope)
		}
	}
	slices.Sort(scopes[defaultCount:])
	canonical := make([]acknowledgement, 0, len(scopes))
	for _, scope := range scopes {
		ack := request.Acknowledgements[scope]
		canonical = append(canonical, acknowledgement{scope, ack.Version, ack.BeforeDeadline, ack.AfterDeadline, ack.Reason})
	}
	body, err := json.Marshal(canonical)
	if err != nil {
		return nil, err
	}
	return &resolveReceipt{
		actor:       actor,
		digest:      auth.OperationDigest(session, "brewmdm.mdm-update-latest.resolve.idempotency/v1\x00"+actor.String()+"\x00"+request.Key),
		fingerprint: sha256.Sum256(append([]byte("brewmdm.mdm-update-latest.resolve.request/v1\x00"), body...)),
	}, nil
}

// find returns the response stored under this receipt's key. A key stored for a
// different request is errLatestKeyReused.
func (r *resolveReceipt) find(ctx context.Context, tx pgx.Tx) (*LatestResolveResult, error) {
	var fingerprint, body []byte
	err := tx.QueryRow(ctx, `SELECT request_fingerprint,response_json FROM mdm_update_latest_resolve_receipts WHERE idempotency_digest=$1 AND actor_user_id=$2`, r.digest[:], r.actor).Scan(&fingerprint, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(fingerprint, r.fingerprint[:]) {
		return nil, errLatestKeyReused
	}
	if uint64(len(body)) > latestReceiptBodyBytes {
		return nil, errors.New("invalid stored enforce-latest receipt")
	}
	var result LatestResolveResult
	if err = json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// recordResolveReceipt stores the response under the key and returns the response that key
// answers with. When another call with the same key stored first, that call's
// response wins, so racing repeats return one body. A response too large for a
// receipt is returned without one: a repeat resolves again, which is the
// idempotent re-resolution it always was.
func (o *LatestOwner) recordResolveReceipt(ctx context.Context, receipt *resolveReceipt, result LatestResolveResult) (LatestResolveResult, error) {
	body, err := json.Marshal(result)
	if err != nil {
		return LatestResolveResult{}, err
	}
	if uint64(len(body)) > latestReceiptBodyBytes {
		return result, nil
	}
	winner := result
	err = o.run(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(ctx context.Context, tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_update_latest_resolve_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT (idempotency_digest) DO NOTHING`, receipt.digest[:], receipt.actor, receipt.fingerprint[:], body, now); err != nil {
			return err
		}
		stored, err := receipt.find(ctx, tx)
		if err != nil {
			return err
		}
		if stored == nil {
			return errors.New("enforce-latest receipt was not stored")
		}
		winner = *stored
		return nil
	})
	return winner, err
}

// resolveUnderKey runs a keyed re-resolution while holding the key's advisory
// lock, so repeats of one key run one at a time: a repeat that arrives while the
// first is in flight waits, then finds its receipt and replays it (or, for a
// different request, is refused) without resolving. The lock belongs to a
// transaction that does no other work, so it cannot outlive the call; if the
// server ends that transaction early the lock is lost, the inner cohort
// transactions stay committed, and recordResolveReceipt still makes one stored
// response the answer for the key.
//
// Once the call has the gate, its work no longer follows the request: a client
// that disconnects after the first cohort committed must not stop the rest or
// the receipt, or a retry under the same key would resolve again and report an
// acknowledgement as not applied. The work runs on a context that is not
// cancelled with the request, under its own bound, started only after the gate
// is held so that waiting behind another keyed call does not spend it.
func (o *LatestOwner) resolveUnderKey(ctx context.Context, session auth.Session, actor, sid uuid.UUID, request LatestResolveRequest, receipt *resolveReceipt) (LatestResolveResult, error) {
	select {
	case o.keyed <- struct{}{}:
		defer func() { <-o.keyed }()
	case <-ctx.Done():
		return LatestResolveResult{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		// Nothing has started: a client that is already gone costs nothing.
		return LatestResolveResult{}, err
	}
	// One transaction and at most one COMMIT-status query per cohort, plus
	// the check and receipt, each bounded by the protocol operation timeout.
	// The key gate therefore outlasts reconciliation as well as ordinary work.
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(2*len(LatestRoles)+2)*o.timeout)
	defer cancel()
	var result LatestResolveResult
	err := store.WithTx(work, o.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(work, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.update-latest.resolve/"+hex.EncodeToString(receipt.digest[:])); err != nil {
			return err
		}
		var err error
		result, err = o.resolve(work, session, actor, sid, request, receipt)
		return err
	})
	return result, err
}
