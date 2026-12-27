package policy

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	policyTransitionSchemaID       = "urn:brewmdm:protocol:policy-trust-transition:v2"
	policyTransitionSchemaRevision = "brewmdm.policy-trust-transition/v2"
)

// ErrSigningKeyConflict means the keys, or the number of Macs that depend on
// one, are not what the caller saw. Read them again before another attempt.
var ErrSigningKeyConflict = errors.New("policy signing keys are not as expected")

// ErrSigningKeyInUse means an enrolled Mac still holds the key.
var ErrSigningKeyInUse = errors.New("an enrolled Mac still holds the policy signing key")

// ErrSigningKeyMismatch means the wrapping key does not open the stored key.
var ErrSigningKeyMismatch = errors.New("the policy wrapping key does not open the active policy signing key")

// SigningKey describes one key by its public facts.
type SigningKey struct {
	Epoch       int64
	Fingerprint string
	State       string
	CreatedAt   time.Time
	RetiredAt   time.Time // zero until retired
	// Opens is false when the server cannot sign with the key: it is retired, or
	// the wrapping key does not open it.
	Opens bool
	// Macs is how many enrolled devices hold this key, in the agent or in its
	// script runner. A Mac whose two parts hold different keys counts for both.
	Macs int64
}

// SigningKeys lists every key, newest first.
type SigningKeys struct {
	Keys []SigningKey
	// MacsAbleToMove is how many enrolled Macs can follow a change of key. No
	// released agent can, and none says so to the server yet.
	MacsAbleToMove int64
}

// SigningKeys reads the keys for an actor who may read policy.
func (service *Service) SigningKeys(ctx context.Context, actor auth.Session) (SigningKeys, error) {
	if service == nil || service.pool == nil || service.keys == nil || ctx == nil {
		return SigningKeys{}, ErrPolicyUnavailable
	}
	var result SigningKeys
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := policyread.RequireRead(ctx, tx, actor, now); err != nil {
			return err
		}
		queries := policydb.New(tx)
		roots, err := queries.ListPolicySigningRoots(ctx)
		if err != nil {
			return err
		}
		result.Keys = make([]SigningKey, 0, len(roots))
		for _, root := range roots {
			macs, err := queries.CountPolicyMacsBySigningEpoch(ctx, root.Epoch)
			if err != nil {
				return err
			}
			key := SigningKey{
				Epoch: root.Epoch, Fingerprint: hex.EncodeToString(root.PublicKeyFingerprint), State: root.State,
				CreatedAt: root.CreatedAt.Time.UTC(), Macs: macs, Opens: service.opens(ctx, root),
			}
			if root.RetiredAt.Valid {
				key.RetiredAt = root.RetiredAt.Time.UTC()
			}
			result.Keys = append(result.Keys, key)
		}
		return ctx.Err()
	})
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return SigningKeys{}, ErrActivationForbidden
	}
	if err != nil {
		return SigningKeys{}, ErrPolicyUnavailable
	}
	return result, nil
}

func (service *Service) opens(ctx context.Context, stored policydb.PolicySigningRoot) bool {
	root, valid := sealedRoot(stored)
	if !valid || !stored.InstanceID.Valid {
		return false
	}
	_, err := openSigningRoot(ctx, service.keys, uuid.UUID(stored.InstanceID.Bytes), root)
	return err == nil
}

// CheckActiveSigningKey reports ErrSigningKeyMismatch when the wrapping key does
// not open the active key. An instance that has no key yet passes.
func CheckActiveSigningKey(ctx context.Context, tx pgx.Tx, keys WrappingKeyProvider) error {
	stored, err := policydb.New(tx).GetActivePolicySigningRoot(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrPolicyUnavailable
	}
	if opened := (&Service{keys: keys}).opens(ctx, stored); ctx.Err() != nil {
		return ErrPolicyUnavailable
	} else if !opened {
		return ErrSigningKeyMismatch
	}
	return nil
}

// ChangeSigningKey makes a new key active. The old key keeps signing for the
// Macs that hold it, so no Mac loses its policy.
//
// The old key signs the document that names the new one. When the old key does
// not open, no such document can exist and no Mac can follow. That is allowed
// only when leftBehind names the exact number of Macs on every key that does not
// open: an older key may be shut as well, and its Macs are cut off too. The
// sealed rows stay, in case the right wrapping key turns up.
func (service *Service) ChangeSigningKey(ctx context.Context, actor auth.Session, expectedEpoch int64, leftBehind *int64) error {
	return service.changeKeys(ctx, actor, func(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, who signingKeyActor) error {
		state, err := LockStateForUpdate(ctx, tx)
		if err != nil {
			return err
		}
		if expectedEpoch <= 0 || state.ActiveSigningEpoch != expectedEpoch {
			return ErrSigningKeyConflict
		}
		current, err := loadSigningRootForUpdate(ctx, queries, who.instance, expectedEpoch, signingRootActive)
		if err != nil {
			return err
		}
		currentKey, openErr := openSigningRoot(ctx, service.keys, who.instance, current)
		macs, err := service.macsLeftBehind(ctx, queries, expectedEpoch, openErr == nil)
		if err != nil {
			return err
		}
		if (openErr == nil) != (leftBehind == nil) || (leftBehind != nil && *leftBehind != macs) {
			return ErrSigningKeyConflict
		}
		next, err := generateSigningRoot(ctx, service.keys, who.instance, current.Epoch+1)
		if err != nil {
			return err
		}
		// Open the sealed copy, not the key just made: this is the copy that must
		// sign from now on.
		nextKey, err := openSigningRoot(ctx, service.keys, who.instance, next)
		if err != nil {
			return err
		}
		var document []byte
		if openErr == nil {
			document, err = signKeyChange(who.instance, policySigner{root: current, key: currentKey}, policySigner{root: next, key: nextKey})
			if err != nil {
				return err
			}
		}
		nextEpoch := expectedEpoch + 1
		for _, change := range []func() (int64, error){
			func() (int64, error) { return queries.SetPolicySigningRootRetiring(ctx, expectedEpoch) },
			func() (int64, error) {
				return 1, queries.InsertPolicySigningRoot(ctx, policydb.InsertPolicySigningRootParams{
					Epoch: nextEpoch, InstanceID: pgconv.UUID(who.instance), PublicKey: next.PublicKey, PublicKeyFingerprint: next.Fingerprint,
					WrappingKeyVersion: int64(next.WrappingKeyVersion), Nonce: next.Nonce, Ciphertext: next.Ciphertext, Tag: next.Tag, CreatedAt: pgconv.Timestamptz(who.now.UTC()),
				})
			},
			func() (int64, error) {
				return queries.MovePolicySigningEpoch(ctx, policydb.MovePolicySigningEpochParams{Epoch: nextEpoch, ExpectedEpoch: expectedEpoch})
			},
			func() (int64, error) {
				return 1, queries.InsertPolicyKeyChange(ctx, policydb.InsertPolicyKeyChangeParams{FromEpoch: expectedEpoch, ToEpoch: nextEpoch, Document: document, ChangedAt: pgconv.Timestamptz(who.now.UTC())})
			},
		} {
			if rows, err := change(); err != nil {
				return err
			} else if rows != 1 {
				return ErrSigningKeyConflict
			}
		}
		entry, err := audit.NewPolicySigningKeyChanged(who.fact(expectedEpoch, current.Fingerprint, macs), nextEpoch, next.Fingerprint, document != nil)
		if err != nil {
			return err
		}
		return service.appender.Append(ctx, tx, entry)
	})
}

// macsLeftBehind counts the Macs that a change leaves on an old key: those on
// the active key when it can sign, or else those on every key that does not
// open. The policy state is locked, so no Mac enrols meanwhile.
func (service *Service) macsLeftBehind(ctx context.Context, queries *policydb.Queries, active int64, signed bool) (int64, error) {
	if signed {
		return queries.CountPolicyMacsBySigningEpoch(ctx, active)
	}
	roots, err := queries.ListPolicySigningRoots(ctx)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, root := range roots {
		if root.State == signingRootRetired || service.opens(ctx, root) {
			continue
		}
		macs, err := queries.CountPolicyMacsBySigningEpoch(ctx, root.Epoch)
		if err != nil {
			return 0, err
		}
		total += macs
	}
	return total, ctx.Err()
}

// RetireSigningKey stops an old key signing and erases its private key. It is
// refused while any enrolled Mac holds the key, in the agent or in its script
// runner, because that part accepts no other key and would never get policy or
// scripts again. Revoking a Mac ends its claim. The key need not open: once no
// Mac holds it, no wrapping key makes it useful again.
func (service *Service) RetireSigningKey(ctx context.Context, actor auth.Session, epoch int64) error {
	return service.changeKeys(ctx, actor, func(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, who signingKeyActor) error {
		state, err := LockStateForUpdate(ctx, tx)
		if err != nil {
			return err
		}
		stored, err := queries.LockPolicySigningRoot(ctx, epoch)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPolicyNotFound
		}
		if err != nil {
			return err
		}
		macs, err := queries.CountPolicyMacsBySigningEpoch(ctx, epoch)
		if err != nil {
			return err
		}
		if stored.State != signingRootRetiring || epoch == state.ActiveSigningEpoch {
			return ErrSigningKeyConflict
		}
		if macs != 0 {
			return ErrSigningKeyInUse
		}
		if rows, err := queries.RetirePolicySigningRoot(ctx, policydb.RetirePolicySigningRootParams{Epoch: epoch, RetiredAt: pgconv.Timestamptz(who.now.UTC())}); err != nil {
			return err
		} else if rows != 1 {
			return ErrSigningKeyConflict
		}
		entry, err := audit.NewPolicySigningKeyRetired(who.fact(epoch, stored.PublicKeyFingerprint, macs))
		if err != nil {
			return err
		}
		return service.appender.Append(ctx, tx, entry)
	})
}

type signingKeyActor struct {
	instance, user, session, agentCredential uuid.UUID
	now                                      time.Time
}

func (who signingKeyActor) fact(epoch int64, fingerprint []byte, macs int64) audit.PolicySigningKey {
	return audit.PolicySigningKey{Actor: who.user, Session: who.session, AgentCredential: who.agentCredential, Epoch: epoch, Fingerprint: fingerprint, DevicesLeft: macs, At: who.now}
}

// changeKeys runs one change of the keys for an Owner or Admin. A person needs
// recent confirmation; an agent credential needs only its grant.
func (service *Service) changeKeys(ctx context.Context, actor auth.Session, change func(context.Context, pgx.Tx, *policydb.Queries, signingKeyActor) error) error {
	if service == nil || service.pool == nil || service.keys == nil || service.appender == nil || ctx == nil {
		return ErrPolicyUnavailable
	}
	user, session, err := auth.OperationIdentity(actor)
	if err != nil {
		return ErrActivationForbidden
	}
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := policydb.New(tx)
		who := signingKeyActor{user: user, session: session}
		if actor.AgentGrant != nil {
			who.agentCredential = actor.AgentGrant.TokenID
			who.instance, who.now, err = lockAgentOwnerAuthority(ctx, tx, queries, user, actor)
			if err != nil {
				return err
			}
		} else {
			row, err := queries.LockPolicyInstance(ctx)
			if err != nil {
				return err
			}
			if who.instance, _, err = policyInstance(row); err != nil {
				return err
			}
			if who.now, err = store.DatabaseNow(ctx, tx); err != nil {
				return err
			}
			if err := auth.RequireFreshNativeAdministrativeSession(ctx, tx, user, session, who.now); err != nil {
				return err
			}
		}
		if err := change(ctx, tx, queries, who); err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, who.instance.String())
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, auth.ErrSessionUnavailable), errors.Is(err, ErrActivationForbidden):
		return ErrActivationForbidden
	case errors.Is(err, ErrSigningKeyConflict):
		return ErrSigningKeyConflict
	case errors.Is(err, ErrSigningKeyInUse):
		return ErrSigningKeyInUse
	case errors.Is(err, ErrPolicyNotFound):
		return ErrPolicyNotFound
	default:
		return ErrPolicyUnavailable
	}
}

// signKeyChange builds the document a Mac follows from one key to the next and
// checks it as a Mac would.
func signKeyChange(instance uuid.UUID, current, next policySigner) ([]byte, error) {
	encode := base64.RawURLEncoding.EncodeToString
	change := protocol.PolicyTrustTransitionV2{
		SchemaID: policyTransitionSchemaID, ProtocolVersion: policyProtocolVersion, SchemaRevision: policyTransitionSchemaRevision,
		InstanceID: instance.String(), CurrentKeyEpoch: current.root.Epoch, CurrentKeyFingerprint: encode(current.root.Fingerprint),
		NextKeyEpoch: next.root.Epoch, NextPolicyRootPublicKey: encode(next.root.PublicKey), NextKeyFingerprint: encode(next.root.Fingerprint),
	}
	signed, err := protocol.BuildPolicyTrustTransitionSignedBytesV2(change)
	if err != nil {
		return nil, err
	}
	if change.RootSignature, err = signPolicyBytes(current.key, signed); err != nil {
		return nil, err
	}
	proof, err := protocol.BuildPolicyTrustTransitionNewKeyProofBytesV2(change)
	if err != nil {
		return nil, err
	}
	if change.NewKeyProof, err = signPolicyBytes(next.key, proof); err != nil {
		return nil, err
	}
	document, err := json.Marshal(change)
	if err != nil {
		return nil, err
	}
	decoded, err := protocol.DecodePolicyTrustTransitionTransportV2(document)
	if err != nil {
		return nil, err
	}
	if verified, err := protocol.VerifyPolicyTrustTransitionV2(encode(current.root.PublicKey), decoded); err != nil || !verified {
		return nil, ErrPolicyUnavailable
	}
	return document, nil
}
