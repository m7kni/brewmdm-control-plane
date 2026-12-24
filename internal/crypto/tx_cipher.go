package crypto

import (
	"context"
	"crypto/rand"
	"sync/atomic"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
	"github.com/m7kni/brewmdm-protocol/go/wave4auth"
)

// TxCipherFactory has no database or resolver. Only already-resolved static keys
// may open the exact current envelope selected by a resource coordinator.
type TxCipherFactory struct {
	instanceID string
	instance   InstanceIdentity
	record     RecordIdentity
	keys       *StaticKeyCustody
}

func NewTxCipherFactory(instanceID string, keys *StaticKeyCustody) (*TxCipherFactory, error) {
	instance, err := ParseInstanceIdentity(instanceID)
	record, recordErr := ParseRecordIdentity(instanceID)
	if err != nil || recordErr != nil || keys == nil {
		return nil, ErrEnvelopeUnavailable
	}
	return &TxCipherFactory{instanceID: instanceID, instance: instance, record: record, keys: keys}, nil
}

// TxCipher authenticates ciphertext, not a current user or email-row selection.
// Plaintext DEKs exist only on each bounded operation's stack, cleared before
// return. A retained/copied handle therefore retains no plaintext DEK.
type TxCipher struct{ state *txCipherState }
type txCipherState struct {
	owner   *TxCipher
	factory *TxCipherFactory
	scope   *txentry.EnvelopeScope
	closed  atomic.Bool
}

func (f *TxCipherFactory) Open(ctx context.Context, scope *txentry.EnvelopeScope) (*TxCipher, error) {
	if f == nil || f.keys == nil {
		return nil, ErrEnvelopeUnavailable
	}
	c := &TxCipher{}
	c.state = &txCipherState{owner: c, factory: f, scope: scope}
	dek, err := c.openDEK(ctx, scope)
	clear(dek)
	if err != nil {
		c.Close()
		return nil, ErrEnvelopeUnavailable
	}
	return c, nil
}

func (c *TxCipher) valid(ctx context.Context, scope *txentry.EnvelopeScope) bool {
	return c != nil && c.state != nil && c.state.owner == c && !c.state.closed.Load() &&
		scope != nil && c.state.scope == scope && scope.Valid(ctx, c.state.factory.instanceID)
}

func (c *TxCipher) openDEK(ctx context.Context, scope *txentry.EnvelopeScope) ([]byte, error) {
	if !c.valid(ctx, scope) {
		return nil, ErrEnvelopeUnavailable
	}
	f := c.state.factory
	snapshot, err := scope.Snapshot(ctx, f.instanceID)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	// The scope has already checked positive widths; storedEnvelope independently
	// keeps the crypto domain's closed generation, AAD and material validation.
	stored, err := storedEnvelope(pgtype.UUID{Bytes: f.instance.bytes, Valid: true}, snapshot.DEKGeneration, snapshot.Revision,
		snapshot.WrappingKeyVersion, snapshot.AADVersion, snapshot.Nonce, snapshot.Ciphertext, snapshot.Tag)
	if err != nil || stored.InstanceID != f.instanceID {
		return nil, ErrEnvelopeUnavailable
	}
	envelope := stored.Envelope
	key, err := f.keys.WrappingKey(envelope.WrappingKeyVersion)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	defer clear(key.Material)
	if key.Version != envelope.WrappingKeyVersion || ValidateWrappingKey(key) != nil {
		return nil, ErrEnvelopeUnavailable
	}
	dek, err := OpenDEK(key.Material, f.instance, f.record, envelope)
	if err != nil || !c.valid(ctx, scope) {
		clear(dek)
		return nil, ErrEnvelopeUnavailable
	}
	return dek, nil
}

func (c *TxCipher) Close() {
	if c != nil && c.state != nil && c.state.owner == c {
		c.state.closed.Store(true)
	}
}

func boundedEmail(raw []byte) bool {
	return len(raw) > 0 && uint64(len(raw)) <= wave4auth.EmailMagicLinkV1CanonicalEmailAddressUTF8Bytes
}

// EmailBlindIndex derives an index; it does not validate email syntax/eligibility.
func (c *TxCipher) EmailBlindIndex(ctx context.Context, scope *txentry.EnvelopeScope, canonical []byte) ([32]byte, error) {
	if !boundedEmail(canonical) {
		return [32]byte{}, ErrEnvelopeUnavailable
	}
	dek, err := c.openDEK(ctx, scope)
	if err != nil {
		return [32]byte{}, err
	}
	defer clear(dek)
	index, err := EmailBlindIndex(dek, canonical)
	if err != nil || !c.valid(ctx, scope) {
		clear(index[:])
		return [32]byte{}, ErrEnvelopeUnavailable
	}
	return index, nil
}

// MDMDestructivePINDigest derives MDMDestructivePINDigest under the instance
// DEK opened in this scope.
func (c *TxCipher) MDMDestructivePINDigest(ctx context.Context, scope *txentry.EnvelopeScope, binding, pin []byte) ([32]byte, error) {
	if len(binding) == 0 || len(pin) == 0 {
		return [32]byte{}, ErrEnvelopeUnavailable
	}
	dek, err := c.openDEK(ctx, scope)
	if err != nil {
		return [32]byte{}, err
	}
	defer clear(dek)
	digest, err := MDMDestructivePINDigest(dek, binding, pin)
	if err != nil || !c.valid(ctx, scope) {
		clear(digest[:])
		return [32]byte{}, ErrEnvelopeUnavailable
	}
	return digest, nil
}

func (c *TxCipher) SealEmailIdentity(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, canonical []byte) (SealedEmailIdentity, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil || !boundedEmail(canonical) {
		return SealedEmailIdentity{}, ErrEnvelopeUnavailable
	}
	dek, err := c.openDEK(ctx, scope)
	if err != nil {
		return SealedEmailIdentity{}, err
	}
	defer clear(dek)
	sealed, err := sealEmailIdentity(rand.Reader, dek, c.state.factory.instance, record, canonical)
	if err != nil || !c.valid(ctx, scope) {
		clear(sealed.Ciphertext)
		return SealedEmailIdentity{}, ErrEnvelopeUnavailable
	}
	return sealed, nil
}

func (c *TxCipher) OpenEmailIdentity(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, sealed SealedEmailIdentity) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil || !boundedEmail(sealed.Ciphertext) || len(sealed.Nonce) != nonceBytes || len(sealed.Tag) != tagBytes {
		return nil, ErrEnvelopeUnavailable
	}
	dek, err := c.openDEK(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	plain, err := openEmailIdentity(dek, c.state.factory.instance, record, sealed)
	if err != nil || !c.valid(ctx, scope) {
		clear(plain)
		return nil, ErrEnvelopeUnavailable
	}
	return plain, nil
}
