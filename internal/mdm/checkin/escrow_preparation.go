package checkin

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	nanomdm "github.com/micromdm/nanomdm/mdm"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

// EscrowPreparation binds immutable configuration, not permission or custody
// readiness. It deliberately has no dependency on the ADE bridge or live token.
type EscrowPreparation struct {
	owner    *EscrowPreparation
	pool     *pgxpool.Pool
	factory  *brewcrypto.TxCipherFactory
	instance string
}

func NewEscrowPreparation(pool *pgxpool.Pool, f *brewcrypto.TxCipherFactory, instanceID string) (*EscrowPreparation, error) {
	if pool == nil || !canonicalid.Valid(instanceID) || f.InstanceID() == "" || f.InstanceID() != instanceID {
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	p := &EscrowPreparation{pool: pool, factory: f, instance: instanceID}
	p.owner = p
	return p, nil
}
func (p *EscrowPreparation) configured() bool {
	return p != nil && p.owner == p && p.pool != nil && p.factory != nil && p.instance != "" && p.factory.InstanceID() == p.instance
}

// MatchesConfiguration is a pure exact pointer/byte match. It performs no I/O,
// clock/key/resource probe and confers no operation-time or delivery grant.
func (p *EscrowPreparation) MatchesConfiguration(pool *pgxpool.Pool, instanceID string) bool {
	return pool != nil && instanceID != "" && p.configured() && p.pool == pool && p.instance == instanceID
}

type escrowPurpose uint8

const (
	escrowInvalid escrowPurpose = iota
	escrowTokenUpdate
	escrowSetBootstrap
	escrowGetBootstrap
	escrowRTS
)

// No material accessor or transfer method exists. Future owned wrappers must
// supply their own authority, lock closure and confirmed outer-commit boundary.
type preparedEscrow struct {
	owner               *preparedEscrow
	preparation         *EscrowPreparation
	ctx                 context.Context
	purpose             escrowPurpose
	digest              [32]byte
	bundle              escrowBundle
	notBefore, notAfter time.Time
	lockedTx            pgx.Tx
	sealed              brewcrypto.SealedEndpointSecret
	material            *escrowMaterial
}
type preparedTokenUpdate struct {
	preparedEscrow
	request   *nanomdm.TokenUpdate
	candidate uuid.UUID
}
type preparedBootstrap struct {
	preparedEscrow
	set *nanomdm.SetBootstrapToken
	get *nanomdm.GetBootstrapToken
}
type preparedRTS struct {
	preparedEscrow
	request *ReturnToServiceRequest
}

// Value.Comparable checks dynamic values nested in interfaces as well as the
// outer type. Both operands must qualify before interface equality is safe.
func comparableEscrowContext(ctx context.Context) bool {
	v := reflect.ValueOf(ctx)
	if !v.IsValid() || !v.Comparable() {
		return false
	}
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !v.IsNil()
	default:
		return true
	}
}

// Cancellation erasure is bound to this one operation, not a reusable handle
// cache. Future same-package response construction must hold material.mu while
// reading plaintext; no material getter or output-transfer capability exists.
type escrowMaterial struct {
	mu              sync.Mutex
	closed          atomic.Bool
	stopCancel      func() bool
	done            chan struct{}
	bootstrap, wifi []byte
}

func (p *preparedEscrow) valid(ctx context.Context, purpose escrowPurpose) bool {
	return p != nil && p.owner == p && p.material != nil && !p.material.closed.Load() && p.preparation.configured() && p.purpose == purpose && purpose != escrowInvalid && comparableEscrowContext(ctx) && comparableEscrowContext(p.ctx) && ctx == p.ctx && ctx.Err() == nil
}
func (p *preparedEscrow) close() {
	if p != nil && p.owner == p && p.material != nil {
		p.material.close()
	}
}
func (m *escrowMaterial) close() {
	m.mu.Lock()
	if m.closed.Load() {
		m.mu.Unlock()
		return
	}
	clear(m.bootstrap)
	clear(m.wifi)
	m.bootstrap = nil
	m.wifi = nil
	stop := m.stopCancel
	m.stopCancel = nil
	m.closed.Store(true)
	close(m.done)
	m.mu.Unlock()
	if stop != nil {
		stop()
	}
}
func escrowRequestDigest(v any) ([32]byte, error) {
	raw, err := json.Marshal(v)
	defer clear(raw)
	return sha256.Sum256(raw), err
}
func (p *preparedTokenUpdate) valid(ctx context.Context) bool {
	if p == nil || !p.preparedEscrow.valid(ctx, escrowTokenUpdate) || p.request == nil {
		return false
	}
	d, e := escrowRequestDigest(p.request)
	return e == nil && d == p.digest
}
func (p *preparedBootstrap) valid(ctx context.Context) bool {
	if p == nil {
		return false
	}
	var request any
	switch p.purpose {
	case escrowSetBootstrap:
		if p.set == nil || p.get != nil {
			return false
		}
		request = p.set
	case escrowGetBootstrap:
		if p.get == nil || p.set != nil {
			return false
		}
		request = p.get
	default:
		return false
	}
	if !p.preparedEscrow.valid(ctx, p.purpose) {
		return false
	}
	d, e := escrowRequestDigest(request)
	return e == nil && d == p.digest
}
func (p *preparedRTS) valid(ctx context.Context) bool {
	if p == nil || !p.preparedEscrow.valid(ctx, escrowRTS) || p.request == nil {
		return false
	}
	d, e := escrowRequestDigest(p.request)
	return e == nil && d == p.digest
}

func (p *EscrowPreparation) prepareTokenUpdate(ctx context.Context, der []byte, m *nanomdm.TokenUpdate) (*preparedTokenUpdate, error) {
	if m == nil || m.Topic == "" || m.PushMagic == "" || len(m.Token) == 0 {
		return nil, ErrInvalidTokenUpdate
	}
	out := &preparedTokenUpdate{request: m}
	if err := p.prepare(ctx, der, &m.Enrollment, m, escrowTokenUpdate, m.UnlockToken, &out.preparedEscrow); err != nil {
		return nil, err
	}
	if !out.bundle.enrolment.present {
		out.candidate = uuid.New()
	}
	if !out.valid(ctx) {
		out.close()
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	return out, nil
}
func (p *EscrowPreparation) prepareSetBootstrap(ctx context.Context, der []byte, m *nanomdm.SetBootstrapToken) (*preparedBootstrap, error) {
	if m == nil || len(m.BootstrapToken.BootstrapToken) == 0 {
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	out := &preparedBootstrap{set: m}
	if err := p.prepare(ctx, der, &m.Enrollment, m, escrowSetBootstrap, m.BootstrapToken.BootstrapToken, &out.preparedEscrow); err != nil {
		return nil, err
	}
	if !out.valid(ctx) {
		out.close()
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	return out, nil
}
func (p *EscrowPreparation) prepareGetBootstrap(ctx context.Context, der []byte, m *nanomdm.GetBootstrapToken) (*preparedBootstrap, error) {
	if m == nil {
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	out := &preparedBootstrap{get: m}
	if err := p.prepare(ctx, der, &m.Enrollment, m, escrowGetBootstrap, nil, &out.preparedEscrow); err != nil {
		return nil, err
	}
	if !out.valid(ctx) {
		out.close()
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	return out, nil
}
func (p *EscrowPreparation) prepareRTS(ctx context.Context, der []byte, r *ReturnToServiceRequest) (*preparedRTS, error) {
	if r == nil {
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	e := nanomdm.Enrollment{UDID: r.UDID}
	out := &preparedRTS{request: r}
	if err := p.prepare(ctx, der, &e, r, escrowRTS, nil, &out.preparedEscrow); err != nil {
		return nil, err
	}
	if out.bundle.channel.Type != "device" || out.bundle.channel.UserChannelID != "" || !out.valid(ctx) {
		out.close()
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	return out, nil
}

func (p *EscrowPreparation) prepare(ctx context.Context, der []byte, e *nanomdm.Enrollment, request any, purpose escrowPurpose, input []byte, out *preparedEscrow) (err error) {
	out.owner = out
	out.material = &escrowMaterial{done: make(chan struct{})}
	defer func() {
		if err != nil {
			out.close()
		}
	}()
	if !p.configured() || !comparableEscrowContext(ctx) || ctx.Err() != nil {
		return mdmboundary.ErrEscrowUnavailable
	}
	if _, ok := ctx.Deadline(); !ok {
		return mdmboundary.ErrEscrowUnavailable
	}
	der = append([]byte(nil), der...)
	input = append([]byte(nil), input...)
	defer clear(input)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return mdmboundary.ErrEscrowUnavailable
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(e)
	if err != nil {
		return err
	}
	digest, err := escrowRequestDigest(request)
	if err != nil {
		return mdmboundary.ErrEscrowUnavailable
	}
	out.preparation = p
	out.ctx = ctx
	out.purpose = purpose
	out.digest = digest
	out.notBefore = cert.NotBefore
	out.notAfter = cert.NotAfter
	// All short reads commit/release before the separate resource transaction.
	// Explicit RC overrides a pool/server default, without altering global state.
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	out.bundle, err = fetchEscrowBundle(ctx, tx, channel, sha256.Sum256(der), purpose)
	if err == nil {
		err = tx.Commit(ctx)
	} else {
		_ = tx.Rollback(ctx)
	}
	// Commit failures must also release/close the transaction before entry.
	_ = tx.Rollback(ctx)
	if err != nil {
		return err
	}
	if out.bundle.envelope.InstanceID != p.instance {
		return mdmboundary.ErrEscrowUnavailable
	}
	// Snapshot and static cipher use only preloaded bytes in this fixed closure.
	err = txentry.WithinEnvelopeResources(ctx, p.pool, p.instance, func(scope *txentry.EnvelopeScope) error {
		snapshot, e := scope.Snapshot(ctx, p.instance)
		if e != nil || !reflect.DeepEqual(snapshot, out.bundle.envelope) {
			return mdmboundary.ErrEscrowUnavailable
		}
		cipher, e := p.factory.Open(ctx, scope)
		if e != nil {
			return e
		}
		defer cipher.Close()
		return authenticateEscrowBundle(ctx, cipher, scope, out, input)
	})
	if err != nil {
		return err
	}
	current, err := escrowRequestDigest(request)
	if err != nil || current != digest || !out.valid(ctx, purpose) {
		return mdmboundary.ErrEscrowUnavailable
	}
	out.material.mu.Lock()
	out.material.stopCancel = context.AfterFunc(ctx, out.close)
	out.material.mu.Unlock()
	if !out.valid(ctx, purpose) {
		return mdmboundary.ErrEscrowUnavailable
	}
	return nil
}
