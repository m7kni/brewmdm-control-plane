package crypto_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/wave4auth"
)

const cipherRecord = "123e4567-e89b-42d3-a456-426614174088"

type cipherFixture struct {
	h             *testdb.Harness
	ctx           context.Context
	cancel        context.CancelFunc
	pool          *pgxpool.Pool
	instance, app string
	key           brewcrypto.WrappingKey
	keys          *brewcrypto.StaticKeyCustody
	factory       *brewcrypto.TxCipherFactory
	manager       *brewcrypto.InstanceDEKManager
	dek, plain    []byte
	sealed        brewcrypto.SealedEmailIdentity
	index         [32]byte
}

func newCipherFixture(t *testing.T, maxConns int32) *cipherFixture {
	t.Helper()
	h := testdb.StartEmpty(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	f := &cipherFixture{h: h, ctx: ctx, cancel: cancel, app: "txcipher-" + uuid.NewString(), dek: bytes.Repeat([]byte{0x62}, brewcrypto.KeyBytes), plain: []byte("native@example.test"), key: brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x41}, brewcrypto.KeyBytes)}}
	t.Cleanup(func() {
		cancel()
		if f.pool != nil {
			f.pool.Close()
		}
		clear(f.dek)
	})
	applyCryptoSchema(ctx, t, h)
	cfg := h.ApplicationPool().Config().Copy()
	cfg.MaxConns = maxConns
	cfg.ConnConfig.RuntimeParams["application_name"] = f.app
	var err error
	f.pool, err = pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.pool.QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&f.instance); err != nil {
		t.Fatal(err)
	}
	f.keys, err = brewcrypto.NewStaticKeyCustody(f.key)
	if err != nil {
		t.Fatal(err)
	}
	instance, _ := brewcrypto.ParseInstanceIdentity(f.instance)
	record, _ := brewcrypto.ParseRecordIdentity(f.instance)
	envelope, err := brewcrypto.SealDEK(rand.Reader, f.key.Material, instance, record, brewcrypto.InitialDEKGeneration, 1, f.dek)
	if err != nil {
		t.Fatal(err)
	}
	if err = brewcrypto.NewEnvelopeStore(f.pool).Initialize(ctx, f.instance, envelope); err != nil {
		t.Fatal(err)
	}
	f.manager, err = brewcrypto.NewInstanceDEKManager(f.instance, brewcrypto.NewEnvelopeStore(f.pool), f.keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.sealed, err = f.manager.SealEmailIdentity(ctx, cipherRecord, f.plain)
	if err != nil {
		t.Fatal(err)
	}
	// Independently prepared fixture, before the coordinator or its cipher exists.
	f.index, err = brewcrypto.EmailBlindIndex(f.dek, f.plain)
	if err != nil {
		t.Fatal(err)
	}
	f.factory, err = brewcrypto.NewTxCipherFactory(f.instance, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *cipherFixture) open(scope *txentry.EnvelopeScope) error {
	c, err := f.factory.Open(f.ctx, scope)
	if err != nil {
		return err
	}
	defer c.Close()
	plain, err := c.OpenEmailIdentity(f.ctx, scope, cipherRecord, f.sealed)
	defer clear(plain)
	if err != nil || !bytes.Equal(plain, f.plain) {
		return errors.New("fixture plaintext mismatch")
	}
	index, err := c.EmailBlindIndex(f.ctx, scope, plain)
	if err != nil || index != f.index {
		return errors.New("fixture index mismatch")
	}
	sealed, err := c.SealEmailIdentity(f.ctx, scope, cipherRecord, plain)
	if err != nil {
		return err
	}
	reopened, err := c.OpenEmailIdentity(f.ctx, scope, cipherRecord, sealed)
	defer clear(reopened)
	if err != nil || !bytes.Equal(reopened, plain) {
		return errors.New("sealed round trip mismatch")
	}
	return nil
}

func TestTxCipherSingleConnection(t *testing.T) {
	t.Parallel()
	f := newCipherFixture(t, 1)
	if err := txentry.WithinAccountPrefixResources(f.ctx, f.pool, f.instance, f.open); err != nil {
		t.Fatal(err)
	}
	if f.pool.Stat().CanceledAcquireCount() != 0 || f.pool.Stat().AcquiredConns() != 0 {
		t.Fatal("cipher retained/acquired an extra connection")
	}
}

func awaitCipher(ctx context.Context, t *testing.T, fn func() bool) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for !fn() {
		select {
		case <-ctx.Done():
			t.Fatal("bounded database observation expired")
		case <-ticker.C:
		}
	}
}

func (f *cipherFixture) lockWaiters() int {
	var count int
	_ = f.h.AdminPool().QueryRow(f.ctx, "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND application_name=$1 AND wait_event_type='Lock'", f.app).Scan(&count)
	return count
}

func resultCipher(ctx context.Context, t *testing.T, result <-chan error) {
	t.Helper()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("bounded operation did not complete")
	}
}

func TestTxCipherSaturatedPrefix(t *testing.T) {
	t.Parallel()
	f := newCipherFixture(t, 3)
	ready, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 3)
	go func() {
		done <- txentry.WithinAccountPrefixResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
			close(ready)
			select {
			case <-release:
			case <-f.ctx.Done():
				return f.ctx.Err()
			}
			return f.open(s)
		})
	}()
	select {
	case <-ready:
	case <-f.ctx.Done():
		t.Fatal("holder did not enter")
	}
	for i := 0; i < 2; i++ {
		go func() { done <- txentry.WithinAccountPrefixResources(f.ctx, f.pool, f.instance, f.open) }()
	}
	awaitCipher(f.ctx, t, func() bool { return f.pool.Stat().AcquiredConns() == 3 && f.lockWaiters() == 2 })
	close(release)
	for i := 0; i < 3; i++ {
		resultCipher(f.ctx, t, done)
	}
	if f.pool.Stat().CanceledAcquireCount() != 0 {
		t.Fatal("progress required cancelling a pool waiter")
	}
}

func TestTxCipherScopeAndRecordRefusals(t *testing.T) {
	t.Parallel()
	f := newCipherFixture(t, 2)
	endpoint, err := f.manager.SealEndpointSecret(f.ctx, cipherRecord, f.plain)
	if err != nil {
		t.Fatal(err)
	}
	var retained *brewcrypto.TxCipher
	var oldScope *txentry.EnvelopeScope
	err = txentry.WithinEnvelopeResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
		c, err := f.factory.Open(f.ctx, s)
		if err != nil {
			return err
		}
		retained, oldScope = c, s
		copyScope := *s
		if _, err = f.factory.Open(f.ctx, &copyScope); err == nil {
			return errors.New("copied scope accepted")
		}
		copyCipher := *c
		if _, err = copyCipher.EmailBlindIndex(f.ctx, s, f.plain); err == nil {
			return errors.New("copied cipher accepted")
		}
		copyCipher.Close()
		if _, err = c.EmailBlindIndex(f.ctx, s, f.plain); err != nil {
			return errors.New("copy close invalidated owner")
		}
		snapshot, err := s.Snapshot(f.ctx, f.instance)
		if err != nil {
			return err
		}
		snapshot.Ciphertext[0] ^= 1
		if err = f.open(s); err != nil {
			return errors.New("snapshot alias mutated custody")
		}
		other, _ := brewcrypto.NewTxCipherFactory(uuid.NewString(), f.keys)
		if _, err = other.Open(f.ctx, s); err == nil {
			return errors.New("foreign instance accepted")
		}
		badKeys, _ := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x42}, brewcrypto.KeyBytes)})
		badFactory, _ := brewcrypto.NewTxCipherFactory(f.instance, badKeys)
		if _, err = badFactory.Open(f.ctx, s); err == nil {
			return errors.New("unavailable exact wrapping version accepted")
		}
		bad := f.sealed
		bad.Tag = bytes.Clone(bad.Tag)
		bad.Tag[0] ^= 1
		foreignPurpose := brewcrypto.SealedEmailIdentity{Nonce: endpoint.Nonce, Ciphertext: endpoint.Ciphertext, Tag: endpoint.Tag}
		for _, candidate := range []struct {
			record string
			sealed brewcrypto.SealedEmailIdentity
		}{
			{uuid.NewString(), f.sealed}, {cipherRecord, bad}, {cipherRecord, foreignPurpose},
		} {
			plain, openErr := c.OpenEmailIdentity(f.ctx, s, candidate.record, candidate.sealed)
			clear(plain)
			if openErr == nil {
				return errors.New("substituted ciphertext accepted")
			}
		}
		oversize := make([]byte, wave4auth.EmailMagicLinkV1CanonicalEmailAddressUTF8Bytes+1)
		if _, err = c.SealEmailIdentity(f.ctx, s, cipherRecord, oversize); err == nil {
			return errors.New("unbounded email accepted")
		}
		if _, err = c.EmailBlindIndex(f.ctx, s, oversize); err == nil {
			return errors.New("unbounded index input accepted")
		}
		bad = f.sealed
		bad.Ciphertext = oversize
		if _, err = c.OpenEmailIdentity(f.ctx, s, cipherRecord, bad); err == nil {
			return errors.New("unbounded ciphertext accepted")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if oldScope.Valid(f.ctx, f.instance) {
		t.Fatal("scope survived commit")
	}
	if _, err = retained.EmailBlindIndex(f.ctx, oldScope, f.plain); err == nil {
		t.Fatal("cipher survived callback")
	}
	if err = txentry.WithinEnvelopeResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
		if _, err := retained.EmailBlindIndex(f.ctx, s, f.plain); err == nil {
			return errors.New("cipher transplanted into new tx")
		}
		c, err := f.factory.Open(f.ctx, s)
		if err != nil {
			return err
		}
		c.Close()
		c.Close()
		if _, err = c.EmailBlindIndex(f.ctx, s, f.plain); err == nil {
			return errors.New("closed cipher accepted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTxCipherEnvelopeCorruptionAndMissingRefuse(t *testing.T) {
	t.Parallel()
	f := newCipherFixture(t, 1)
	if _, err := f.pool.Exec(f.ctx, "UPDATE instance_dek_envelopes SET tag=decode(repeat('00',16),'hex')"); err != nil {
		t.Fatal(err)
	}
	if err := txentry.WithinEnvelopeResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error { _, err := f.factory.Open(f.ctx, s); return err }); err == nil {
		t.Fatal("corrupt envelope opened")
	}
	// The real canonical database also refuses unsupported generation/AAD at source.
	for _, column := range []string{"dek_generation", "aad_version"} {
		if _, err := f.pool.Exec(f.ctx, "UPDATE instance_dek_envelopes SET "+column+"=2"); err == nil {
			t.Fatal("canonical envelope admitted unsupported version")
		}
	}
	if _, err := f.h.AdminPool().Exec(f.ctx, "DELETE FROM instance_dek_envelopes"); err != nil {
		t.Fatal(err)
	}
	called := false
	if err := txentry.WithinEnvelopeResources(f.ctx, f.pool, f.instance, func(*txentry.EnvelopeScope) error { called = true; return nil }); err == nil || called {
		t.Fatal("missing envelope admitted callback")
	}
	var count int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM instance_dek_envelopes").Scan(&count); err != nil || count != 0 {
		t.Fatal("missing envelope was initialized")
	}
}

func TestTxCipherLifecycleCleanup(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"error", "panic", "cancel", "expired", "replaced-scope", "commit-loss"} {
		t.Run(mode, func(t *testing.T) {
			f := newCipherFixture(t, 1)
			var scope *txentry.EnvelopeScope
			var cipher *brewcrypto.TxCipher
			cause := errors.New("callback stopped")
			runCtx := f.ctx
			if mode == "expired" {
				var stop context.CancelFunc
				runCtx, stop = context.WithTimeout(f.ctx, 200*time.Millisecond)
				defer stop()
			}
			panicked := false
			var returned error
			func() {
				defer func() {
					if p := recover(); p != nil {
						panicked = true
						if recovered, ok := p.(error); !ok || !errors.Is(recovered, cause) {
							t.Error("panic identity changed")
						}
					}
				}()
				returned = txentry.WithinAccountPrefixResources(runCtx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
					scope = s
					var err error
					cipher, err = f.factory.Open(f.ctx, s)
					if err != nil {
						return err
					}
					switch mode {
					case "error":
						return cause
					case "panic":
						panic(cause)
					case "cancel":
						f.cancel()
						return nil
					case "expired":
						<-runCtx.Done()
						return nil
					case "replaced-scope":
						*s = txentry.EnvelopeScope{}
						return nil
					case "commit-loss":
						var killed bool
						err = f.h.AdminPool().QueryRow(f.ctx, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND application_name=$1 AND state='idle in transaction'", f.app).Scan(&killed)
						if err != nil || !killed {
							return fmt.Errorf("terminate fixture backend: %w", err)
						}
					}
					return nil
				})
			}()
			if mode == "panic" {
				if !panicked {
					t.Fatal("panic swallowed")
				}
			} else if returned == nil {
				t.Fatal("failed transaction reported success")
			}
			if mode == "commit-loss" && !errors.Is(returned, txentry.ErrCommit) {
				t.Fatalf("commit loss classification: %v", returned)
			}
			if scope == nil || scope.Valid(context.Background(), f.instance) {
				t.Fatal("scope was not invalidated")
			}
			if _, err := cipher.EmailBlindIndex(context.Background(), scope, f.plain); err == nil {
				t.Fatal("failed entry retained cipher use")
			}
			if f.pool.Stat().AcquiredConns() != 0 {
				t.Fatal("entry retained pool connection")
			}
		})
	}
}

func TestTxCipherRewrapLockOrders(t *testing.T) {
	t.Parallel()
	for _, readerFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("reader-first=%v", readerFirst), func(t *testing.T) {
			f := newCipherFixture(t, 3)
			next := brewcrypto.WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x42}, brewcrypto.KeyBytes)}
			keys, err := brewcrypto.NewStaticKeyCustody(next, f.key)
			if err != nil {
				t.Fatal(err)
			}
			f.factory, err = brewcrypto.NewTxCipherFactory(f.instance, keys)
			if err != nil {
				t.Fatal(err)
			}
			envelopes := brewcrypto.NewEnvelopeStore(f.pool)
			expected, err := envelopes.Read(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			instance, _ := brewcrypto.ParseInstanceIdentity(f.instance)
			record, _ := brewcrypto.ParseRecordIdentity(f.instance)
			replacement, err := brewcrypto.SealDEK(rand.Reader, next.Material, instance, record, brewcrypto.InitialDEKGeneration, 2, f.dek)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 3)
			if readerFirst {
				ready, release := make(chan struct{}), make(chan struct{})
				go func() {
					done <- txentry.WithinAccountPrefixResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
						close(ready)
						select {
						case <-release:
						case <-f.ctx.Done():
							return f.ctx.Err()
						}
						return f.open(s)
					})
				}()
				select {
				case <-ready:
				case <-f.ctx.Done():
					t.Fatal("reader not ready")
				}
				manager, err := brewcrypto.NewInstanceDEKManager(f.instance, envelopes, keys, rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				go func() { done <- manager.Rewrap(f.ctx) }()
				awaitCipher(f.ctx, t, func() bool { return f.lockWaiters() == 1 })
				go func() { done <- txentry.WithinAccountPrefixResources(f.ctx, f.pool, f.instance, f.open) }()
				awaitCipher(f.ctx, t, func() bool { return f.pool.Stat().AcquiredConns() == 3 && f.lockWaiters() == 2 })
				close(release)
				for i := 0; i < 3; i++ {
					resultCipher(f.ctx, t, done)
				}
			} else {
				writer, err := f.pool.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = writer.Rollback(f.ctx) }()
				locked, err := envelopes.ReadForRewrap(f.ctx, writer)
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					done <- txentry.WithinAccountPrefixResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
						snapshot, err := s.Snapshot(f.ctx, f.instance)
						if err != nil {
							return err
						}
						if snapshot.WrappingKeyVersion != 2 {
							return errors.New("reader used stale envelope after writer wait")
						}
						return f.open(s)
					})
				}()
				awaitCipher(f.ctx, t, func() bool { return f.lockWaiters() == 1 })
				go func() { done <- txentry.WithinAccountPrefixResources(f.ctx, f.pool, f.instance, f.open) }()
				awaitCipher(f.ctx, t, func() bool { return f.pool.Stat().AcquiredConns() == 3 && f.lockWaiters() == 2 })
				if err = envelopes.CommitRewrap(f.ctx, writer, locked, replacement); err != nil {
					t.Fatal(err)
				}
				if err = writer.Commit(f.ctx); err != nil {
					t.Fatal(err)
				}
				for i := 0; i < 2; i++ {
					resultCipher(f.ctx, t, done)
				}
			}
			current, err := envelopes.Read(f.ctx)
			if err != nil || current.Envelope.WrappingKeyVersion != 2 || current.Revision != expected.Revision+1 {
				t.Fatal("rewrap failed to advance exact envelope")
			}
			err = envelopes.WithTx(f.ctx, func(tx pgx.Tx) error { return envelopes.CommitRewrap(f.ctx, tx, expected, replacement) })
			if !errors.Is(err, brewcrypto.ErrEnvelopeCAS) {
				t.Fatalf("stale CAS accepted: %v", err)
			}
			if f.pool.Stat().CanceledAcquireCount() != 0 {
				t.Fatal("rewrap progress depended on canceling acquisition")
			}
		})
	}
}

// This fixture relays real PostgreSQL traffic. It drops only the server's
// successful COMMIT acknowledgement, not a synthetic database response.
func TestTxCipherCommittedButAcknowledgementLost(t *testing.T) {
	t.Parallel()
	f := newCipherFixture(t, 1)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	committed := make(chan struct{})
	proxyDone := make(chan error, 1)
	cfg := f.pool.Config().Copy()
	upstreamAddress := net.JoinHostPort(cfg.ConnConfig.Host, strconv.Itoa(int(cfg.ConnConfig.Port)))
	go func() {
		downstream, err := listener.Accept()
		if err != nil {
			proxyDone <- err
			return
		}
		defer func() { _ = downstream.Close() }()
		upstream, err := (&net.Dialer{}).DialContext(f.ctx, "tcp", upstreamAddress)
		if err != nil {
			proxyDone <- err
			return
		}
		defer func() { _ = upstream.Close() }()
		deadline, _ := f.ctx.Deadline()
		_ = downstream.SetDeadline(deadline)
		_ = upstream.SetDeadline(deadline)
		// pgx is explicitly configured without TLS for this isolated local fixture.
		// The startup packet has no message-type byte; later messages do.
		var length [4]byte
		if _, err = io.ReadFull(downstream, length[:]); err != nil {
			proxyDone <- err
			return
		}
		size := binary.BigEndian.Uint32(length[:])
		if size < 4 || size > 65536 {
			proxyDone <- errors.New("invalid fixture startup frame")
			return
		}
		startup := make([]byte, size)
		copy(startup, length[:])
		if _, err = io.ReadFull(downstream, startup[4:]); err != nil {
			proxyDone <- err
			return
		}
		if _, err = upstream.Write(startup); err != nil {
			proxyDone <- err
			return
		}
		relayDone := make(chan struct{})
		go func() { _, _ = io.Copy(upstream, downstream); close(relayDone) }()
		defer func() { _ = downstream.Close(); _ = upstream.Close(); <-relayDone }()
		for {
			var header [5]byte
			if _, err = io.ReadFull(upstream, header[:]); err != nil {
				proxyDone <- err
				return
			}
			size = binary.BigEndian.Uint32(header[1:])
			if size < 4 || size > 65536 {
				proxyDone <- errors.New("invalid fixture server frame")
				return
			}
			payload := make([]byte, size-4)
			if _, err = io.ReadFull(upstream, payload); err != nil {
				proxyDone <- err
				return
			}
			if header[0] == 'C' && string(payload) == "COMMIT\x00" {
				close(committed)
				proxyDone <- nil
				return
			}
			if _, err = downstream.Write(header[:]); err != nil {
				proxyDone <- err
				return
			}
			if _, err = downstream.Write(payload); err != nil {
				proxyDone <- err
				return
			}
		}
	}()
	address := listener.Addr().(*net.TCPAddr)
	cfg.ConnConfig.Host = "127.0.0.1"
	cfg.ConnConfig.Port = uint16(address.Port) // #nosec G115 -- a TCP listener port is within uint16.
	cfg.ConnConfig.TLSConfig = nil
	cfg.ConnConfig.Fallbacks = nil
	proxyPool, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer proxyPool.Close()
	var scope *txentry.EnvelopeScope
	err = txentry.WithinEnvelopeResources(f.ctx, proxyPool, f.instance, func(s *txentry.EnvelopeScope) error {
		scope = s
		return f.open(s)
	})
	if !errors.Is(err, txentry.ErrCommit) {
		t.Fatalf("lost commit acknowledgement returned %v", err)
	}
	select {
	case <-committed:
	case <-f.ctx.Done():
		t.Fatal("real server COMMIT was not observed")
	}
	resultCipher(f.ctx, t, proxyDone)
	if scope == nil || scope.Valid(f.ctx, f.instance) || proxyPool.Stat().AcquiredConns() != 0 {
		t.Fatal("ambiguous commit retained a live resource")
	}
}

// applyCryptoSchema applies the source startCryptoSchema clones. A clone keeps
// the template's brewmdm_instance_identity row, so every cipher fixture needs
// its own database and a freshly applied schema to get a distinct persisted
// instance, which the cross-instance tests compare; this file stays on
// testdb.Start.
func applyCryptoSchema(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	if err := appschema.Apply(ctx, harness.MigrationPool(), cryptoSchemaSource(t)); err != nil {
		t.Fatalf("apply schema: %v", err)
	}
}
