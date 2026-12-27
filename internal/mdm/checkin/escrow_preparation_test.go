package checkin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	nanomdm "github.com/micromdm/nanomdm/mdm"
)

type escrowFixture struct {
	h       *testdb.Harness
	pool    *pgxpool.Pool
	p       *EscrowPreparation
	manager *brewcrypto.InstanceDEKManager
	ctx     context.Context
	cert    *x509.Certificate
	channel string
	queries *queryHook
}

// queryHook runs an armed callback synchronously before the first pool query
// whose SQL contains its marker. It lets a test commit a competing write in
// the exact window between two of the owner's own reads.
type queryHook struct {
	mu      sync.Mutex
	marker  string
	run     func(context.Context)
	observe func(string)
}

func (h *queryHook) observeSQL(observe func(string)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.observe = observe
}

func (h *queryHook) arm(marker string, run func(context.Context)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.marker, h.run = marker, run
}
func (h *queryHook) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	h.mu.Lock()
	run, observe := h.run, h.observe
	if run == nil || !strings.Contains(data.SQL, h.marker) {
		run = nil
	} else {
		h.marker, h.run = "", nil
	}
	h.mu.Unlock()
	if observe != nil {
		observe(data.SQL)
	}
	if run != nil {
		run(ctx)
	}
	return ctx
}
func (*queryHook) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func newEscrowFixture(t *testing.T) *escrowFixture {
	t.Helper()
	return escrowFixtureOn(t, signerHarness(t)) // Entire canonical catalogue, no fragment subset/shim.
}

func escrowFixtureOn(t *testing.T, h *testdb.Harness) *escrowFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	cfg := h.ApplicationPool().Config()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	queries := &queryHook{}
	cfg.ConnConfig.Tracer = queries
	// Deliberately hostile pool default: preparation must explicitly select RC.
	cfg.ConnConfig.RuntimeParams["default_transaction_isolation"] = "repeatable read"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var instance string
	if err = pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	wrapping := sha256.Sum256([]byte("ephemeral synthetic escrow fixture wrapping"))
	t.Cleanup(func() { clear(wrapping[:]) })
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewEscrowPreparation(pool, factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	cert := localCheckinCertificate(t)
	channel := "escrow-" + uuid.NewString()
	signer := sha256.Sum256(cert.Raw)
	challenge := sha256.Sum256([]byte(uuid.NewString()))
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challenge[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, []any{challenge[:]}},
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, []any{signer[:], cert.Raw, cert.NotAfter}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{signer[:], challenge[:]}},
	} {
		if _, err = h.ApplicationPool().Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatal(err)
		}
	}
	service := NewPostgresService(h.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	if err = service.AuthenticateWithCertificate(ctx, cert, &nanomdm.Authenticate{Enrollment: nanomdm.Enrollment{UDID: channel}}); err != nil {
		t.Fatal(err)
	}
	return &escrowFixture{h: h, pool: pool, p: p, manager: manager, ctx: ctx, cert: cert, channel: channel, queries: queries}
}
func (f *escrowFixture) update() *nanomdm.TokenUpdate {
	return &nanomdm.TokenUpdate{Enrollment: nanomdm.Enrollment{UDID: f.channel}, Topic: "synthetic.topic", PushMagic: "synthetic-magic", Token: []byte{1, 2, 3}, UnlockToken: []byte("synthetic-unlock")}
}
func (f *escrowFixture) enrol(t *testing.T) uuid.UUID {
	t.Helper()
	m := f.update()
	m.UnlockToken = nil
	s := NewPostgresService(f.h.ApplicationPool(), nil)
	if err := s.TokenUpdateWithCertificate(f.ctx, f.cert, m); err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}
func (f *escrowFixture) storeBootstrap(t *testing.T, plain []byte) {
	t.Helper()
	record := escrowRecordID("bootstrap", f.channel)
	sealed, err := f.manager.SealEndpointSecret(f.ctx, record.String(), plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,'bootstrap',1,1,$3,$4,$5) ON CONFLICT(device_channel_id,token_kind) DO UPDATE SET nonce=EXCLUDED.nonce,ciphertext=EXCLUDED.ciphertext,tag=EXCLUDED.tag`, record, f.channel, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
		t.Fatal(err)
	}
}
func (f *escrowFixture) plan(t *testing.T, enrolment uuid.UUID, wifi []byte, app bool) uuid.UUID {
	t.Helper()
	id, actor := uuid.New(), uuid.New()
	signer := sha256.Sum256(f.cert.Raw)
	if _, err := rolefixture.Create(f.ctx, f.h.MigrationPool(), rolefixture.RoleSpec{UserID: actor, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	var digest []byte
	if len(wifi) > 0 {
		d := sha256.Sum256(wifi)
		digest = d[:]
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_return_to_service_plans(id,enrolment_id,device_channel_id,approved_certificate_sha256,approved_by,approved_session_id,approved_at,expires_at,app_preservation,wifi_sha256) VALUES($1,$2,$3,$4,$5,$6,statement_timestamp()-interval '1 second',statement_timestamp()+interval '1 hour',$7,$8)`, id, enrolment, f.channel, signer[:], actor, uuid.New(), app, digest); err != nil {
		t.Fatal(err)
	}
	if len(wifi) > 0 {
		record := rtsWiFiRecordID(id)
		sealed, err := f.manager.SealEndpointSecret(f.ctx, record.String(), wifi)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_return_to_service_wifi(plan_id,record_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,1,1,$3,$4,$5)`, id, record, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
			t.Fatal(err)
		}
	}
	return id
}
func (f *escrowFixture) tx(t *testing.T, iso pgx.TxIsoLevel) pgx.Tx {
	t.Helper()
	tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: iso})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(f.ctx) })
	return tx
}

func TestEscrowPreparationOneConnection(t *testing.T) {
	t.Parallel()
	f := newEscrowFixture(t)
	ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
	defer cancel()
	before := f.pool.Stat().CanceledAcquireCount()
	m := f.update()
	u, err := f.p.prepareTokenUpdate(ctx, f.cert.Raw, m)
	if err != nil {
		t.Fatalf("one-connection TokenUpdate preparation: %v", err)
	}
	defer u.close()
	if u.bundle.enrolment.present || u.candidate == uuid.Nil {
		t.Fatal("absent U did not retain insert-only candidate")
	}
	stable := escrowRecordID("unlock", f.channel)
	plain, err := f.manager.OpenEndpointSecret(ctx, stable.String(), u.sealed)
	defer clear(plain)
	if err != nil || !bytes.Equal(plain, m.UnlockToken) {
		t.Fatal("unlock was not presealed in unchanged channel/kind AAD", err)
	}
	for _, wrong := range []string{u.candidate.String(), escrowRecordID("bootstrap", f.channel).String(), uuid.NewString()} {
		wrongPlain, e := f.manager.OpenEndpointSecret(ctx, wrong, u.sealed)
		clear(wrongPlain)
		if e == nil {
			t.Fatal("wrong record/kind opened unlock")
		}
	}
	id := f.enrol(t)
	retained, err := f.p.prepareTokenUpdate(ctx, f.cert.Raw, m)
	if err != nil {
		t.Fatal(err)
	}
	defer retained.close()
	if retained.bundle.enrolment.id != id || retained.candidate != uuid.Nil {
		t.Fatal("persisted UUID replaced by fresh candidate")
	}
	stored, e := f.manager.OpenEndpointSecret(ctx, id.String(), retained.sealed)
	clear(stored)
	if e == nil {
		t.Fatal("enrolment UUID became escrow AAD")
	}
	set := &nanomdm.SetBootstrapToken{Enrollment: m.Enrollment, BootstrapToken: nanomdm.BootstrapToken{BootstrapToken: []byte("synthetic-bootstrap")}}
	b, err := f.p.prepareSetBootstrap(ctx, f.cert.Raw, set)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	plain, err = f.manager.OpenEndpointSecret(ctx, escrowRecordID("bootstrap", f.channel).String(), b.sealed)
	defer clear(plain)
	if err != nil || !bytes.Equal(plain, set.BootstrapToken.BootstrapToken) {
		t.Fatal("bootstrap preseal", err)
	}
	f.storeBootstrap(t, set.BootstrapToken.BootstrapToken)
	get := &nanomdm.GetBootstrapToken{Enrollment: m.Enrollment}
	g, err := f.p.prepareGetBootstrap(ctx, f.cert.Raw, get)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(g.material.bootstrap, set.BootstrapToken.BootstrapToken) {
		t.Fatal("bootstrap open changed bytes")
	}
	alias := g.material.bootstrap
	g.close()
	if !bytes.Equal(alias, make([]byte, len(alias))) {
		t.Fatal("close retained bootstrap plaintext")
	}
	// Stored RTS output deliberately exceeds the inbound HTTP body limit. This
	// asserts codec compatibility, not a new authoring/response budget.
	wifi := bytes.Repeat([]byte{0x65}, (1<<20)+1)
	defer clear(wifi)
	plan := f.plan(t, id, wifi, true)
	r, err := f.p.prepareRTS(ctx, f.cert.Raw, &ReturnToServiceRequest{UDID: f.channel})
	if err != nil {
		t.Fatal("RTS primitive narrowed stored byte domain", err)
	}
	if r.bundle.plan.id != plan || !bytes.Equal(r.material.wifi, wifi) || !bytes.Equal(r.material.bootstrap, set.BootstrapToken.BootstrapToken) {
		t.Fatal("RTS exact plan/AAD/plaintext mismatch")
	}
	wifiAlias, bootstrapAlias := r.material.wifi, r.material.bootstrap
	r.close()
	if !bytes.Equal(wifiAlias, make([]byte, len(wifiAlias))) || !bytes.Equal(bootstrapAlias, make([]byte, len(bootstrapAlias))) {
		t.Fatal("RTS close retained plaintext")
	}
	if f.pool.Stat().CanceledAcquireCount() != before || f.pool.Stat().AcquiredConns() != 0 {
		t.Fatal("preparation attempted nested/retained acquisition")
	}
	t.Log("all five crypto calls through actual preparation/static cipher; no production caller conversion or delivery claimed")
}

// Pure constructor/configuration refusal must not touch the database or require
// an uploaded token. A closed pool is sufficient to detect an accidental probe.
func TestEscrowPreparationConfigurationAndHandleOwnership(t *testing.T) {
	t.Parallel()
	f := newEscrowFixture(t)
	if !f.p.MatchesConfiguration(f.pool, f.p.instance) {
		t.Fatal("exact configuration refused")
	}
	copyPreparer := *f.p
	for _, p := range []*EscrowPreparation{nil, {}, &copyPreparer} {
		if p.MatchesConfiguration(f.pool, f.p.instance) {
			t.Fatal("nil/zero/copy matched")
		}
	}
	if f.p.MatchesConfiguration(f.h.ApplicationPool(), f.p.instance) || f.p.MatchesConfiguration(nil, f.p.instance) || f.p.MatchesConfiguration(f.pool, " "+f.p.instance) {
		t.Fatal("foreign/nil/normalized configuration matched")
	}
	for _, tc := range []struct {
		pool     *pgxpool.Pool
		factory  *brewcrypto.TxCipherFactory
		instance string
	}{
		{nil, f.p.factory, f.p.instance}, {f.pool, nil, f.p.instance}, {f.pool, &brewcrypto.TxCipherFactory{}, f.p.instance}, {f.pool, f.p.factory, ""}, {f.pool, f.p.factory, uuid.NewString()},
	} {
		if got, e := NewEscrowPreparation(tc.pool, tc.factory, tc.instance); e == nil || got != nil {
			t.Fatal("invalid constructor accepted")
		}
	}
	m := f.update()
	u, err := f.p.prepareTokenUpdate(f.ctx, f.cert.Raw, m)
	if err != nil {
		t.Fatal(err)
	}
	defer u.close()
	copied := *u
	if copied.valid(f.ctx) || u.valid(context.Background()) {
		t.Fatal("copied/foreign-context handle accepted")
	}
	if err = compareTokenUpdateLocked(f.ctx, nil, u); err == nil {
		t.Fatal("nil transaction accepted")
	}
	if !u.material.closed.Load() {
		t.Fatal("failed comparison did not close original")
	}
	u, err = f.p.prepareTokenUpdate(f.ctx, f.cert.Raw, m)
	if err != nil {
		t.Fatal(err)
	}
	defer u.close()
	m.Topic = "changed"
	tx := f.tx(t, pgx.ReadCommitted)
	if err = lockEscrowEnvelope(f.ctx, tx, &u.preparedEscrow); err != nil {
		t.Fatal(err)
	}
	if err = compareTokenUpdateLocked(f.ctx, tx, u); err == nil || !u.material.closed.Load() {
		t.Fatal("changed request digest accepted")
	}
	_ = tx.Rollback(f.ctx)
	f.pool.Close()
	if !f.p.MatchesConfiguration(f.pool, f.p.instance) {
		t.Fatal("metadata match depends on database readiness")
	}
	if _, err = NewEscrowPreparation(f.pool, f.p.factory, f.p.instance); err != nil {
		t.Fatal("constructor probed a closed pool", err)
	}
}

type escrowUncomparableContext struct {
	context.Context
	payload any
}

func TestEscrowPreparationContextAndMalformedRefusal(t *testing.T) {
	t.Parallel()
	f := newEscrowFixture(t)
	var typedNil *escrowUncomparableContext
	bad := escrowUncomparableContext{Context: f.ctx, payload: []int{1}}
	for _, ctx := range []context.Context{nil, typedNil, bad, context.Background()} {
		if got, e := f.p.prepareGetBootstrap(ctx, f.cert.Raw, &nanomdm.GetBootstrapToken{Enrollment: nanomdm.Enrollment{UDID: f.channel}}); e == nil || got != nil {
			t.Fatal("invalid/unbounded context accepted")
		}
	}
	if got, e := f.p.prepareTokenUpdate(f.ctx, []byte("malformed"), f.update()); e == nil || got != nil {
		t.Fatal("malformed signer DER accepted")
	}
	if got, e := f.p.prepareTokenUpdate(f.ctx, f.cert.Raw, nil); e == nil || got != nil {
		t.Fatal("nil request accepted")
	}
	f.storeBootstrap(t, []byte("synthetic-cancel-material"))
	ctx, cancel := context.WithCancel(f.ctx)
	g, err := f.p.prepareGetBootstrap(ctx, f.cert.Raw, &nanomdm.GetBootstrapToken{Enrollment: nanomdm.Enrollment{UDID: f.channel}})
	if err != nil {
		t.Fatal(err)
	}
	alias := g.material.bootstrap
	cancel()
	select {
	case <-g.material.done:
	case <-time.After(time.Second):
		t.Fatal("cancellation did not independently erase plaintext")
	}
	if !bytes.Equal(alias, make([]byte, len(alias))) {
		t.Fatal("cancellation callback retained plaintext")
	}
	if err = compareBootstrapLocked(ctx, nil, g); err == nil || !g.material.closed.Load() {
		t.Fatal("canceled handle remained usable")
	}
	// Both operands are validated before equality, even a private-state context
	// corrupted to an interface containing a dynamically uncomparable value.
	u, err := f.p.prepareTokenUpdate(f.ctx, f.cert.Raw, f.update())
	if err != nil {
		t.Fatal(err)
	}
	defer u.close()
	u.ctx = bad
	if u.valid(f.ctx) {
		t.Fatal("uncomparable stored context accepted")
	}
}

func TestEscrowPreparationReadCommittedAndEnvelopeReceipt(t *testing.T) {
	t.Parallel()
	f := newEscrowFixture(t)
	m := f.update()
	u, err := f.p.prepareTokenUpdate(f.ctx, f.cert.Raw, m)
	if err != nil {
		t.Fatal("explicit RC preparation failed under RR pool default", err)
	}
	defer u.close()
	tx := f.tx(t, pgx.RepeatableRead)
	var n int
	if err = tx.QueryRow(f.ctx, `SELECT 1`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if err = lockEscrowEnvelope(f.ctx, tx, &u.preparedEscrow); err == nil {
		t.Fatal("actual repeatable-read transaction accepted")
	}
	_ = tx.Rollback(f.ctx)
	u, err = f.p.prepareTokenUpdate(f.ctx, f.cert.Raw, m)
	if err != nil {
		t.Fatal(err)
	}
	defer u.close()
	tx = f.tx(t, pgx.ReadCommitted)
	if err = compareTokenUpdateLocked(f.ctx, tx, u); err == nil {
		t.Fatal("comparison without earlier envelope receipt accepted")
	}
	_ = tx.Rollback(f.ctx)
	u, err = f.p.prepareTokenUpdate(f.ctx, f.cert.Raw, m)
	if err != nil {
		t.Fatal(err)
	}
	defer u.close()
	tx = f.tx(t, pgx.ReadCommitted)
	if err = lockEscrowEnvelope(f.ctx, tx, &u.preparedEscrow); err != nil {
		t.Fatal(err)
	}
	if err = compareTokenUpdateLocked(f.ctx, tx, u); err != nil {
		t.Fatal("unchanged complete selector refused", err)
	}
	_ = tx.Rollback(f.ctx)
	tx = f.tx(t, pgx.ReadCommitted)
	if err = compareTokenUpdateLocked(f.ctx, tx, u); err == nil {
		t.Fatal("receipt transferred to another transaction")
	}
}

// Keep errors import tied to an actual refusal-class check rather than relying
// on SQL errors or a deadline to masquerade as a semantic stale refusal.
func requireEscrowStale(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, mdmboundary.ErrEscrowUnavailable) {
		t.Fatalf("wanted semantic stale refusal, got %v", err)
	}
}
