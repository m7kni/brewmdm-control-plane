package appsbooks

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

var _ CustodyEnvelope = (*brewcrypto.InstanceDEKManager)(nil)

// Only wrapping-key custody/clock are controllable edges. Every envelope is
// sealed/opened by InstanceDEKManager against real PostgreSQL; no AES fixture
// implements the Apps envelope boundary in these tests.
type appsKeyEdge struct {
	keys    *brewcrypto.StaticKeyCustody
	opening func()
}

func (k *appsKeyEdge) CurrentWrappingKey() (brewcrypto.WrappingKey, error) {
	return k.keys.CurrentWrappingKey()
}
func (k *appsKeyEdge) WrappingKey(v uint32) (brewcrypto.WrappingKey, error) {
	if k.opening != nil {
		k.opening()
	}
	return k.keys.WrappingKey(v)
}
func newDEKCustodyFixture(t *testing.T, ready bool) (custodyFixture, *brewcrypto.InstanceDEKManager, *appsKeyEdge) {
	t.Helper()
	f := newCustodyFixture(t)
	cfg := f.h.ApplicationPool().Config().Copy()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x61}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	edge := &appsKeyEdge{keys: keys}
	m, err := brewcrypto.NewInstanceDEKManager(f.c.config.InstanceID.String(), brewcrypto.NewEnvelopeStore(pool), edge, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if ready {
		if err = m.Ready(f.ctx); err != nil {
			t.Fatal(err)
		} // Explicit independent bootstrapping.
	}
	f.c.config.Pool = pool
	f.c.config.Envelope = m
	return f, m, edge
}

func TestCustodyActualDEKBindingsAndRotation(t *testing.T) {
	t.Parallel()
	f, m, _ := newDEKCustodyFixture(t, true)
	version := f.activate(t, 0)
	if err := f.c.withCurrentToken(f.ctx, f.uid, version, func(raw []byte) error {
		if string(raw) != "constructed-token" {
			t.Fatal("wrong token")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r, err := readCustodyRecord(f.ctx, f.h.ApplicationPool(), version)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.c.open(f.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	clear(b.Material)
	if !b.ExpiresAt.Equal(f.providerExpiry) {
		t.Fatal("provider expiry not bound")
	}
	for name, mutate := range map[string]func(*custodyRecord){
		"record":          func(r *custodyRecord) { r.id = uuid.New() },
		"instance":        func(r *custodyRecord) { r.instance = uuid.New() },
		"unit":            func(r *custodyRecord) { r.unit = uuid.New() },
		"library":         func(r *custodyRecord) { r.uid = "different-library" },
		"claim":           func(r *custodyRecord) { r.claim.ID = "different-claim" },
		"version-lineage": func(r *custodyRecord) { r.source.Bytes = uuid.New() },
		"expiry":          func(r *custodyRecord) { r.expiry.Time = r.expiry.Time.Add(time.Second) },
		"purpose":         func(r *custodyRecord) { r.kind = "webhook-secret" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := r
			mutate(&changed)
			p, e := f.c.open(f.ctx, changed)
			clear(p.Material)
			if e == nil {
				t.Fatal("binding substitution accepted")
			}
		})
	}

	// These frames authenticate under the exact real manager, record and purpose.
	// They must still fail at custody's strict inner binding parser.
	raw, err := m.OpenMDMAppsBooksToken(f.ctx, version.String(), r.sealed, f.c.bounds.CustodyPlaintextBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	for name, malformed := range map[string][]byte{
		"duplicate": append([]byte(`{"formatVersion":1,`), raw[1:]...),
		"unknown":   append([]byte(`{"unknown":true,`), raw[1:]...),
	} {
		t.Run("authenticated-inner-"+name, func(t *testing.T) {
			changed := r
			changed.sealed, err = m.SealMDMAppsBooksToken(f.ctx, version.String(), malformed, f.c.bounds.CustodyPlaintextBytes)
			if err != nil {
				t.Fatal(err)
			}
			p, e := f.c.open(f.ctx, changed)
			clear(p.Material)
			if e == nil {
				t.Fatal("authenticated ambiguous binding accepted")
			}
		})
	}
	endpoint := uuid.New()
	first, err := f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.register(t, first)
	secret := f.secret(t, first.VersionID)
	defer clear(secret)
	body := []byte(`{"notificationId":"actual-dek","notificationType":"TEST_NOTIFICATION","uId":"fixture-library","notification":{}}`)
	wire := fixtureWebhookWire(secret)
	defer clear(wire)
	for name, malformed := range map[string][]byte{
		"raw-binary": secret,
		"padded":     append(append([]byte(nil), wire...), '='),
		"newline":    append(append([]byte(nil), wire...), '\n'),
	} {
		t.Run("webhook-wire-"+name, func(t *testing.T) {
			if _, err := f.c.VerifyWebhook(f.ctx, endpoint, malformed, body); !errors.Is(err, ErrInvalid) {
				t.Fatal("noncanonical webhook bearer accepted")
			}
		})
	}
	wrong := append([]byte(nil), secret...)
	defer clear(wrong)
	wrong[0] ^= 0x80
	if _, err := f.c.VerifyWebhook(f.ctx, endpoint, fixtureWebhookWire(wrong), body); !errors.Is(err, ErrOwnership) {
		t.Fatal("wrong canonical webhook bearer authenticated")
	}

	proof, err := f.c.VerifyWebhook(f.ctx, endpoint, fixtureWebhookWire(secret), body)
	if err != nil {
		t.Fatal(err)
	}
	_, rev := f.head(t)
	if _, err = f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, rev); err != nil {
		t.Fatal(err)
	}
	if err = f.c.ApplyWebhookProof(f.ctx, proof); !errors.Is(err, ErrOwnership) {
		t.Fatal("rotation admitted stale actual-DEK proof")
	}
	fresh, err := f.c.VerifyWebhook(f.ctx, endpoint, fixtureWebhookWire(secret), body)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.c.ApplyWebhookProof(f.ctx, fresh); err != nil {
		t.Fatal(err)
	}
	next := f.activate(t, 1)
	if next == version {
		t.Fatal("credential version reused")
	}
	if err = f.c.withCurrentToken(f.ctx, f.uid, version, func([]byte) error { t.Fatal("old version admitted"); return nil }); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	// Historical ciphertext stays decryptable; admission is the Apps head fence.
	historical, err := m.OpenMDMAppsBooksToken(f.ctx, version.String(), r.sealed, f.c.bounds.CustodyPlaintextBytes)
	clear(historical)
	if err != nil {
		t.Fatal(err)
	}
}

func TestCustodyActualDEKRechecksAfterOpen(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"quarantine", "expiry"} {
		t.Run(change, func(t *testing.T) {
			f, _, edge := newDEKCustodyFixture(t, true)
			expiry := f.inputExpiry
			if change == "expiry" {
				expiry = time.Now().UTC().Add(time.Second)
			}
			candidate, err := f.c.StageImport(f.ctx, f.session, f.uid, 0, []byte("constructed-token"), expiry)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			f.c.config.Verify = func(context.Context, []byte, Unit) (VerifiedLibrary, error) { calls++; return VerifiedLibrary{}, nil }
			edge.opening = func() {
				if change == "quarantine" {
					if err := f.c.Quarantine(f.ctx, f.session, f.uid, 0); err != nil {
						t.Fatal(err)
					}
				} else {
					ctx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
					defer cancel()
					for {
						var elapsed bool
						if err := f.c.config.Pool.QueryRow(ctx, `SELECT clock_timestamp()>=$1`, expiry).Scan(&elapsed); err != nil {
							t.Fatal(err)
						}
						if elapsed {
							break
						}
						select {
						case <-ctx.Done():
							t.Fatal("expiry witness deadline")
						case <-time.After(10 * time.Millisecond):
						}
					}
				}
			}
			if _, err = f.c.VerifyAndActivate(f.ctx, f.session, candidate); err == nil {
				t.Fatal("post-open stale admission accepted")
			}
			if calls != 0 {
				t.Fatal("provider saw expired or quarantined material")
			}
		})
	}
}

func TestCustodyActualDEKMissingEnvelope(t *testing.T) {
	t.Parallel()
	f, _, _ := newDEKCustodyFixture(t, false)
	if _, err := f.c.StageImport(f.ctx, f.session, f.uid, 0, []byte("constructed-token"), f.inputExpiry); err == nil {
		t.Error("real Apps import lazily initialized missing custody")
	}
	var envelopes, records int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM instance_dek_envelopes),(SELECT count(*) FROM mdm_apps_books_custody_records)`).Scan(&envelopes, &records); err != nil {
		t.Fatal(err)
	}
	if envelopes != 0 || records != 0 {
		t.Fatal("failed import persisted custody or candidate")
	}
}
