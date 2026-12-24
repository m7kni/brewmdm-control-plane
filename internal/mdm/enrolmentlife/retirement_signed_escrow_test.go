package enrolmentlife

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	wire "github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

// Real test DER, not an Apple trust claim. seedRetirement persists this exact
// certificate/hash/expiry with the existing manual issued-profile lineage.
func retirementIdentity(t *testing.T, serial int64) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "synthetic retirement identity"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, key
}

func retirementCheckin(ctx context.Context, t *testing.T, pool *pgxpool.Pool) *checkin.PostgresService {
	t.Helper()
	var instance string
	if err := pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	// Same synthetic custody as issuanceService, so later manual profile issuance
	// opens the actual existing instance envelope rather than changing its owner.
	material := sha256.Sum256([]byte("synthetic lifecycle wrapping key"))
	defer clear(material[:])
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: material[:]})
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
	credentials, err := ade.NewCredentialPreparation(pool, factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	core, err := adebridge.NewBridgeCore(credentials, verifier)
	if err != nil {
		t.Fatal(err)
	}
	escrow, err := checkin.NewEscrowPreparation(pool, factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	service, err := checkin.NewADEPostgresService(pool, core, credentials, escrow)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

// This is real HTTP plus detached CMS verification and certificate dispatch to
// the configured service. The test's original deadline bounds every server
// request; no new deadline is started between preparation and the owned commit.
func retirementEscrowHTTP(ctx context.Context, t *testing.T, service *checkin.PostgresService, f retirementFixture) func(any) (int, []byte) {
	t.Helper()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("bounded original operation context required")
	}
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	handler := checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: service})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		operation, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		handler.ServeHTTP(w, r.WithContext(operation))
	}))
	t.Cleanup(server.Close)
	transport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return f.certificate, f.key, nil }), protocol.WithMDMURLs(server.URL+mdmboundary.ConnectPath, server.URL+mdmboundary.CheckInPath))
	return func(message any) (int, []byte) {
		t.Helper()
		body, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		response, err := transport.DoCheckIn(ctx, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, raw
	}
}

func TestRetirementUnsignedBootstrapRefuses(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	f := seedRetirement(t, h)
	service := retirementCheckin(ctx, t, h.ApplicationPool())
	device := wire.Enrollment{UDID: f.channel}
	if err := service.SetBootstrapToken(ctx, &wire.SetBootstrapToken{Enrollment: device, BootstrapToken: wire.BootstrapToken{BootstrapToken: []byte("unsigned-refusal-control")}}); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("unsigned bootstrap write: %v", err)
	}
	if plain, err := service.GetBootstrapToken(ctx, &wire.GetBootstrapToken{Enrollment: device}); !errors.Is(err, checkin.ErrUnauthenticated) || plain != nil {
		t.Fatalf("unsigned bootstrap read disclosed output: %v", err)
	}
	var rows int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_device_escrow`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("unsigned bootstrap wrote escrow: %d %v", rows, err)
	}
}
