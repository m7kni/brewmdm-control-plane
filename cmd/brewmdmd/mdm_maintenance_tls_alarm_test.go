package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

type maintenanceTLSSource struct {
	expiry time.Time
	err    error
	reads  int
}

func (s *maintenanceTLSSource) ChainExpiry(context.Context) (time.Time, error) {
	s.reads++
	return s.expiry, s.err
}

// The composed runtime observes the TLS chain of the public and asset
// origins whenever a notification publisher is composed, refuses a
// non-canonical origin, and composes nothing without a publisher.
func TestMDMMaintenanceComposesTheTLSChainAlarm(t *testing.T) {
	// Composition never connects; a lazy pool to a closed port suffices.
	pool, err := pgxpool.New(t.Context(), "postgres://composition@127.0.0.1:1/composition")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	publisher := &countingPublisher{}
	process := config.Config{PublicOrigin: "https://console.example.test", MDM: &config.MDMConfig{AssetOrigin: "https://assets.example.test"}}
	service, err := newMDMMaintenanceRuntime(process, pool, audit.NewPostgresAppender(), nil, publisher, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := service.(*periodicMDMMaintenanceRunner)
	if _, composed := runner.tlsExpiry.(*credentialalarm.OriginProbe); !composed || runner.tlsPublisher == nil || runner.tlsProbeInterval != mdmTLSProbeInterval {
		t.Fatal("maintenance runtime did not compose the TLS chain observation")
	}
	if service, err = newMDMMaintenanceRuntime(config.Config{PublicOrigin: "https://console.example.test", MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil); err != nil || service.(*periodicMDMMaintenanceRunner).tlsExpiry != nil {
		t.Fatalf("TLS chain observation composed without a publisher (err=%v)", err)
	}
	if _, err = newMDMMaintenanceRuntime(config.Config{PublicOrigin: "http://console.example.test", MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, publisher, nil); err == nil {
		t.Fatal("non-HTTPS origin composed")
	}
}

// Probe the device endpoint even when the console certificate is untrusted.
// The test servers use self-signed certificates, so observe the ClientHello.
func TestMaintenanceWatchesTheDeviceOriginWithOrWithoutAssets(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://composition@127.0.0.1:1/composition")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	console := httptest.NewTLSServer(nil)
	defer console.Close()
	assets := httptest.NewTLSServer(nil)
	defer assets.Close()
	var contacted atomic.Bool
	device := httptest.NewUnstartedServer(nil)
	device.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		contacted.Store(true)
		return nil, nil
	}}
	device.StartTLS()
	defer device.Close()
	for _, asset := range []string{"", assets.URL} {
		contacted.Store(false)
		process := config.Config{PublicOrigin: console.URL, MDM: &config.MDMConfig{DeviceOrigin: device.URL, AssetOrigin: asset}}
		service, err := newMDMMaintenanceRuntime(process, pool, audit.NewPostgresAppender(), nil, &countingPublisher{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = service.(*periodicMDMMaintenanceRunner).tlsExpiry.ChainExpiry(t.Context())
		if !errors.Is(err, credentialalarm.ErrTLSChainUnverified) || !contacted.Load() {
			t.Errorf("device contacted = %t, err = %v with asset origin %q", contacted.Load(), err, asset)
		}
	}
}

// The TLS chain observation runs at most once per interval, alarms through
// the shared catalogue entry, and a failed observation never ends the
// runner: it logs one fixed warning with the closed cause class only.
func TestMDMMaintenanceSweepPacesAndSurvivesTLSChainObservations(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	var logs bytes.Buffer
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, h.ApplicationPool(), audit.NewPostgresAppender(), nil, nil, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	runner := service.(*periodicMDMMaintenanceRunner)
	runner.localHealth = new(nodes.LocalHealth)
	publisher := &countingPublisher{}
	fake := &maintenanceTLSSource{err: errors.Join(credentialalarm.ErrTLSChainUnverified, errors.New("x509: certificate is valid for console.secret.example, not assets"))}
	runner.tlsExpiry, runner.tlsPublisher, runner.tlsProbeInterval = fake, publisher, time.Hour
	for tick := range 3 {
		if err := runner.sweep(ctx); err != nil {
			t.Fatalf("tick %d: sweep returned %v, want nil", tick, err)
		}
	}
	if !runner.localHealth.TLSUnobserved.Load() {
		t.Fatal("failed observation omitted from node health")
	}
	if fake.reads != 1 {
		t.Fatalf("observations=%d within one interval, want 1", fake.reads)
	}
	if got := bytes.Count(logs.Bytes(), []byte("MDM TLS chain expiry alarm tick skipped")); got != 1 || bytes.Contains(logs.Bytes(), []byte("secret.example")) || !bytes.Contains(logs.Bytes(), []byte(`"error.type":"tls-unverified"`)) {
		t.Fatalf("TLS alarm logs=%q, want one fixed warning with the closed cause only", logs.String())
	}
	// With a stored expiry inside a new window, a failed observation still
	// alarms and says so, without the error text.
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_tls_chain_observations(expires_at,observed_at) VALUES(clock_timestamp()+interval '20 days',clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	logs.Reset()
	runner.lastTLSProbe = time.Now().Add(-time.Hour)
	if err := runner.sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(publisher.events) != 1 || bytes.Count(logs.Bytes(), []byte("MDM TLS chain observation failed; alarm raised from the stored expiry")) != 1 || bytes.Contains(logs.Bytes(), []byte("tick skipped")) || bytes.Contains(logs.Bytes(), []byte("secret.example")) {
		t.Fatalf("published=%v logs=%q, want one stored-expiry alarm logged as raised", publisher.events, logs.String())
	}
	fake.err, fake.expiry = nil, time.Now().Add(10*24*time.Hour)
	runner.lastTLSProbe = time.Now().Add(-time.Hour)
	for range 2 {
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if runner.localHealth.TLSUnobserved.Load() {
		t.Fatal("recovered observation still shows as unverified")
	}
	if fake.reads != 3 || len(publisher.events) != 2 || !bytes.HasPrefix([]byte(publisher.events[1]), []byte("mdm.credential.expiring:")) {
		t.Fatalf("reads=%d published=%v, want one more observation and one more alarm", fake.reads, publisher.events)
	}
}
