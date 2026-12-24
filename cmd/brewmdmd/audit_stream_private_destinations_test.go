package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditstream"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func seedAuditStreamOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	return seedAuditStreamOwnerFreshness(ctx, t, harness, "clock_timestamp() - interval '2 hours'")
}

func seedAuditStreamOwnerFreshness(ctx context.Context, t *testing.T, harness *testdb.Harness, freshAt string) auth.Session {
	t.Helper()
	owner := seedUnboundOwner(ctx, t, harness, freshAt)
	testdb.SignIn(ctx, t, harness.ApplicationPool(), owner.ID)
	return owner
}

// seedUnboundOwner stores an Owner and a session that no identity provider
// proved, as a database from before the provider binding holds them.
func seedUnboundOwner(ctx context.Context, t *testing.T, harness *testdb.Harness, freshAt string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, "INSERT INTO users(id, role, state, created_at) VALUES ($1, 'owner', 'active', clock_timestamp())", userID); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("stream-token-"+sessionID.String())), sha256.Sum256([]byte("stream-csrf-"+sessionID.String()))
	if _, err := pool.Exec(ctx, "INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,"+freshAt+",clock_timestamp() - interval '2 hours',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')", sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

// #1674 AC1, AC2 and AC4: the production audit stream sender, composed as
// main composes it over the real runtime settings store, refuses a collector on
// a private address while the setting is at its shipped default, delivers to it
// once an Owner turns the setting on (read on the next attempt, with no
// restart), refuses it again when turned off, and refuses loopback, link-local
// and metadata addresses whatever the setting says. The change is audited with
// its before and after values.
func TestAuditStreamPrivateCollectorFollowsTheOwnerSettingOnEveryAttempt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startLedgerSchemaHarness(t)
	owner := seedAuditStreamOwner(ctx, t, harness)
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	key := runtimesettings.AuditStreamAllowPrivateDestinations.Key()

	var delivered atomic.Int32
	collector := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		delivered.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer collector.Close()
	roots := x509.NewCertPool()
	roots.AddCert(collector.Certificate())
	settings := auditstream.DefaultSettings()
	settings.RequestTimeout = 5 * time.Second
	sender := newAuditStreamSender(settings, store,
		auditstream.WithTLSConfig(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ServerName: "example.com"}),
		// The internal collector's name resolves to a private address; the
		// dial reaches the local test collector.
		auditstream.WithResolver(func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("10.20.30.40")}}, nil
		}),
		auditstream.WithDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, collector.Listener.Addr().String())
		}))
	_, port, _ := net.SplitHostPort(collector.Listener.Addr().String())
	target := auditstream.Target{Kind: auditstream.KindHTTPS, Endpoint: "https://collector.internal:" + port}
	records := []auditstream.Record{{ID: uuid.NewString(), EventType: "user.authenticated", OccurredAt: time.Now().UTC(), JSON: []byte("{}")}}
	send := func(target auditstream.Target) error { return sender.Send(ctx, target, nil, records) }
	requireRefused := func(label string, target auditstream.Target) {
		t.Helper()
		var sendErr *auditstream.SendError
		if err := send(target); !errors.As(err, &sendErr) || sendErr.Code != auditstream.FailureUnsafeDestination {
			t.Fatalf("%s: %v, want an unsafe-destination refusal", label, err)
		}
	}

	if allowed, err := runtimesettings.AuditStreamAllowPrivateDestinations.Get(ctx, store); err != nil || allowed {
		t.Fatalf("shipped default = %t, %v; want off", allowed, err)
	}
	requireRefused("setting off", target)
	if delivered.Load() != 0 {
		t.Fatal("a refused collector was contacted")
	}

	if _, err := store.Update(ctx, owner, key, json.RawMessage("true"), 0); err != nil {
		t.Fatal(err)
	}
	if err := send(target); err != nil || delivered.Load() != 1 {
		t.Fatalf("setting on: err %v, deliveries %d; want one accepted delivery", err, delivered.Load())
	}
	for _, endpoint := range []string{"https://127.0.0.1/", "https://[::1]/", "https://169.254.169.254/latest", "https://100.100.100.200/"} {
		requireRefused("setting on, "+endpoint, auditstream.Target{Kind: auditstream.KindHTTPS, Endpoint: endpoint})
	}
	requireRefused("setting on, syslog loopback", auditstream.Target{Kind: auditstream.KindSyslogTLS, Endpoint: "127.0.0.1:6514"})

	if _, err := store.Update(ctx, owner, key, json.RawMessage("false"), 1); err != nil {
		t.Fatal(err)
	}
	requireRefused("setting turned off again", target)
	if delivered.Load() != 1 {
		t.Fatalf("deliveries = %d after the setting went off, want 1", delivered.Load())
	}

	rows, err := harness.MigrationPool().Query(ctx, "SELECT data FROM audit_events WHERE event_type = 'settings.runtime.changed' ORDER BY occurred_at, id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var facts []map[string]any
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var fact map[string]any
		if err := json.Unmarshal(raw, &fact); err != nil {
			t.Fatal(err)
		}
		facts = append(facts, fact)
	}
	if len(facts) != 2 || facts[0]["key"] != key || facts[0]["before"] != false || facts[0]["after"] != true || facts[1]["before"] != true || facts[1]["after"] != false {
		t.Fatalf("audit facts = %v", facts)
	}
}

// A settings store that cannot answer leaves private destinations refused.
func TestAuditStreamPrivatePolicyFailsClosedWhenTheSettingCannotBeRead(t *testing.T) {
	failing := runtimesettings.NewStore(nil, runtimesettings.Shipped)
	allowed, err := auditStreamPrivatePolicy(failing)(context.Background())
	if allowed && err == nil {
		t.Fatal("an unreadable setting allowed private destinations")
	}
}

type streamCipher struct{}

func (streamCipher) Seal(_ context.Context, revision string, plaintext []byte) (endpointsecret.SealedValue, error) {
	return endpointsecret.SealedValue{DEKGeneration: 1, AADVersion: 1, Nonce: []byte("nonce"), Tag: []byte("tag"),
		Ciphertext: []byte("sealed:" + revision + ":" + base64.StdEncoding.EncodeToString(plaintext))}, nil
}

func (streamCipher) Open(_ context.Context, revision string, sealed endpointsecret.SealedValue) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimPrefix(string(sealed.Ciphertext), "sealed:"+revision+":"))
}

// Review of #1677: DeliverOnce holds a pool connection in its transaction while
// it sends, so the policy read must go through that transaction. With a pool of
// one connection a nested pool read would wait until the request timeout and
// fail every delivery, even to a collector that is allowed.
func TestAuditStreamDeliveryReadsThePrivatePolicyThroughItsTransactionOnAOneConnectionPool(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	owner := seedAuditStreamOwnerFreshness(ctx, t, harness, "clock_timestamp()")
	normal := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	if _, err := normal.Update(ctx, owner, runtimesettings.AuditStreamAllowPrivateDestinations.Key(), json.RawMessage("true"), 0); err != nil {
		t.Fatal(err)
	}
	configurer, err := auditstream.NewService(auditstream.Dependencies{Pool: harness.ApplicationPool(), Cipher: streamCipher{}, Audit: audit.NewPostgresAppender(), Sender: auditstream.NewNetSender(auditstream.DefaultSettings()), Settings: auditstream.DefaultSettings()})
	if err != nil {
		t.Fatal(err)
	}

	var delivered atomic.Int32
	collector := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		delivered.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer collector.Close()
	_, port, _ := net.SplitHostPort(collector.Listener.Addr().String())
	if _, err := configurer.Configure(ctx, owner, auditstream.Input{Kind: auditstream.KindHTTPS, Endpoint: "https://collector.internal:" + port, Secret: "SYNTHETIC-SIGNING-SECRET"}); err != nil {
		t.Fatal(err)
	}

	config := harness.ApplicationPool().Config().Copy()
	config.MaxConns = 1
	single, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer single.Close()
	roots := x509.NewCertPool()
	roots.AddCert(collector.Certificate())
	settings := auditstream.DefaultSettings()
	settings.RequestTimeout = 5 * time.Second
	sender := newAuditStreamSender(settings, runtimesettings.NewStore(single, runtimesettings.Shipped),
		auditstream.WithTLSConfig(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ServerName: "example.com"}),
		auditstream.WithResolver(func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("10.20.30.40")}}, nil
		}),
		auditstream.WithDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, collector.Listener.Addr().String())
		}))
	service, err := auditstream.NewService(auditstream.Dependencies{Pool: single, Cipher: streamCipher{}, Audit: audit.NewPostgresAppender(), Sender: sender, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := service.DeliverOnce(ctx)
	if err != nil || outcome.Delivered == 0 || outcome.Failure != nil || delivered.Load() == 0 {
		t.Fatalf("delivery on a one-connection pool: outcome %+v, err %v, deliveries %d", outcome, err, delivered.Load())
	}
}
