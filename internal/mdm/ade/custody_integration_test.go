package ade

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type custodyTransport func(*http.Request) (*http.Response, error)

func (f custodyTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

var (
	adeCustodySchemaOnce   sync.Once
	adeCustodySchemaSource appschema.Source
	adeCustodySchemaErr    error
)

func newADETokenCustodyFixture(t *testing.T) (*PostgresTokenCustody, *testdb.Harness, *brewcrypto.InstanceDEKManager, time.Time) {
	t.Helper()
	adeCustodySchemaOnce.Do(func() {
		files := fstest.MapFS{}
		for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000040_endpoint_device.sql", "000000000180_mdm_enrolments.sql", "000000000182_mdm_credentials.sql"} {
			raw, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
			if err != nil {
				adeCustodySchemaErr = err
				return
			}
			files[name] = &fstest.MapFile{Data: raw}
		}
		fragments, err := filepath.Glob("../../../db/schema/*_ade_token_custody.sql")
		if err != nil || len(fragments) != 1 {
			adeCustodySchemaErr = errors.New("ADE custody fragment absent or ambiguous")
			return
		}
		fragment, err := os.ReadFile(fragments[0])
		if err != nil {
			adeCustodySchemaErr = err
			return
		}
		files["000000001002_ade_token_custody.sql"] = &fstest.MapFile{Data: fragment}
		adeCustodySchemaSource, adeCustodySchemaErr = appschema.Build(files)
	})
	if adeCustodySchemaErr != nil {
		t.Fatal(adeCustodySchemaErr)
	}
	h := testdb.StartWithSchema(t, adeCustodySchemaSource)
	wrapping := sha256.Sum256([]byte("synthetic ADE wrapping key"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	var instance string
	if err = h.ApplicationPool().QueryRow(t.Context(), `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	source, err := NewPostgresTokenCustody(h.ApplicationPool(), manager)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	source.now = func() time.Time { return now }
	return source, h, manager, now
}

func constructedADEToken(t *testing.T, expiry time.Time) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"consumer_key": "synthetic-consumer-marker", "consumer_secret": "synthetic-secret-marker", "access_token": "synthetic-access-marker", "access_secret": "synthetic-access-secret-marker", "access_token_expiry": expiry.Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func custodyAccountFixture(t *testing.T, server string, now func() time.Time, accountBarrier func()) ClientConfig {
	t.Helper()
	return ClientConfig{UserAgent: "BrewMDM custody fixture", Now: now, Transport: custodyTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "mdmenrollment.apple.com" {
			t.Error("unexpected origin")
			return nil, errors.New("fixture origin refused")
		}
		response := ""
		switch r.URL.Path {
		case "/session":
			response = `{"auth_session_token":"synthetic-session-marker"}`
		case "/account":
			if r.Method != http.MethodGet {
				t.Error("account read mutated upstream")
			}
			if accountBarrier != nil {
				accountBarrier()
			}
			response = `{"server_uuid":"` + server + `","server_name":"synthetic server","admin_id":"synthetic-account-hint","org_email":"not-retained"}`
		default:
			t.Error("unexpected request")
			return nil, errors.New("fixture endpoint refused")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(response))}, nil
	})}
}

func TestADETokenEncryptedImportReplacement(t *testing.T) {
	t.Parallel()
	source, h, manager, now := newADETokenCustodyFixture(t)
	raw := constructedADEToken(t, now.Add(time.Hour))
	defer clear(raw)
	server := "first-opaque-server"
	cfg := custodyAccountFixture(t, server, source.now, nil)
	if err := source.Import(t.Context(), raw, "", cfg); err != nil {
		t.Fatalf("first encrypted import: %v", err)
	}
	coords, err := source.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	token, err := source.Load(t.Context(), coords)
	if err != nil {
		t.Fatal(err)
	}
	// Independent loads must remain usable when another caller clears its copy;
	// clearing a returned token must not poison a later load of this coordinate.
	other, err := source.Load(t.Context(), coords)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Clear()
	token.Clear()
	if other.coordinates != coords || !other.expiresAt.Equal(now.Add(time.Hour)) ||
		!bytes.Equal(other.consumerKey, []byte("synthetic-consumer-marker")) ||
		!bytes.Equal(other.consumerSecret, []byte("synthetic-secret-marker")) ||
		!bytes.Equal(other.accessToken, []byte("synthetic-access-marker")) ||
		!bytes.Equal(other.accessSecret, []byte("synthetic-access-secret-marker")) {
		t.Fatal("clearing one loaded token changed another caller's detached buffers")
	}
	other.Clear()
	reloaded, err := source.Load(t.Context(), coords)
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Clear()
	if reloaded.coordinates != coords || !reloaded.expiresAt.Equal(now.Add(time.Hour)) ||
		!bytes.Equal(reloaded.consumerKey, []byte("synthetic-consumer-marker")) ||
		!bytes.Equal(reloaded.consumerSecret, []byte("synthetic-secret-marker")) ||
		!bytes.Equal(reloaded.accessToken, []byte("synthetic-access-marker")) ||
		!bytes.Equal(reloaded.accessSecret, []byte("synthetic-access-secret-marker")) {
		t.Fatal("clearing loaded tokens poisoned a repeated custody load")
	}
	var sealed brewcrypto.SealedMDMADEToken
	var hint, identity string
	var expiry time.Time
	if err = h.ApplicationPool().QueryRow(t.Context(), `SELECT t.dek_generation,t.aad_version,t.nonce,t.ciphertext,t.tag,c.account_hint,c.server_uuid,c.expires_at FROM mdm_ade_token_custody t JOIN mdm_instance_credentials c ON c.secret_version_locator=t.custody_id::text`).Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag, &hint, &identity, &expiry); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed.Ciphertext, []byte("synthetic")) || hint != "synthetic-account-hint" || identity != server || !expiry.Equal(now.Add(time.Hour)) {
		t.Fatal("custody metadata or encryption incorrect")
	}
	if plaintext, err := manager.OpenMDMADEToken(t.Context(), uuid.NewString(), sealed); err == nil || len(plaintext) != 0 {
		clear(plaintext)
		t.Fatal("ciphertext was not bound to its immutable custody record")
	}
	if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_ade_token_custody SET ciphertext=decode('01','hex')`); err == nil {
		t.Fatal("application role can rewrite immutable ciphertext")
	}
	if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET ade_cursor='old-cursor',ade_cursor_observed_at=clock_timestamp() WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	server = "second-opaque-server"
	cfg = custodyAccountFixture(t, server, source.now, nil)
	for _, confirmation := range []string{"", "wrong-server"} {
		if err := source.Import(t.Context(), raw, confirmation, cfg); !errors.Is(err, ErrServerChanged) {
			t.Fatalf("unconfirmed replacement: %v", err)
		}
		retained, err := source.Coordinates(t.Context())
		if err != nil || retained != coords {
			t.Fatal("refusal mutated active credential")
		}
	}
	if err := source.Import(t.Context(), raw, server, cfg); err != nil {
		t.Fatal(err)
	}
	if token, err := source.Load(t.Context(), coords); err == nil {
		token.Clear()
		t.Fatal("retired coordinate still active")
	}
	next, err := source.Coordinates(t.Context())
	if err != nil || next == coords {
		t.Fatal("replacement did not rotate custody")
	}
	var clearedCursor bool
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT ade_cursor IS NULL AND ade_cursor_observed_at IS NULL FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&clearedCursor); err != nil || !clearedCursor {
		t.Fatal("replacement retained prior-server cursor")
	}
	// Each metadata field is authenticated inside the encrypted binding, not
	// merely copied into unauthenticated columns for the alarm/read consumers.
	for _, column := range []string{"server_uuid", "server_name", "account_hint", "expires_at"} {
		t.Run(column, func(t *testing.T) {
			// Commit the tamper so the real application reader sees it. Restore
			// from the verified values after every case, never bypass verification.
			value := "'tampered'"
			if column == "expires_at" {
				value = "expires_at + interval '1 hour'"
			}
			if _, err := h.MigrationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET `+column+`=`+value+` WHERE credential_kind='ade-token'`); err != nil {
				t.Fatal(err)
			}
			if token, err := source.Load(t.Context(), next); !errors.Is(err, ErrCustodyUnavailable) {
				token.Clear()
				t.Fatal("metadata substitution accepted")
			}
			if _, err := source.ExpiryAlarm(t.Context()); !errors.Is(err, ErrCustodyUnavailable) {
				t.Fatal("expiry consumer accepted unauthenticated metadata")
			}
			if _, err := h.MigrationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET server_uuid=$1,server_name='synthetic server',account_hint='synthetic-account-hint',expires_at=$2 WHERE credential_kind='ade-token'`, server, expiry); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A database-only writer must not turn A -> B into an apparently harmless
// B -> B renewal. Authentication is independent of the old token's usability.
func TestADEReplacementAuthenticatesPriorBinding(t *testing.T) {
	t.Parallel()
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired=%t", expired), func(t *testing.T) {
			source, h, _, now := newADETokenCustodyFixture(t)
			oldRaw := constructedADEToken(t, now.Add(time.Hour))
			defer clear(oldRaw)
			if err := source.Import(t.Context(), oldRaw, "", custodyAccountFixture(t, "server-a", source.now, nil)); err != nil {
				t.Fatal(err)
			}
			if expired {
				source.now = func() time.Time { return now.Add(2 * time.Hour) }
			}
			incoming := constructedADEToken(t, now.Add(4*time.Hour))
			defer clear(incoming)
			cfg := custodyAccountFixture(t, "server-b", source.now, nil)
			// The application role has exactly the production metadata permissions.
			if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET server_uuid='server-b',ade_cursor='prior-cursor',ade_cursor_observed_at=clock_timestamp() WHERE credential_kind='ade-token'`); err != nil {
				t.Fatal(err)
			}
			readState := func() (string, string) {
				t.Helper()
				var credential, custody string
				if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT row_to_json(c)::text FROM mdm_instance_credentials c WHERE credential_kind='ade-token'`).Scan(&credential); err != nil {
					t.Fatal(err)
				}
				if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT COALESCE(json_agg(t ORDER BY custody_id)::text,'[]') FROM mdm_ade_token_custody t`).Scan(&custody); err != nil {
					t.Fatal(err)
				}
				return credential, custody
			}
			beforeCredential, beforeCustody := readState()
			for _, confirmation := range []string{"", "server-b"} {
				err := source.Import(t.Context(), incoming, confirmation, cfg)
				afterCredential, afterCustody := readState()
				if !errors.Is(err, ErrCustodyUnavailable) {
					t.Fatalf("replacement trusted substituted prior server identity: %v", err)
				}
				if afterCredential != beforeCredential || afterCustody != beforeCustody {
					t.Fatal("refusal changed ciphertext, active coordinates, metadata or cursor")
				}
			}
			if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET server_uuid='server-a' WHERE credential_kind='ade-token'`); err != nil {
				t.Fatal(err)
			}
			if err := source.Import(t.Context(), incoming, "", cfg); !errors.Is(err, ErrServerChanged) {
				t.Fatalf("authenticated prior server did not require explicit change confirmation: %v", err)
			}
			// In particular an expired but authentic prior binding can be renewed.
			if err := source.Import(t.Context(), incoming, "", custodyAccountFixture(t, "server-a", source.now, nil)); err != nil {
				t.Fatalf("normal same-server renewal refused: %v", err)
			}
			coordinates, err := source.Coordinates(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			token, err := source.Load(t.Context(), coordinates)
			if err != nil {
				t.Fatal(err)
			}
			token.Clear()
		})
	}
}

func TestADENanosecondExpiryCustodyLifecycle(t *testing.T) {
	t.Parallel()
	source, h, _, now := newADETokenCustodyFixture(t)
	current := now
	source.now = func() time.Time { return current }
	expiry := now.Add(time.Hour).Add(123456789 * time.Nanosecond)
	raw := constructedADEToken(t, expiry)
	defer clear(raw)
	cfg := custodyAccountFixture(t, "nano-server", source.now, nil)
	accountTransport := cfg.Transport
	requests := 0
	cfg.Transport = custodyTransport(func(r *http.Request) (*http.Response, error) {
		requests++
		if r.URL.Path == "/server/devices" {
			if r.URL.Host != "mdmenrollment.apple.com" || r.Method != http.MethodPost {
				t.Fatal("unexpected device fetch boundary")
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"devices":[],"cursor":"nano-cursor","more_to_follow":false,"fetched_until":"2026-01-01T00:00:00Z"}`))}, nil
		}
		return accountTransport.RoundTrip(r)
	})
	if err := source.Import(t.Context(), raw, "", cfg); err != nil {
		t.Fatalf("nanosecond import: %v", err)
	}
	coordinates, err := source.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var databaseExpiry time.Time
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT expires_at FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&databaseExpiry); err != nil {
		t.Fatal(err)
	}
	if !databaseExpiry.Equal(expiry.UTC().Truncate(time.Microsecond)) || databaseExpiry.Equal(expiry) {
		t.Fatal("fixture did not discriminate PostgreSQL's microsecond projection")
	}
	// Independently observe each consumer so RED identifies all affected paths,
	// rather than ending after the first credential-load failure.
	for _, operation := range []string{"account", "fetch-devices", "alarm"} {
		t.Run(operation, func(t *testing.T) {
			if operation == "alarm" {
				alarm, err := source.ExpiryAlarm(t.Context())
				if err != nil || alarm == nil || !alarm.ExpiresAt.Equal(expiry) {
					t.Fatalf("nanosecond alarm lost exact authenticated expiry: %v", err)
				}
				return
			}
			client, err := NewClient(cfg, source)
			if err != nil {
				t.Fatal(err)
			}
			defer client.ClearCredential()
			if err := client.BindCredential(t.Context(), coordinates); err != nil {
				t.Fatalf("nanosecond %s could not load installed custody: %v", operation, err)
			}
			if operation == "account" {
				if _, err := client.Account(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else if _, err := client.FetchDevices(t.Context(), ""); err != nil {
				t.Fatal(err)
			}
		})
	}
	if t.Failed() {
		return
	}
	client, err := NewClient(cfg, source)
	if err != nil {
		t.Fatal(err)
	}
	defer client.ClearCredential()
	// Request usability is governed by the exact token expiry, not the lossy
	// database projection: these final 789ns must not be silently discarded.
	current = databaseExpiry.Add(500 * time.Nanosecond)
	if err := client.BindCredential(t.Context(), coordinates); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Account(t.Context()); err != nil {
		t.Fatalf("credential expired at the database projection instead of exact expiry: %v", err)
	}
	current = expiry
	beforeExpiryRequest := requests
	_, err = client.Account(t.Context())
	errorCode(t, err, "credential-expired")
	if requests != beforeExpiryRequest {
		t.Fatal("request at exact expiry reached the network")
	}
	alarm, err := source.ExpiryAlarm(t.Context())
	if err != nil || alarm == nil || !alarm.Expired || !alarm.ExpiresAt.Equal(expiry) {
		t.Fatal("exact-expiry renewal alarm unavailable")
	}
	// Renewal authenticates the expired nanosecond binding without granting it
	// credential usability. A confirmed different-server replacement also works.
	for _, replacementServer := range []string{"nano-server", "different-nano-server"} {
		nextExpiry := current.Add(2 * time.Hour).Truncate(time.Second).Add(987654321 * time.Nanosecond)
		nextRaw := constructedADEToken(t, nextExpiry)
		nextCfg := custodyAccountFixture(t, replacementServer, source.now, nil)
		confirmation := ""
		if replacementServer != "nano-server" {
			confirmation = replacementServer
		}
		err := source.Import(t.Context(), nextRaw, confirmation, nextCfg)
		clear(nextRaw)
		if err != nil {
			t.Fatalf("nanosecond renewal/replacement failed: %v", err)
		}
		next, err := source.Coordinates(t.Context())
		if err != nil || next == coordinates {
			t.Fatal("renewal/replacement did not rotate custody")
		}
		token, err := source.Load(t.Context(), next)
		if err != nil || !token.expiresAt.Equal(nextExpiry) {
			token.Clear()
			t.Fatalf("nanosecond renewal/replacement installed unusable or rounded token: %v", err)
		}
		token.Clear()
		coordinates = next
	}
	// Projection comparison admits only precision normalization, not metadata
	// substitutions even as small as a single representable database microsecond.
	if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET expires_at=expires_at+interval '1 microsecond' WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	if token, err := source.Load(t.Context(), coordinates); !errors.Is(err, ErrCustodyUnavailable) {
		token.Clear()
		t.Fatal("microsecond metadata expiry substitution accepted")
	}
	if _, err := source.ExpiryAlarm(t.Context()); !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatal("alarm accepted microsecond metadata expiry substitution")
	}
}

func TestADEExpiryAlarmConsumesAuthenticatedCustody(t *testing.T) {
	t.Parallel()
	source, _, _, now := newADETokenCustodyFixture(t)
	expiry := now.Add(61 * 24 * time.Hour)
	raw := constructedADEToken(t, expiry)
	defer clear(raw)
	if err := source.Import(t.Context(), raw, "", custodyAccountFixture(t, "alarm-server", source.now, nil)); err != nil {
		t.Fatal(err)
	}
	if alarm, err := source.ExpiryAlarm(t.Context()); err != nil || alarm != nil {
		t.Fatalf("premature expiry alarm: %v", err)
	}
	for _, days := range []int{60, 30, 14, 7, 0, -1} {
		current := expiry.Add(-time.Duration(days) * 24 * time.Hour)
		source.now = func() time.Time { return current }
		alarm, err := source.ExpiryAlarm(t.Context())
		window := days
		if window <= 0 {
			window = 7
		}
		if err != nil || alarm == nil {
			t.Fatalf("renewal alarm missing at %d days: %v", days, err)
		}
		if alarm.AccountHint != "synthetic-account-hint" || alarm.ServerUUID != "alarm-server" || !alarm.ExpiresAt.Equal(expiry) || alarm.WindowDays != window || alarm.Expired != (days <= 0) {
			t.Fatal("alarm consumed wrong metadata or threshold")
		}
		serialized, err := json.Marshal(alarm)
		if err != nil || string(serialized) != "{}" || strings.Contains(fmt.Sprintf("%+v", alarm), "synthetic") {
			t.Fatal("generic alarm formatting disclosed renewal metadata")
		}
	}
	coordinates, err := source.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if token, err := source.Load(t.Context(), coordinates); err == nil {
		token.Clear()
		t.Fatal("renewal alarm made expired token usable")
	}
}

func TestADEConcurrentFirstInstallationCannotChangeServer(t *testing.T) {
	t.Parallel()
	source, h, _, now := newADETokenCustodyFixture(t)
	raw := constructedADEToken(t, now.Add(time.Hour))
	defer clear(raw)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ready := make(chan struct{}, 2)
	release := make(chan struct{})
	results := make(chan error, 2)
	barrier := func() {
		ready <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
	}
	for _, server := range []string{"first-candidate", "other-candidate"} {
		cfg := custodyAccountFixture(t, server, source.now, barrier)
		go func() { results <- source.Import(ctx, raw, "", cfg) }()
	}
	for range 2 {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("concurrent imports did not reach account boundary")
		}
	}
	close(release)
	installed, refused := 0, 0
	for range 2 {
		select {
		case err := <-results:
			switch {
			case err == nil:
				installed++
			case errors.Is(err, ErrStaleImport):
				// Concurrent candidate was verified against a superseded base.
				refused++
			default:
				t.Fatalf("unexpected concurrent import outcome: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("concurrent imports did not finish")
		}
	}
	var custodyRows int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_token_custody`).Scan(&custodyRows); err != nil || installed != 1 || refused != 1 || custodyRows != 1 {
		t.Fatalf("first-install serialization failed: installed=%d refused=%d rows=%d err=%v", installed, refused, custodyRows, err)
	}
}
