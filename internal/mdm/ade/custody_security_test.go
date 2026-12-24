package ade

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestCustodyAccountStrictIdentity(t *testing.T) {
	now := time.Now().UTC()
	raw := constructedADEToken(t, now.Add(time.Hour))
	defer clear(raw)
	for _, tc := range []struct {
		name, body string
		valid      bool
		hint, org  string
	}{
		{"valid", `{"server_uuid":"opaque server","server_name":"name","admin_id":"hint","unknown_optional":true}`, true, "hint", ""},
		{"alias", `{"server_uuid":"opaque","server_name":"name","facilitator_id":"alias"}`, true, "alias", ""},
		{"invalid-admin-no-fallback", `{"server_uuid":"opaque","server_name":"name","admin_id":null,"facilitator_id":"alias"}`, false, "", ""},
		{"empty-admin-no-fallback", `{"server_uuid":"opaque","server_name":"name","admin_id":"","facilitator_id":"alias"}`, false, "", ""},
		{"missing-identity", `{"server_name":"name","admin_id":"hint"}`, false, "", ""},
		{"duplicate", `{"server_uuid":"opaque","server_uuid":"other","server_name":"name","admin_id":"hint"}`, false, "", ""},
		{"trailing", `{"server_uuid":"opaque","server_name":"name","admin_id":"hint"} {}`, false, "", ""},
		{"invalid-name", `{"server_uuid":"opaque","server_name":" name ","admin_id":"hint"}`, false, "", ""},
		// BMC-0341: org_id is the renewal key. It is optional; a present value
		// must be a bounded opaque identifier (a string, or an integer literal).
		{"org-string", `{"server_uuid":"opaque","server_name":"name","admin_id":"hint","org_id":"2000000001630588"}`, true, "hint", "2000000001630588"},
		{"org-integer", `{"server_uuid":"opaque","server_name":"name","admin_id":"hint","org_id":2000000001630588}`, true, "hint", "2000000001630588"},
		{"org-null", `{"server_uuid":"opaque","server_name":"name","admin_id":"hint","org_id":null}`, true, "hint", ""},
		{"org-empty-is-absent", `{"server_uuid":"opaque","server_name":"name","admin_id":"hint","org_id":""}`, true, "hint", ""},
		{"org-fraction", `{"server_uuid":"opaque","server_name":"name","admin_id":"hint","org_id":1.5}`, false, "", ""},
		{"org-object", `{"server_uuid":"opaque","server_name":"name","admin_id":"hint","org_id":{}}`, false, "", ""},
		{"org-control", `{"server_uuid":"opaque","server_name":"name","admin_id":"hint","org_id":"a\nb"}`, false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ClientConfig{UserAgent: "BrewMDM custody account fixture", Now: func() time.Time { return now }, Transport: custodyTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "mdmenrollment.apple.com" || r.Method != http.MethodGet {
					t.Fatal("account fixture escaped read-only fixed origin")
				}
				body := tc.body
				if r.URL.Path == "/session" {
					body = `{"auth_session_token":"synthetic-session"}`
				} else if r.URL.Path != "/account" {
					t.Fatal("unexpected endpoint")
				}
				return response(200, body, ""), nil
			})}
			client, err := NewClient(cfg, importTokenSource{raw, cfg.Now})
			if err != nil {
				t.Fatal(err)
			}
			defer client.ClearCredential()
			if err = client.BindCredential(t.Context(), CredentialCoordinates{TokenCustodyReference, "synthetic-version"}); err != nil {
				t.Fatal(err)
			}
			account, err := client.Account(t.Context())
			if tc.valid {
				if err != nil || account.AccountHint != tc.hint || account.OrgID != tc.org {
					t.Fatalf("valid account refused or misread: %v %q", err, account.OrgID)
				}
			} else if err == nil {
				t.Fatal("invalid authenticated account accepted")
			}
		})
	}
}

// A new admin_id needs the acknowledgment unless the server_uuid and a
// non-empty org_id are both unchanged: another admin of the same server and
// organisation is not a change of estate.
func TestAccountHintAcknowledgmentFollowsOrganisation(t *testing.T) {
	for _, tc := range []struct {
		name              string
		server, hint, org string
		account           AccountIdentity
		want              bool
	}{
		{"same-admin", "s", "admin", "org", AccountIdentity{ServerUUID: "s", AccountHint: "admin", OrgID: "other"}, false},
		{"same-org-other-admin", "s", "admin", "org", AccountIdentity{ServerUUID: "s", AccountHint: "other", OrgID: "org"}, false},
		{"other-org", "s", "admin", "org", AccountIdentity{ServerUUID: "s", AccountHint: "other", OrgID: "other"}, true},
		{"other-server", "s", "admin", "org", AccountIdentity{ServerUUID: "t", AccountHint: "other", OrgID: "org"}, true},
		{"prior-without-org", "s", "admin", "", AccountIdentity{ServerUUID: "s", AccountHint: "other", OrgID: "org"}, true},
		{"new-without-org", "s", "admin", "org", AccountIdentity{ServerUUID: "s", AccountHint: "other"}, true},
		{"neither-has-org", "s", "admin", "", AccountIdentity{ServerUUID: "s", AccountHint: "other"}, true},
	} {
		if got := accountHintNeedsAcknowledgment(tc.server, tc.hint, tc.org, tc.account); got != tc.want {
			t.Errorf("%s: needs acknowledgment=%v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCustodyBindingStrictCompleteBytes(t *testing.T) {
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Add(123456789 * time.Nanosecond)
	token := append([]byte(" \n"), constructedADEToken(t, expiry)...)
	token = append(token, '\n')
	defer clear(token)
	binding := tokenBinding{1, token, "opaque", "name", "hint", expiry}
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	c := CredentialCoordinates{TokenCustodyReference, "synthetic"}
	parsed, err := decodeTokenBinding(raw, c)
	if err != nil || !bytes.Equal(parsed.Token, token) || !parsed.ExpiresAt.Equal(expiry) {
		t.Fatal("exact token bytes or expiry changed")
	}
	clear(parsed.Token)
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"unknown-provenance", append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"onboarding":{"version":1}}`)...)},
		{"duplicate", append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"version":1}`)...)},
		{"trailing", append(append([]byte{}, raw...), []byte(` {}`)...)},
		{"wrong-version", bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1)},
		{"partial", []byte(`{"version":1}`)},
		{"expiry-mismatch", bytes.Replace(raw, []byte(expiry.Format(time.RFC3339Nano)), []byte(expiry.Add(time.Nanosecond).Format(time.RFC3339Nano)), 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := decodeTokenBinding(tc.raw, c)
			clear(b.Token)
			if !errors.Is(err, ErrCustodyUnavailable) {
				t.Fatal("malformed complete binding accepted")
			}
		})
	}
}

func completeCustodySchema(t *testing.T, prior bool) appschema.Source {
	t.Helper()
	// Reconstruct immutable038 from039's exact predecessor snapshot. A later
	// reserved ordinal (such as1000) must never enter either historical source.
	const priorDigest = "55737daae59eabd2b79a1da8ed09f91e8ece17aa26768655bddda05d923b592b"
	const targetDigest = "ade1f48b77c8e040cad01c6caa344627e6852bf822ea9965aae30dcc9256be84"
	compressed, err := fs.ReadFile(os.DirFS("../../../db/migrations"), "snapshots/"+priorDigest+".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := io.ReadAll(reader)
	closeErr := reader.Close()
	if err != nil || closeErr != nil {
		t.Fatal("read immutable038 snapshot", err, closeErr)
	}
	if (appschema.Source{SQL: snapshot, Digest: sha256.Sum256(snapshot)}).HexDigest() != priorDigest {
		t.Fatal("038 predecessor snapshot digest mismatch")
	}
	files := fstest.MapFS{}
	parts := strings.Split(string(snapshot), "-- brewmdm-schema-fragment: ")
	if len(parts) < 2 || parts[0] != "" {
		t.Fatal("038 snapshot missing canonical fragment headers")
	}
	for _, part := range parts[1:] {
		name, body, ok := strings.Cut(part, "\n")
		if _, duplicate := files[name]; !ok || duplicate {
			t.Fatal("038 snapshot has malformed or duplicate fragment")
		}
		files[name] = &fstest.MapFile{Data: []byte(body)}
	}
	source, err := appschema.Build(files)
	if err != nil || source.HexDigest() != priorDigest || !bytes.Equal(source.SQL, snapshot) {
		t.Fatal("038 snapshot is not exact canonical executable bytes", err)
	}
	if !prior {
		const targetFragment = "000000001002_ade_token_custody.sql"
		if _, exists := files[targetFragment]; exists {
			t.Fatal("039 fragment already in038 predecessor")
		}
		fragment, err := fs.ReadFile(os.DirFS("../../../db/schema"), targetFragment)
		if err != nil {
			t.Fatal(err)
		}
		files[targetFragment] = &fstest.MapFile{Data: fragment}
		source, err = appschema.Build(files)
		if err != nil || source.HexDigest() != targetDigest {
			t.Fatal("039 target is not exact immutable canonical source", err)
		}
	}
	migrationFiles := fstest.MapFS{}
	migrations, err := os.ReadDir("../../../db/migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range migrations {
		name := entry.Name()
		if !strings.HasSuffix(name, ".sql") || name[:3] > "039" || prior && name[:3] >= "039" {
			continue
		}
		// ReadDir supplies a single leaf name from the fixed trusted repository
		// directory; DirFS keeps the fixture read relative, with no operator path.
		raw, err := fs.ReadFile(os.DirFS("../../../db/migrations"), name)
		if err != nil {
			t.Fatal(err)
		}
		migrationFiles[name] = &fstest.MapFile{Data: raw}
	}
	source, err = appschema.WithMigrations(source, migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	last := source.Steps[len(source.Steps)-1]
	if prior {
		if last.ID != "038" || last.ToDigest != priorDigest {
			t.Fatal("038 predecessor ledger identity changed")
		}
	} else if last.ID != "039" || last.FromDigest != priorDigest || last.ToDigest != targetDigest {
		t.Fatal("039 immutable headers do not bind exact038/039")
	}
	return source
}

func TestCustodyMigrationPreservesEveryLegacyShape(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, reference, version string }{
		{"canonical-file", "/private/operator/token", "sha256:" + strings.Repeat("a", 64)},
		{"unsupported", "unsupported:unchanged", "opaque-version"},
		{"reserved-uuid", TokenCustodyReference, "22222222-2222-4222-8222-222222222222"},
		{"arbitrary-nonempty", " ", " "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testdb.StartEmpty(t)
			prior := completeCustodySchema(t, true)
			if err := appschema.Apply(t.Context(), h.MigrationPool(), prior); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,ade_cursor,ade_cursor_observed_at) VALUES('ade-token',$1,$2,'legacy-cursor','2030-01-01T00:00:00.123456Z')`, tc.reference, tc.version); err != nil {
				t.Fatal(err)
			}
			var before string
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT to_jsonb(c)::text FROM mdm_instance_credentials c WHERE credential_kind='ade-token'`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if err := appschema.Apply(t.Context(), h.MigrationPool(), completeCustodySchema(t, false)); err != nil {
				t.Fatalf("039 forward migration refused valid prior row: %v", err)
			}
			var after string
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT (to_jsonb(c)-'server_uuid'-'server_name')::text FROM mdm_instance_credentials c WHERE credential_kind='ade-token'`).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if before != after {
				t.Fatal("migration altered legacy fields or cursor")
			}
			if err := CheckImportState(t.Context(), h.ApplicationPool()); !errors.Is(err, ErrConversionRequired) {
				t.Fatalf("quarantine misclassified: %v", err)
			}
			var count int
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_token_custody`).Scan(&count); err != nil || count != 0 {
				t.Fatal("migration fabricated custody")
			}
			for _, statement := range []string{
				`UPDATE mdm_instance_credentials SET secret_version_locator='changed' WHERE credential_kind='ade-token'`,
				`UPDATE mdm_instance_credentials SET server_uuid='invented' WHERE credential_kind='ade-token'`,
				`UPDATE mdm_instance_credentials SET expires_at=clock_timestamp() WHERE credential_kind='ade-token'`,
			} {
				if _, err := h.ApplicationPool().Exec(t.Context(), statement); err == nil {
					t.Fatal("partial or legacy-to-legacy mutation accepted")
				}
			}
			if _, err := h.MigrationPool().Exec(t.Context(), `DELETE FROM mdm_instance_credentials WHERE credential_kind='ade-token'`); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator) VALUES('ade-token','unsupported:new','new')`); err == nil {
				t.Fatal("new quarantine accepted")
			}
		})
	}
}

func TestCustodyQuarantineRefusesBeforeFileCryptoNetwork(t *testing.T) {
	h := testdb.StartEmpty(t)
	if err := appschema.Apply(t.Context(), h.MigrationPool(), completeCustodySchema(t, true)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator) VALUES('ade-token','unsupported:old','opaque')`); err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(t.Context(), h.MigrationPool(), completeCustodySchema(t, false)); err != nil {
		t.Fatal(err)
	}
	envelope := &countingCustodyEnvelope{}
	source, err := NewPostgresTokenCustody(h.ApplicationPool(), envelope)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ClientConfig{UserAgent: "BrewMDM quarantine fixture", Transport: custodyTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("quarantine reached provider")
		return nil, errors.New("fixture")
	})}
	if err := source.ImportFile(t.Context(), "/missing-never-opened", ImportOptions{}, cfg); !errors.Is(err, ErrConversionRequired) {
		t.Fatalf("quarantine accessed source or crypto: %v", err)
	}
	if err := source.Import(t.Context(), []byte("invalid-token"), "", cfg); !errors.Is(err, ErrConversionRequired) {
		t.Fatal("quarantine bypassed via raw import")
	}
	if envelope.calls != 0 {
		t.Fatal("quarantine reached envelope")
	}
}

func TestCustodyAccountChangeAcknowledgmentAndNameContinuity(t *testing.T) {
	source, h, _, now := newADETokenCustodyFixture(t)
	raw := constructedADEToken(t, now.Add(time.Hour))
	defer clear(raw)
	cfg := custodyAccountFixture(t, "same-server", source.now, nil)
	if err := source.Import(t.Context(), raw, "", cfg); err != nil {
		t.Fatal(err)
	}
	base, _ := source.Coordinates(t.Context())
	original := cfg.Transport
	cfg.Transport = custodyTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/account" {
			return response(200, `{"server_uuid":"same-server","server_name":"renamed server","admin_id":"new-hint"}`, ""), nil
		}
		return original.RoundTrip(r)
	})
	if err := source.Import(t.Context(), raw, "", cfg); !errors.Is(err, ErrAccountHintChanged) {
		t.Fatalf("hint change not acknowledged: %v", err)
	}
	retained, _ := source.Coordinates(t.Context())
	if retained != base {
		t.Fatal("hint refusal mutated active binding")
	}
	if err := source.ImportWithOptions(t.Context(), raw, ImportOptions{AcknowledgeAccountHintChange: true}, cfg); err != nil {
		t.Fatal(err)
	}
	next, _ := source.Coordinates(t.Context())
	account, _, err := source.AccountMetadata(t.Context(), next)
	if err != nil || account.ServerName != "renamed server" || account.AccountHint != "new-hint" {
		t.Fatal("same UUID renamed server not adopted")
	}
	if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET expires_at=NULL,account_hint=NULL,server_uuid=NULL,server_name=NULL WHERE credential_kind='ade-token'`); err == nil {
		t.Fatal("sealed-to-quarantine downgrade accepted")
	}
}

func TestCustodyExactExpiryGuardAtEveryExchange(t *testing.T) {
	for _, stopAfter := range []int{0, 1, 2, 3} {
		t.Run(strconv.Itoa(stopAfter), func(t *testing.T) {
			source, h, _, now := newADETokenCustodyFixture(t)
			current := now
			source.now = func() time.Time { return current }
			expiry := now.Add(time.Hour).Add(123456789 * time.Nanosecond)
			raw := constructedADEToken(t, expiry)
			defer clear(raw)
			calls := 0
			cfg := ClientConfig{UserAgent: "BrewMDM exchange expiry fixture", Now: func() time.Time { return now }, Transport: custodyTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == stopAfter {
					current = expiry
				}
				if r.URL.Path == "/session" {
					return response(200, `{"auth_session_token":"synthetic"}`, ""), nil
				}
				return response(401, `{}`, ""), nil
			})}
			if stopAfter == 0 {
				current = expiry
			}
			err := source.Import(t.Context(), raw, "", cfg)
			if err == nil || calls != stopAfter {
				t.Fatalf("expiry guard dispatched exchange: calls=%d wanted=%d err=%v", calls, stopAfter, err)
			}
			var count int
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_token_custody`).Scan(&count); err != nil || count != 0 {
				t.Fatal("failed exchange created custody")
			}
		})
	}
}

func TestCustodyTransactionFaultRetainsHistoryAndCursor(t *testing.T) {
	source, h, _, now := newADETokenCustodyFixture(t)
	raw := constructedADEToken(t, now.Add(time.Hour))
	defer clear(raw)
	cfg := custodyAccountFixture(t, "same-server", source.now, nil)
	if err := source.Import(t.Context(), raw, "", cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET ade_cursor='retained-cursor',ade_cursor_observed_at=clock_timestamp() WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	base, _ := source.Coordinates(t.Context())
	if _, err := h.MigrationPool().Exec(t.Context(), `CREATE FUNCTION custody_test_commit_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic commit fault'; END $$; CREATE CONSTRAINT TRIGGER custody_test_commit_fault AFTER INSERT ON mdm_ade_token_custody DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION custody_test_commit_fault()`); err != nil {
		t.Fatal(err)
	}
	if err := source.Import(t.Context(), raw, "", cfg); !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatalf("deferred commit fault not refused: %v", err)
	}
	retained, _ := source.Coordinates(t.Context())
	if retained != base {
		t.Fatal("failed commit replaced active coordinate")
	}
	var count int
	var cursor string
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_token_custody`).Scan(&count); err != nil || count != 1 {
		t.Fatal("failed commit left orphan token")
	}
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT ade_cursor FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&cursor); err != nil || cursor != "retained-cursor" {
		t.Fatal("failed commit cleared cursor")
	}
}

func TestCustodyStaleBaseRefusesBeforeNextExchange(t *testing.T) {
	source, h, _, now := newADETokenCustodyFixture(t)
	raw := constructedADEToken(t, now.Add(time.Hour))
	defer clear(raw)
	initial := custodyAccountFixture(t, "same-server", source.now, nil)
	if err := source.Import(t.Context(), raw, "", initial); err != nil {
		t.Fatal(err)
	}
	calls := 0
	cfg := ClientConfig{UserAgent: "BrewMDM stale base fixture", Now: source.now, Transport: custodyTransport(func(_ *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			if err := source.Import(t.Context(), raw, "", initial); err != nil {
				t.Fatal(err)
			}
			return response(200, `{"auth_session_token":"synthetic"}`, ""), nil
		}
		t.Fatal("stale candidate reached account")
		return nil, errors.New("fixture")
	})}
	if err := source.Import(t.Context(), raw, "", cfg); err == nil || calls != 1 {
		t.Fatal("stale import not fenced")
	}
	var count int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_token_custody`).Scan(&count); err != nil || count != 2 {
		t.Fatal("stale refusal changed history")
	}
}

type countingCustodyEnvelope struct{ calls int }

func (e *countingCustodyEnvelope) SealMDMADEToken(context.Context, string, []byte) (brewcrypto.SealedMDMADEToken, error) {
	e.calls++
	return brewcrypto.SealedMDMADEToken{}, ErrCustodyUnavailable
}
func (e *countingCustodyEnvelope) OpenMDMADEToken(context.Context, string, brewcrypto.SealedMDMADEToken) ([]byte, error) {
	e.calls++
	return nil, ErrCustodyUnavailable
}
