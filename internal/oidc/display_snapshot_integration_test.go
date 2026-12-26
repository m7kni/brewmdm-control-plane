package oidc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	fixtureDisplayName  = "Synthetic Display"
	fixtureDisplayEmail = "Display@fixture.example.test"
)

func TestOIDCDisplaySnapshotFromVerifiedCeremony(t *testing.T) {
	t.Parallel()
	f := newDisplayFixture(t)
	f.initializeCipher(t)
	f.service.fixtureDisplayCipher = f.factory
	// A just-in-time user holds no console role and so gets no session; the
	// ceremony's display snapshot is stored for a user that already has a role.
	user, _ := f.link(t, "fixture-jit", "auditor")
	session, err := f.signIn(t, "fixture-jit", map[string]any{
		"name": fixtureDisplayName, "email": fixtureDisplayEmail, "email_verified": true,
	})
	if err != nil || session.UserID != user {
		t.Fatal("verified ceremony refused")
	}
	f.assertDisplay(t, session, `{"name":"Synthetic Display","email":"Display@fixture.example.test","emailVerified":true}`)
	f.assertCeremonyEvidence(t, session, 1)
}

// A just-in-time user through the display path is created with no role, gets
// no session and no display snapshot, and persists so a role can be assigned.
func TestOIDCDisplaySnapshotJITUserHasNoRoleAndNoSession(t *testing.T) {
	t.Parallel()
	f := newDisplayFixture(t)
	f.initializeCipher(t)
	f.service.fixtureDisplayCipher = f.factory
	claims := map[string]any{"name": fixtureDisplayName, "email": fixtureDisplayEmail, "email_verified": true}
	for range 2 { // the persisted user is refused the same way on a later sign-in
		if session, err := f.signIn(t, "fixture-jit-norole", claims); !errors.Is(err, ErrUnavailable) || len(session.SessionToken) != 0 {
			t.Fatalf("role-less JIT sign-in = %#v, %v; want ErrUnavailable and no session", session, err)
		}
	}
	var role *string
	var users, identities, sessions, audits int
	var snapshots string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `
SELECT (SELECT role FROM access_assignments), (SELECT count(*) FROM users), (SELECT count(*) FROM oidc_identities),
       (SELECT count(*) FROM sessions), (SELECT count(*) FROM audit_events WHERE event_type = 'user.authenticated')`).
		Scan(&role, &users, &identities, &sessions, &audits); err != nil {
		t.Fatal(err)
	}
	if role != nil || users != 1 || identities != 1 || sessions != 0 || audits != 0 {
		t.Fatalf("role-less JIT effects role=%v users=%d identities=%d sessions=%d audits=%d", role, users, identities, sessions, audits)
	}
	if snapshots = f.effects(t).snapshots; snapshots != "[]" {
		t.Fatalf("role-less JIT stored a display snapshot: %s", snapshots)
	}
}

func TestOIDCDisplaySnapshotReplacesLinkedClaims(t *testing.T) {
	t.Parallel()
	f := newDisplayFixture(t)
	f.initializeCipher(t)
	f.service.fixtureDisplayCipher = f.factory
	user, _ := f.link(t, "fixture-linked", "owner")
	cases := []struct {
		label  string
		claims map[string]any
		want   string
	}{
		{"present", map[string]any{"name": fixtureDisplayName, "email": fixtureDisplayEmail, "email_verified": true},
			`{"name":"Synthetic Display","email":"Display@fixture.example.test","emailVerified":true}`},
		{"withdrawn", nil, `{"name":null,"email":null,"emailVerified":null}`},
		{"malformed name", map[string]any{"name": []string{fixtureDisplayName}, "email": fixtureDisplayEmail, "email_verified": true},
			`{"name":null,"email":"Display@fixture.example.test","emailVerified":true}`},
		{"string verification", map[string]any{"name": fixtureDisplayName, "email": fixtureDisplayEmail, "email_verified": "true"},
			`{"name":"Synthetic Display","email":null,"emailVerified":null}`},
		{"false verification", map[string]any{"email": fixtureDisplayEmail, "email_verified": false},
			`{"name":null,"email":null,"emailVerified":null}`},
		{"case alias", map[string]any{"Name": fixtureDisplayName, "email": fixtureDisplayEmail, "Email_Verified": true},
			`{"name":null,"email":null,"emailVerified":null}`},
		{"non-bare email", map[string]any{"name": fixtureDisplayName, "email": fixtureDisplayName + " <" + fixtureDisplayEmail + ">", "email_verified": true},
			`{"name":"Synthetic Display","email":null,"emailVerified":null}`},
		{"blank name", map[string]any{"name": "  "}, `{"name":null,"email":null,"emailVerified":null}`},
		{"name control characters", map[string]any{"name": "fixture\nvalue"}, `{"name":null,"email":null,"emailVerified":null}`},
		{"invalid Unicode", map[string]any{"name": json.RawMessage(`"\udc00"`), "email": fixtureDisplayEmail, "email_verified": true},
			`{"name":null,"email":"Display@fixture.example.test","emailVerified":true}`},
	}
	for i, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			session, err := f.signIn(t, "fixture-linked", tc.claims)
			if err != nil || session.UserID != user {
				t.Fatalf("optional claims changed linked sign-in authority: err=%v", err)
			}
			f.assertDisplay(t, session, tc.want)
			f.assertCeremonyEvidence(t, session, i+1)
		})
	}
	var retained bool
	if f.logs.Len() != 0 {
		t.Fatal("successful fixture ceremonies emitted operational log evidence")
	}
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `
SELECT (SELECT role = 'owner' FROM access_assignments WHERE user_id = $1)
   AND (SELECT count(*) = 1 FROM users)
   AND (SELECT count(*) = 1 FROM oidc_display_snapshots)
   AND (SELECT count(*) = 0 FROM user_email_identities)`, user).Scan(&retained); err != nil || !retained {
		t.Fatal("display replacement changed account authority or retained history")
	}
}

func TestOIDCDisplaySnapshotRequiresOptInAndVerifiedCeremony(t *testing.T) {
	t.Parallel()
	f := newDisplayFixture(t)
	claims := map[string]any{"name": fixtureDisplayName, "email": fixtureDisplayEmail, "email_verified": true}
	// The ordinary constructor's path must not depend on either the display
	// table or an instance envelope. Rename the table on this isolated clone.
	f.execFixture(t, `ALTER TABLE oidc_display_snapshots RENAME TO fixture_unavailable_snapshots`)
	f.link(t, "fixture-default", "auditor")
	session, err := f.signIn(t, "fixture-default", claims)
	if err != nil {
		t.Fatal("default login consulted unavailable display resources")
	}
	f.assertCeremonyEvidence(t, session, 1)
	f.execFixture(t, `ALTER TABLE fixture_unavailable_snapshots RENAME TO oidc_display_snapshots`)
	before := f.effects(t)
	if before.snapshots != "[]" || f.logs.Len() != 0 {
		t.Fatal("default login emitted display evidence")
	}

	f.initializeCipher(t)
	f.service.fixtureDisplayCipher = f.factory
	claims["nonce"] = "unrelated-fixture-nonce"
	f.assertRefusal(t, "fixture-unverified", claims, obs.CauseIDTokenNonceMismatch, "")
	f.assertNoEffects(t, before)
}

func TestOIDCDisplaySnapshotRollsBackWithLogin(t *testing.T) {
	t.Parallel()
	f := newDisplayFixture(t)
	f.initializeCipher(t)
	f.service.fixtureDisplayCipher = f.factory
	claims := map[string]any{"name": fixtureDisplayName, "email": fixtureDisplayEmail, "email_verified": true}
	f.link(t, "fixture-linked", "auditor")
	first, err := f.signIn(t, "fixture-linked", claims)
	if err != nil {
		t.Fatal("seed verified fixture snapshot")
	}
	f.assertCeremonyEvidence(t, first, 1)
	before := f.effects(t)
	// Both triggers act only in the cloned fixture database. The appender is
	// real, so the refused outbox write follows the session, snapshot and audit insert.
	f.execFixture(t, `CREATE FUNCTION fixture_refuse_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'fixture outbox refusal'; END; $$`)
	f.execFixture(t, `CREATE TRIGGER fixture_outbox BEFORE INSERT ON outbox_events
FOR EACH ROW EXECUTE FUNCTION fixture_refuse_outbox()`)
	f.assertRefusal(t, "fixture-linked", nil, obs.CauseAuditAppendFailed, obs.TransactionOperation)
	f.assertNoEffects(t, before)
	f.execFixture(t, `DROP TRIGGER fixture_outbox ON outbox_events`)
	f.execFixture(t, `CREATE CONSTRAINT TRIGGER fixture_outbox AFTER INSERT ON outbox_events
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fixture_refuse_outbox()`)
	before = f.effects(t)
	f.assertRefusal(t, "fixture-linked", claims, obs.CauseUnclassifiedCompletionFailure, obs.TransactionCommit)
	f.assertNoEffects(t, before)
}

func TestOIDCDisplaySnapshotRefusesStalePreparation(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"envelope bytes", "linked user", "linked identity", "JIT became linked", "JIT became disabled"} {
		t.Run(change, func(t *testing.T) {
			f := newDisplayFixture(t)
			f.initializeCipher(t)
			f.service.fixtureDisplayCipher = f.factory
			const subject = "fixture-stale"
			if !strings.HasPrefix(change, "JIT") {
				f.link(t, subject, "auditor")
			}
			var before displayEffects
			f.beforeFinalEnvelopeLock(t, func() {
				switch change {
				case "envelope bytes":
					// Revise only bytes in the test fixture so a revision-only
					// comparison cannot satisfy the recheck.
					f.execFixture(t, `UPDATE instance_dek_envelopes SET tag = set_byte(tag, 0, get_byte(tag, 0) # 1)`)
				case "linked user":
					f.execFixture(t, `WITH person AS (INSERT INTO users DEFAULT VALUES RETURNING id), replacement AS (
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'auditor',false FROM person RETURNING user_id AS id)
UPDATE oidc_identities SET user_id = replacement.id FROM replacement`)
				case "linked identity":
					f.execFixture(t, `UPDATE oidc_identities SET id = gen_random_uuid()`)
				case "JIT became linked", "JIT became disabled":
					f.link(t, subject, "auditor")
					if change == "JIT became disabled" {
						f.execFixture(t, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp()`)
					}
				}
				before = f.effects(t) // The attempt has already been consumed at this point.
			})
			cause := obs.CauseIdentityLookupFailed
			if change == "envelope bytes" {
				cause = obs.CauseUnclassifiedCompletionFailure
			}
			f.assertRefusal(t, subject, map[string]any{"name": fixtureDisplayName}, cause, obs.TransactionOperation)
			if before.consumed != 1 || f.effects(t) != before {
				t.Fatal("stale preparation was retried, rebound or committed")
			}
		})
	}
}

type displayEffects struct {
	users, identities, sessions, audits, outbox, consumed int
	snapshots, summaries                                  string
}

func (f *displayFixture) effects(t *testing.T) displayEffects {
	t.Helper()
	var got displayEffects
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `
SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM oidc_identities), (SELECT count(*) FROM sessions),
       (SELECT count(*) FROM audit_events), (SELECT count(*) FROM outbox_events),
       (SELECT count(*) FROM oidc_authorization_attempts WHERE consumed_at IS NOT NULL),
       (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY oidc_identity_id), '[]')::text FROM oidc_display_snapshots s),
       (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY user_id), '[]')::text FROM auth_user_sign_in_summaries s)`,
	).Scan(&got.users, &got.identities, &got.sessions, &got.audits, &got.outbox, &got.consumed, &got.snapshots, &got.summaries); err != nil {
		t.Fatal("read committed fixture effects", err)
	}
	return got
}

func (f *displayFixture) assertNoEffects(t *testing.T, before displayEffects) {
	t.Helper()
	before.consumed++
	if f.effects(t) != before {
		t.Fatal("failed ceremony changed committed login effects or did not consume the attempt exactly once")
	}
}

func (f *displayFixture) assertRefusal(t *testing.T, subject string, claims map[string]any, cause obs.AuthenticationCause, phase obs.TransactionPhase) {
	t.Helper()
	f.logs.Reset()
	session, err := f.signIn(t, subject, claims)
	if !errors.Is(err, ErrUnavailable) || err.Error() != ErrUnavailable.Error() ||
		session.ID != uuid.Nil || session.UserID != uuid.Nil || session.SessionToken != nil || session.CSRFToken != nil {
		t.Fatal("refused ceremony returned credentials or detailed error")
	}
	want := []map[string]string{}
	if phase != "" {
		want = append(want, map[string]string{
			"msg": "brewmdm.store.transaction.failed", "level": "ERROR", "event.kind": string(obs.EventTransactionFailed),
			"error.type": "unavailable", "error.stage": "transaction", "store.transaction.domain": "application", "store.transaction.phase": string(phase),
		})
	}
	want = append(want, map[string]string{
		"msg": "brewmdm.authentication.failed", "level": "WARN", "event.kind": string(obs.EventAuthenticationFailed),
		"error.type": string(cause), "error.subsystem": "oidc", "http.route": string(obs.RouteOIDCCallback),
	})
	lines := strings.Split(strings.TrimSpace(f.logs.String()), "\n")
	if len(lines) != len(want) {
		t.Fatal("unexpected number of refusal log records")
	}
	for i, line := range lines {
		var record map[string]string
		if json.Unmarshal([]byte(line), &record) != nil {
			t.Fatal("refusal record is not closed string metadata")
		}
		if _, err := time.Parse(time.RFC3339Nano, record["time"]); err != nil {
			t.Fatal("refusal record has an invalid time")
		}
		delete(record, "time")
		if record["msg"] == "brewmdm.store.transaction.failed" {
			// An unnamed transaction names its calling function; the name is a build symbol.
			if record["code.function.name"] == "" {
				t.Fatal("transaction failure did not name its calling function")
			}
			delete(record, "code.function.name")
		}
		if !reflect.DeepEqual(record, want[i]) {
			t.Fatal("refusal record carried unexpected evidence or did not reach the intended refusal")
		}
	}
}

// Run a single fixture database change after the scope has closed and before
// the final transaction queries the envelope. No production seam is needed.
func (f *displayFixture) beforeFinalEnvelopeLock(t *testing.T, change func()) {
	t.Helper()
	cfg := f.harness.ApplicationPool().Config().Copy()
	trace := &displayEnvelopeTrace{change: change}
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal("open fixture application pool", err)
	}
	t.Cleanup(func() {
		pool.Close()
		if trace.queries != 2 {
			t.Error("expected exactly one preparation and one final envelope lock")
		}
	})
	f.service.pool = pool
}

type displayEnvelopeTrace struct {
	change  func()
	queries int
}

func (d *displayEnvelopeTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "-- name: GetInstanceDEKEnvelopeForShare :one") {
		d.queries++
		if d.queries == 2 {
			d.change()
		}
	}
	return ctx
}

func (*displayEnvelopeTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type displayFixture struct {
	harness      *testdb.Harness
	service      *Service
	ctx          context.Context
	connectionID uuid.UUID
	issuer       string
	instance     string
	factory      *brewcrypto.TxCipherFactory
	request      atomic.Pointer[displayFixtureRequest]
	logs         bytes.Buffer
}

type displayFixtureRequest struct {
	nonce, subject, challenge string
	claims                    map[string]any
}

func newDisplayFixture(t *testing.T) *displayFixture {
	t.Helper()
	return newDisplayFixtureOnSchema(t, startOIDCSchema(t))
}

func newDisplayFixtureOnSchema(t *testing.T, h *testdb.Harness) *displayFixture {
	t.Helper()
	f := &displayFixture{harness: h}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	f.ctx = obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&f.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("generate fixture signing key")
	}
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/keys":
			_, _ = w.Write(testJWKS(key.PublicKey))
		case "/token":
			fixture := f.request.Load()
			if fixture == nil || r.ParseForm() != nil || r.Form.Get("code") != "fixture-code" ||
				oauthS256Challenge(r.Form.Get("code_verifier")) != fixture.challenge {
				http.Error(w, "fixture request refused", http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			claims := map[string]any{
				"iss": f.issuer, "sub": fixture.subject, "aud": "display-fixture-client",
				"nonce": fixture.nonce, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			}
			for name, value := range fixture.claims {
				claims[name] = value
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "fixture-token", "token_type": "Bearer", "id_token": signTestIDToken(t, key, claims),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(provider.Close)
	f.issuer = provider.URL
	binding := ClientBinding{Issuer: f.issuer, ClientID: "display-fixture-client", RedirectURI: f.issuer + "/callback"}
	c := testConnectionConfig(t, binding, f.issuer+"/authorize", f.issuer+"/token", f.issuer+"/keys", true)
	pool := f.harness.ApplicationPool()
	if err := pool.QueryRow(ctx, `
INSERT INTO oidc_connections (
    issuer, client_id, client_secret_reference, client_secret_version_locator, token_endpoint_auth_method,
    redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint,
    token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest
) VALUES ($1, $2, $3, $4, 'client_secret_basic', $5, $6, $7, $8, $9, $10, true, $11, $12) RETURNING id`,
		c.Issuer, c.ClientID, c.ClientSecretReference, c.ClientSecretVersionLocator, c.RedirectURI, c.DiscoveryDocumentURI,
		c.DiscoveryDocumentDigest[:], c.AuthorizationEndpoint, c.TokenEndpoint, c.JWKSURI, c.ConfigRevision, c.ConfigDigest[:],
	).Scan(&f.connectionID); err != nil {
		t.Fatal("seed fixture connection", err)
	}
	f.service = NewService(ServiceConfig{
		Pool: pool, Binding: binding, AttemptKeyReference: testAttemptKeyReference,
		AttemptKeyCustody: testAttemptKeyCustody(t), Random: rand.Reader, Admission: allowAuthorizationStart{},
		HTTPClient: provider.Client(), SecretResolver: staticClientSecret("fixture-client-secret"),
		SessionMinter: NewAuthGeneralSessionMinter(rand.Reader), Auditor: audit.NewPostgresAppender(),
	})
	return f
}

func (f *displayFixture) execFixture(t *testing.T, query string) {
	t.Helper()
	if _, err := f.harness.MigrationPool().Exec(f.ctx, query); err != nil {
		t.Fatal("apply isolated fixture change", err)
	}
}

func (f *displayFixture) link(t *testing.T, subject, role string) (userID, identityID uuid.UUID) {
	t.Helper()
	userID = f.insertDisplayUser(t, role)
	return userID, f.linkDisplayIdentity(t, subject, userID)
}

func (f *displayFixture) insertDisplayUser(t *testing.T, role string) uuid.UUID {
	t.Helper()
	var userID uuid.UUID
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `WITH person AS (INSERT INTO users DEFAULT VALUES RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,$1,false FROM person RETURNING user_id`, role).Scan(&userID); err != nil {
		t.Fatal("insert fixture user", err)
	}
	return userID
}

func (f *displayFixture) linkDisplayIdentity(t *testing.T, subject string, userID uuid.UUID) uuid.UUID {
	t.Helper()
	var identityID uuid.UUID
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
VALUES ($1, $2, $3, $4) RETURNING id`, f.connectionID, f.issuer, subject, userID).Scan(&identityID); err != nil {
		t.Fatal("insert fixture identity", err)
	}
	return identityID
}

func (f *displayFixture) assertCeremonyEvidence(t *testing.T, session GeneralSession, expected int) {
	t.Helper()
	var sessions, audits, pairs int
	var summary bool
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `
SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM audit_events),
       (SELECT count(*) FROM outbox_events o JOIN audit_events a ON o.payload = jsonb_build_object('auditEventId', a.id)
        WHERE o.topic = 'audit.event-recorded' AND a.event_type = 'user.authenticated'
          AND a.actor_user_id = $1 AND a.subject_id = $1 AND a.actor_device_id IS NULL AND a.data = '{}'::jsonb),
       EXISTS (SELECT FROM auth_user_sign_in_summaries WHERE user_id = $1 AND session_id = $2 AND method = 'sso')`,
		session.UserID, session.ID).Scan(&sessions, &audits, &pairs, &summary); err != nil || !summary ||
		sessions != expected || audits != expected || pairs != expected {
		t.Fatal("expected one session, SSO summary update and value-free matching audit/outbox pair per ceremony")
	}
	var outbox int
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM outbox_events`).Scan(&outbox); err != nil || outbox != expected {
		t.Fatal("ceremony produced extra outbox evidence")
	}
}

func (f *displayFixture) initializeCipher(t *testing.T) {
	t.Helper()
	pool := f.harness.ApplicationPool()
	if err := pool.QueryRow(f.ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&f.instance); err != nil {
		t.Fatal("read fixture instance", err)
	}
	key := brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x41}, brewcrypto.KeyBytes)}
	keys, err := brewcrypto.NewStaticKeyCustody(key)
	if err != nil {
		t.Fatal("construct fixture custody", err)
	}
	instance, err := brewcrypto.ParseInstanceIdentity(f.instance)
	if err != nil {
		t.Fatal("parse fixture instance", err)
	}
	record, err := brewcrypto.ParseRecordIdentity(f.instance)
	if err != nil {
		t.Fatal("parse fixture envelope identity", err)
	}
	dek := bytes.Repeat([]byte{0x62}, brewcrypto.KeyBytes)
	defer clear(dek)
	envelope, err := brewcrypto.SealDEK(rand.Reader, key.Material, instance, record, brewcrypto.InitialDEKGeneration, 1, dek)
	if err != nil {
		t.Fatal("seal fixture envelope", err)
	}
	if err := brewcrypto.NewEnvelopeStore(pool).Initialize(f.ctx, f.instance, envelope); err != nil {
		t.Fatal("persist fixture envelope", err)
	}
	f.factory, err = brewcrypto.NewTxCipherFactory(f.instance, keys)
	if err != nil {
		t.Fatal("construct fixture cipher factory", err)
	}
}

func (f *displayFixture) signIn(t *testing.T, subject string, claims map[string]any) (GeneralSession, error) {
	t.Helper()
	start, err := f.service.BeginAuthorization(f.ctx)
	if err != nil {
		t.Fatal("begin fixture ceremony", err)
	}
	parsed, err := url.Parse(start.URL)
	if err != nil {
		t.Fatal("parse fixture authorization URL")
	}
	query := parsed.Query()
	if query.Get("scope") != "openid" {
		t.Fatal("fixture ceremony changed scopes")
	}
	f.request.Store(&displayFixtureRequest{
		nonce: query.Get("nonce"), subject: subject, challenge: query.Get("code_challenge"), claims: claims,
	})
	return f.service.CompleteAuthorization(f.ctx, query.Get("state"), "fixture-code", start.BrowserCorrelation)
}

func (f *displayFixture) assertDisplay(t *testing.T, session GeneralSession, want string) {
	t.Helper()
	pool := f.harness.ApplicationPool()
	tx, err := pool.BeginTx(f.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal("begin committed snapshot read", err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	var binding brewcrypto.OIDCDisplayContext
	var sealed brewcrypto.SealedOIDCDisplay
	var version int16
	var recorded time.Time
	if err := tx.QueryRow(f.ctx, `
SELECT s.oidc_identity_id, s.user_id, i.connection_id, i.issuer, i.subject,
       s.format_version, s.nonce, s.ciphertext, s.tag, s.recorded_at
FROM oidc_display_snapshots s
JOIN oidc_identities i ON i.id = s.oidc_identity_id AND i.user_id = s.user_id
JOIN sessions session ON session.oidc_identity_id = i.id AND session.user_id = i.user_id
WHERE session.id = $1`, session.ID).Scan(&binding.IdentityID, &binding.UserID, &binding.ConnectionID, &binding.Issuer,
		&binding.Subject, &version, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag, &recorded); err != nil {
		t.Fatalf("committed ceremony has no bound snapshot: %v", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal("commit snapshot read", err)
	}
	if binding.UserID != session.UserID.String() || binding.ConnectionID != f.connectionID.String() || version != 1 || recorded.IsZero() {
		t.Fatal("snapshot provenance or format mismatch")
	}
	matched := false
	err = txentry.WithinEnvelopeResources(f.ctx, pool, f.instance, func(scope *txentry.EnvelopeScope) error {
		cipher, err := f.factory.Open(f.ctx, scope)
		if err != nil {
			return err
		}
		defer cipher.Close()
		plain, err := cipher.OpenOIDCDisplay(f.ctx, scope, binding, sealed)
		defer clear(plain)
		matched = bytes.Equal(plain, []byte(want))
		return err
	})
	if err != nil || !matched {
		t.Fatal("committed display payload did not match the closed fixture expectation")
	}
}
