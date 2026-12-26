package enrol

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey"
)

const acmePath = "/mdm/v1/acme/"

var acmeEncoding = base64.RawURLEncoding.Strict()

// ACMEIssuer serves the Apple device-attest ACME flow for one certificate purpose.
type ACMEIssuer struct {
	base         string
	path         string
	pool         *pgxpool.Pool
	authority    *SCEPAuthority
	store        *PostgresIdentityStore
	custody      *brewcrypto.InstanceDEKManager
	root         *x509.Certificate
	serviceIssue ServiceACMEIssue
}

// NewACMEIssuer uses the MDM Device CA for enrolment identities.
func NewACMEIssuer(origin string, authority *SCEPAuthority, store *PostgresIdentityStore, custody *brewcrypto.InstanceDEKManager) (*ACMEIssuer, error) {
	root, err := pinnedAppleRoot()
	if err != nil || origin == "" || authority == nil || !store.configuredADE() || custody == nil {
		return nil, ErrIdentityServiceUnavailable
	}
	return &ACMEIssuer{base: origin + acmePath, path: acmePath, pool: store.pool, authority: authority, store: store, custody: custody, root: root}, nil
}

func acmeToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return acmeEncoding.EncodeToString(b[:])
}

type acmeJSON map[string]any

func acmeReply(w http.ResponseWriter, status int, obj acmeJSON) {
	if status >= 400 {
		w.Header().Set("Content-Type", "application/problem+json")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(obj)
}

// ACMERateLimited answers an ACME request that must wait before it is repeated.
func ACMERateLimited(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
	acmeProblem(w, "rateLimited")
}

// acmeOrdersOpen refuses another order for an account that holds too many.
type acmeOrdersOpen struct{ wait time.Duration }

func (acmeOrdersOpen) Error() string { return "too many open ACME orders" }

// admitOpenOrder holds the account row, so that concurrent orders count each
// other, and refuses one more than the limit across both issuers.
func admitOpenOrder(ctx context.Context, tx pgx.Tx, account uuid.UUID) error {
	if _, err := tx.Exec(ctx, `SELECT FROM mdm_acme_accounts WHERE id=$1 FOR UPDATE`, account); err != nil {
		return err
	}
	var open int
	var seconds float64
	if err := tx.QueryRow(ctx, `SELECT count(*),coalesce(extract(epoch FROM min(expires_at)-clock_timestamp()),0)::float8 FROM (
 SELECT expires_at FROM mdm_acme_orders WHERE account_id=$1 AND status IN ('pending','ready') AND expires_at>clock_timestamp()
 UNION ALL SELECT expires_at FROM mdm_service_acme_orders WHERE account_id=$1 AND status IN ('pending','ready') AND expires_at>clock_timestamp()) AS open_orders`, account).Scan(&open, &seconds); err != nil {
		return err
	}
	if open >= acmeIngressLimits.OpenOrdersPerAccount {
		return acmeOrdersOpen{wait: time.Duration(max(seconds, 0) * float64(time.Second))}
	}
	return nil
}

// SweepACMEResidue removes expired nonces and trims accounts without orders
// by age and count. Accounts in use are left for a later pass.
func SweepACMEResidue(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	if _, err := pool.Exec(ctx, `DELETE FROM mdm_acme_nonces WHERE expires_at<=$1`, now); err != nil {
		return err
	}
	// Skip accounts locked by an order in progress. Recheck both issuers
	// with a fresh snapshot after locking, in case an order committed
	// between selecting a candidate and taking its lock.
	return pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM mdm_acme_accounts WHERE id IN (
 SELECT id FROM (SELECT a.id,a.created_at,row_number() OVER (ORDER BY a.created_at DESC,a.id DESC) AS newest FROM mdm_acme_accounts a
  WHERE NOT EXISTS (SELECT 1 FROM mdm_acme_orders o WHERE o.account_id=a.id)
  AND NOT EXISTS (SELECT 1 FROM mdm_service_acme_orders o WHERE o.account_id=a.id)) AS unproven
 WHERE created_at<=$1::timestamptz-make_interval(mins => $2) OR newest>$3)
 FOR UPDATE SKIP LOCKED`, now, acmeIngressLimits.UnusedAccountMinutes, acmeIngressLimits.UnprovenAccounts)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil || len(ids) == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM mdm_acme_accounts a WHERE a.id=ANY($1::uuid[])
 AND NOT EXISTS (SELECT 1 FROM mdm_acme_orders o WHERE o.account_id=a.id)
 AND NOT EXISTS (SELECT 1 FROM mdm_service_acme_orders o WHERE o.account_id=a.id)`, ids)
		return err
	})
}

func acmeProblem(w http.ResponseWriter, kind string) {
	code := http.StatusBadRequest
	if kind == "serverInternal" {
		code = http.StatusInternalServerError
	}
	if kind == "unauthorized" {
		code = http.StatusForbidden
	}
	if kind == "rateLimited" {
		code = http.StatusTooManyRequests
	}
	acmeReply(w, code, acmeJSON{"type": "urn:ietf:params:acme:error:" + kind, "status": code, "detail": "Enrolment request refused"})
}

func (s *ACMEIssuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	endpoint, matches := strings.CutPrefix(r.URL.Path, s.path)
	if !matches {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Link", "<"+s.base+"directory>; rel=\"index\"")
	if r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery {
		acmeProblem(w, "malformed")
		return
	}
	if endpoint == "directory" && r.Method == http.MethodGet {
		acmeReply(w, 200, acmeJSON{"newNonce": s.base + "new-nonce", "newAccount": s.base + "new-account", "newOrder": s.base + "new-order"})
		return
	}
	nonce := acmeToken()
	digest := sha256.Sum256([]byte(nonce))
	if _, err := s.pool.Exec(ctx, `WITH expired AS (DELETE FROM mdm_acme_nonces WHERE nonce_sha256 IN
 (SELECT nonce_sha256 FROM mdm_acme_nonces WHERE expires_at<=clock_timestamp() LIMIT 64))
 INSERT INTO mdm_acme_nonces(nonce_sha256,expires_at) VALUES($1,clock_timestamp()+make_interval(mins => $2))`, digest[:], acmeIngressLimits.NonceLifetimeMinutes); err != nil {
		acmeProblem(w, "serverInternal")
		return
	}
	w.Header().Set("Replay-Nonce", nonce)
	if endpoint == "new-nonce" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if r.Method == http.MethodGet {
			w.WriteHeader(204)
		} else {
			w.WriteHeader(200)
		}
		return
	}
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/jose+json" {
		acmeProblem(w, "malformed")
		return
	}
	account, key, payload, problem := s.authenticate(ctx, r, endpoint)
	if problem != "" {
		acmeProblem(w, problem)
		return
	}
	defer clear(payload)
	switch endpoint {
	case "new-account":
		s.newAccount(ctx, w, key, payload)
	case "new-order":
		s.newOrder(ctx, w, account, payload)
	default:
		s.resource(ctx, w, account, endpoint, payload)
	}
}

// Only flattened JWS with a protected header is accepted. Nonce consumption
// commits independently of the requested action, including failed actions.
func (s *ACMEIssuer) authenticate(ctx context.Context, r *http.Request, endpoint string) (uuid.UUID, *jose.JSONWebKey, []byte, string) {
	fail := func(kind string) (uuid.UUID, *jose.JSONWebKey, []byte, string) { return uuid.Nil, nil, nil, kind }
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, acmeIngressLimits.RequestBytes))
	if err != nil {
		return fail("malformed")
	}
	defer clear(raw)
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 3 || fields["protected"] == nil || fields["payload"] == nil || fields["signature"] == nil {
		return fail("malformed")
	}
	signed, err := jose.ParseSignedJSON(string(raw), []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.RS256})
	if err != nil || len(signed.Signatures) != 1 {
		return fail("malformed")
	}
	header := signed.Signatures[0].Protected
	if header.ExtraHeaders["url"] != s.base+endpoint {
		return fail("malformed")
	}
	key := header.JSONWebKey
	var account uuid.UUID
	if endpoint == "new-account" {
		if key == nil || header.KeyID != "" || !key.Valid() || !key.IsPublic() {
			return fail("badPublicKey")
		}
		if k, ok := key.Key.(*rsa.PublicKey); ok && acmeIngressLimits.rsaAccountKeyTooSmall(k) {
			return fail("badPublicKey")
		}
	} else {
		account, err = canonicalid.Read(strings.TrimPrefix(header.KeyID, s.base+"account/"))
		if err != nil || header.KeyID != s.base+"account/"+account.String() || key != nil {
			return fail("unauthorized")
		}
		var stored []byte
		key = &jose.JSONWebKey{}
		if err = s.pool.QueryRow(ctx, "SELECT jwk_json FROM mdm_acme_accounts WHERE id=$1 AND status='valid'", account).Scan(&stored); err != nil || json.Unmarshal(stored, key) != nil {
			return fail("accountDoesNotExist")
		}
	}
	if !suppliedkey.Supported(key.Key) {
		return fail("badPublicKey")
	}
	payload, err := signed.Verify(key.Key)
	if err != nil {
		return fail("unauthorized")
	}
	digest := sha256.Sum256([]byte(header.Nonce))
	tag, err := s.pool.Exec(ctx, `UPDATE mdm_acme_nonces SET consumed_at=clock_timestamp()
 WHERE nonce_sha256=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp()`, digest[:])
	if err != nil {
		return fail("serverInternal")
	}
	if tag.RowsAffected() != 1 {
		return fail("badNonce")
	}
	return account, key, payload, ""
}

func (limits acmeIssuerLimits) rsaAccountKeyTooSmall(key *rsa.PublicKey) bool {
	return key.N.BitLen() < limits.RSAAccountMinBits
}

func (s *ACMEIssuer) newAccount(ctx context.Context, w http.ResponseWriter, key *jose.JSONWebKey, payload []byte) {
	var request struct {
		OnlyReturnExisting bool `json:"onlyReturnExisting"`
	}
	if json.Unmarshal(payload, &request) != nil || string(payload) == "null" {
		acmeProblem(w, "malformed")
		return
	}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		acmeProblem(w, "badPublicKey")
		return
	}
	var id uuid.UUID
	code := 200
	if !request.OnlyReturnExisting {
		raw, err := json.Marshal(jose.JSONWebKey{Key: key.Key})
		if err != nil {
			acmeProblem(w, "badPublicKey")
			return
		}
		err = s.pool.QueryRow(ctx, `INSERT INTO mdm_acme_accounts(id,jwk_thumbprint,jwk_json) VALUES($1,$2,$3) ON CONFLICT DO NOTHING RETURNING id`, uuid.New(), thumb, raw).Scan(&id)
		if err == nil {
			code = 201
		} else if !errors.Is(err, pgx.ErrNoRows) {
			acmeProblem(w, "serverInternal")
			return
		}
	}
	if code == 200 {
		if err = s.pool.QueryRow(ctx, "SELECT id FROM mdm_acme_accounts WHERE jwk_thumbprint=$1 AND status='valid'", thumb).Scan(&id); err != nil {
			acmeProblem(w, "accountDoesNotExist")
			return
		}
	}
	accountURL := s.base + "account/" + id.String()
	w.Header().Set("Location", accountURL)
	acmeReply(w, code, acmeJSON{"status": "valid", "orders": accountURL + "/orders"})
}

type acmeOrder struct {
	id, account, authz, challenge uuid.UUID
	identifier, token, status     string
	expires                       time.Time
	attestedAt                    *time.Time
	spki, certificate, issuer     []byte
}

func (o acmeOrder) identifierJSON() acmeJSON {
	return acmeJSON{"type": "permanent-identifier", "value": o.identifier}
}
func (o acmeOrder) challengeJSON(base string) acmeJSON {
	body := acmeJSON{"type": "device-attest-01", "token": o.token, "status": "pending", "url": base + "chall/" + o.challenge.String()}
	if o.status == "ready" || o.status == "valid" {
		body["status"] = "valid"
		// RFC 8555 section 8 requires the validation time for valid challenges.
		body["validated"] = o.attestedAt
	}
	return body
}
func (o acmeOrder) reply(w http.ResponseWriter, base string, code int) {
	url := base + "order/" + o.id.String()
	w.Header().Set("Location", url)
	body := acmeJSON{"status": o.status, "expires": o.expires.UTC(), "identifiers": []acmeJSON{o.identifierJSON()}, "authorizations": []string{base + "authz/" + o.authz.String()}, "finalize": url + "/finalize"}
	if o.status == "valid" {
		body["certificate"] = base + "cert/" + o.id.String()
	}
	acmeReply(w, code, body)
}

func (s *ACMEIssuer) newOrder(ctx context.Context, w http.ResponseWriter, account uuid.UUID, payload []byte) {
	var req struct {
		Identifiers []struct{ Type, Value string }
	}
	if json.Unmarshal(payload, &req) != nil || len(req.Identifiers) != 1 || req.Identifiers[0].Type != "permanent-identifier" || len(req.Identifiers[0].Value) != acmeIngressLimits.PermanentIdentifierBytes {
		acmeProblem(w, "rejectedIdentifier")
		return
	}
	o := acmeOrder{id: uuid.New(), account: account, identifier: req.Identifiers[0].Value, token: acmeToken(), authz: uuid.New(), challenge: uuid.New(), status: "pending"}
	digest := sha256.Sum256([]byte(o.identifier))
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := admitOpenOrder(ctx, tx, account); err != nil {
			return err
		}
		var expiry pgx.Row
		if s.serviceIssue != nil {
			expiry = serviceOrderExpiry(ctx, tx, digest[:])
		} else {
			expiry = tx.QueryRow(ctx, `SELECT expires_at FROM mdm_scep_challenges WHERE digest=$1 AND protocol='acme' AND consumed_at IS NULL AND expires_at>clock_timestamp()`, digest[:])
		}
		if err := expiry.Scan(&o.expires); err != nil {
			return err
		}
		sealed, err := s.custody.SealMDMACMEOrderIdentifierInTx(ctx, tx, o.id.String(), []byte(o.identifier))
		if err != nil {
			return err
		}
		args := []any{o.id, account, digest[:], o.authz, o.challenge, o.token, o.expires, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag}
		if s.serviceIssue != nil {
			return insertServiceOrder(ctx, tx, args)
		}
		_, err = tx.Exec(ctx, `INSERT INTO mdm_acme_orders(id,account_id,challenge_sha256,authz_id,challenge_id,challenge_token,expires_at,
 identifier_dek_generation,identifier_aad_version,identifier_nonce,identifier_ciphertext,identifier_tag)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, args...)
		return err
	})
	var full acmeOrdersOpen
	if errors.As(err, &full) {
		ACMERateLimited(w, full.wait)
		return
	}
	if err != nil {
		acmeProblem(w, "rejectedIdentifier")
		return
	}
	o.reply(w, s.base, 201)
}

func (s *ACMEIssuer) accountOrders(ctx context.Context, account uuid.UUID) ([]string, error) {
	var rows pgx.Rows
	var err error
	if s.serviceIssue != nil {
		rows, err = serviceAccountOrders(ctx, s.pool, account)
	} else {
		rows, err = s.pool.Query(ctx, `SELECT id FROM mdm_acme_orders
 WHERE account_id=$1 AND expires_at>clock_timestamp()
 ORDER BY expires_at DESC, id DESC LIMIT $2`, account, acmeIngressLimits.AccountOrdersLimit)
	}
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	urls := make([]string, len(ids))
	for i, id := range ids {
		urls[i] = s.base + "order/" + id.String()
	}
	return urls, nil
}

func (s *ACMEIssuer) resource(ctx context.Context, w http.ResponseWriter, account uuid.UUID, endpoint string, payload []byte) {
	kind, tail, _ := strings.Cut(endpoint, "/")
	switch {
	case kind == "order" && strings.HasSuffix(tail, "/finalize"):
		kind = "finalize"
		tail = strings.TrimSuffix(tail, "/finalize")
	case kind == "account" && strings.HasSuffix(tail, "/orders"):
		kind = "orders"
		tail = strings.TrimSuffix(tail, "/orders")
	}
	id, err := canonicalid.Read(tail)
	if err != nil {
		acmeProblem(w, "malformed")
		return
	}
	if kind == "account" || kind == "orders" {
		if id != account {
			acmeProblem(w, "unauthorized")
			return
		}
		if len(payload) != 0 {
			acmeProblem(w, "malformed")
			return
		}
		if kind == "account" {
			acmeReply(w, 200, acmeJSON{"status": "valid", "orders": s.base + "account/" + account.String() + "/orders"})
			return
		}
		orders, err := s.accountOrders(ctx, account)
		if err != nil {
			acmeProblem(w, "serverInternal")
			return
		}
		acmeReply(w, 200, acmeJSON{"orders": orders})
		return
	}
	var o acmeOrder
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var sealed brewcrypto.SealedMDMACMEOrderIdentifier
		var now time.Time
		var storedDigest []byte
		columns := []any{
			&o.id, &o.account, &o.authz, &o.challenge, &o.token, &o.status, &o.expires,
			&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag,
			&o.attestedAt, &o.spki, &o.certificate, &now, &storedDigest,
		}
		var row pgx.Row
		if s.serviceIssue != nil {
			row = serviceOrderResource(ctx, tx, account, kind, id)
			columns = append(columns, &o.issuer)
		} else {
			row = tx.QueryRow(ctx, `SELECT o.id,o.account_id,o.authz_id,o.challenge_id,o.challenge_token,o.status,o.expires_at,
 o.identifier_dek_generation,o.identifier_aad_version,o.identifier_nonce,o.identifier_ciphertext,o.identifier_tag,
 o.attested_at,o.attested_spki_sha256,i.certificate_der,clock_timestamp(),o.challenge_sha256
 FROM mdm_acme_orders o LEFT JOIN mdm_scep_identities i USING(certificate_sha256)
 WHERE o.account_id=$1 AND o.expires_at>clock_timestamp()
 AND CASE $2::text WHEN 'authz' THEN o.authz_id WHEN 'chall' THEN o.challenge_id ELSE o.id END=$3`, account, kind, id)
		}
		err := row.Scan(columns...)
		if err != nil {
			return err
		}
		plain, err := s.custody.OpenMDMACMEOrderIdentifierInTx(ctx, tx, o.id.String(), sealed)
		if err != nil {
			return err
		}
		defer clear(plain)
		digest := sha256.Sum256(plain)
		if len(storedDigest) != sha256.Size || digest != [32]byte(storedDigest) {
			return ErrIdentityRefused
		}
		o.identifier = string(plain)
		if kind == "chall" && len(payload) > 0 {
			if o.status != "pending" {
				return ErrIdentityRefused
			}
			return s.attest(ctx, tx, &o, digest, now, payload)
		}
		return nil
	})
	if err != nil {
		acmeProblem(w, "unauthorized")
		return
	}
	if kind == "finalize" {
		if o.status != "ready" {
			acmeProblem(w, "orderNotReady")
			return
		}
		if err = s.finalize(ctx, o, payload); err != nil {
			acmeProblem(w, "badCSR")
			return
		}
		o.status = "valid"
	} else if kind != "chall" && len(payload) != 0 {
		acmeProblem(w, "malformed")
		return
	}
	switch kind {
	case "order", "finalize":
		o.reply(w, s.base, 200)
	case "authz":
		challenge := o.challengeJSON(s.base)
		acmeReply(w, 200, acmeJSON{"status": challenge["status"], "identifier": o.identifierJSON(), "expires": o.expires.UTC(), "challenges": []acmeJSON{challenge}})
	case "chall":
		w.Header().Add("Link", "<"+s.base+"authz/"+o.authz.String()+">; rel=\"up\"")
		acmeReply(w, 200, o.challengeJSON(s.base))
	case "cert":
		if o.status != "valid" || len(o.certificate) == 0 {
			acmeProblem(w, "unauthorized")
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: o.certificate})
		if s.serviceIssue == nil && !s.authority.Certificate.Equal(s.authority.Root) {
			for _, certificate := range s.authority.issuingPath() {
				_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
			}
		} else if len(o.issuer) > 0 {
			_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: o.issuer})
		}
	default:
		acmeProblem(w, "malformed")
	}
}
