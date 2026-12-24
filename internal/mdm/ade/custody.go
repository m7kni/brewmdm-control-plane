package ade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

const TokenCustodyReference = "postgres:mdm-ade-token" // #nosec G101 -- public database custody namespace, not a token, key, password or credential value.

var ErrCustodyUnavailable = errors.New("ADE custody unavailable")
var ErrConversionRequired = errors.New("ADE legacy credential requires separately authorized conversion")
var ErrServerChanged = errors.New("ADE server changed; explicit confirmation of the new server identifier required")
var ErrAccountHintChanged = errors.New("ADE account hint changed; explicit acknowledgment required")
var ErrStaleImport = errors.New("ADE import base changed")

type TokenEnvelope interface {
	SealMDMADEToken(context.Context, string, []byte) (brewcrypto.SealedMDMADEToken, error)
	OpenMDMADEToken(context.Context, string, brewcrypto.SealedMDMADEToken) ([]byte, error)
}

type PostgresTokenCustody struct {
	pool        *pgxpool.Pool
	envelope    TokenEnvelope // legacy constructor only; never used by prepared custody
	preparation *CredentialPreparation
	now         func() time.Time
}

func NewPostgresTokenCustody(pool *pgxpool.Pool, envelope TokenEnvelope) (*PostgresTokenCustody, error) {
	if pool == nil || envelope == nil {
		return nil, ErrCustodyUnavailable
	}
	return &PostgresTokenCustody{pool: pool, envelope: envelope, now: time.Now}, nil
}

// Version is the strict encrypted wrapper version, not the immutable coordinate.
// Host imports have no instance-key provenance. Unknown provenance is refused,
// never stripped or interpreted as permission to open an external key.
type tokenBinding struct {
	Version     int       `json:"version"`
	Token       []byte    `json:"token"`
	ServerUUID  string    `json:"server_uuid"`
	ServerName  string    `json:"server_name"`
	AccountHint string    `json:"account_hint"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func (tokenBinding) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[ADE binding redacted]") }

type ImportOptions struct {
	ConfirmServerChange          string
	AcknowledgeAccountHintChange bool
}

type importTokenSource struct {
	raw []byte
	now func() time.Time
}

func (importTokenSource) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[ADE import source redacted]")
}
func (s importTokenSource) Load(ctx context.Context, c CredentialCoordinates) (*ServerToken, error) {
	if ctx.Err() != nil {
		return nil, failure("credential-load", "cancelled", 0)
	}
	return ParseServerToken(s.raw, c, s.now())
}

type tokenBindingReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// CheckImportState refuses quarantine before source access or envelope activity.
// The host command invokes it before preparing the envelope manager as well.
func CheckImportState(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return ErrCustodyUnavailable
	}
	if err := checkADEOnboardingPreflight(ctx, pool); err != nil {
		return err
	}
	_, err := importCoordinates(ctx, pool, false)
	return err
}

func importCoordinates(ctx context.Context, reader tokenBindingReader, locked bool) (CredentialCoordinates, error) {
	query := `SELECT secret_reference,secret_version_locator,expires_at IS NULL AND account_hint IS NULL AND server_uuid IS NULL AND server_name IS NULL FROM mdm_instance_credentials WHERE credential_kind='ade-token'`
	if locked {
		query += ` FOR UPDATE`
	}
	var c CredentialCoordinates
	var quarantine bool
	err := reader.QueryRow(ctx, query).Scan(&c.Reference, &c.Version, &quarantine)
	if errors.Is(err, pgx.ErrNoRows) {
		var history bool
		if reader.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_token_custody)`).Scan(&history) != nil || history {
			return c, ErrCustodyUnavailable
		}
		return c, nil
	}
	if err != nil {
		return c, ErrCustodyUnavailable
	}
	if quarantine {
		return c, ErrConversionRequired
	}
	return c, nil
}

func (s *PostgresTokenCustody) importBase(ctx context.Context) (CredentialCoordinates, error) {
	if s.preparation != nil {
		return s.preparedImportBase(ctx)
	}
	if err := s.checkOnboardingImportState(ctx, s.pool, false); err != nil {
		return CredentialCoordinates{}, err
	}
	c, err := importCoordinates(ctx, s.pool, false)
	if err != nil || c.Reference == "" {
		return c, err
	}
	bound, err := s.loadBinding(ctx, c)
	clear(bound.Token)
	return c, err
}

// ImportFile is the host-only source seam: quarantine and authenticated prior
// custody are checked before any candidate file is opened. No key file is read.
func (s *PostgresTokenCustody) ImportFile(ctx context.Context, path string, options ImportOptions, cfg ClientConfig) error {
	base, err := s.importBase(ctx)
	if err != nil {
		return err
	}
	raw, err := ReadImportTokenFile(path)
	if err != nil {
		return err
	}
	defer clear(raw)
	return s.importAgainst(ctx, raw, options, cfg, base)
}

func (s *PostgresTokenCustody) Import(ctx context.Context, raw []byte, confirmServer string, cfg ClientConfig) error {
	return s.ImportWithOptions(ctx, raw, ImportOptions{ConfirmServerChange: confirmServer}, cfg)
}
func (s *PostgresTokenCustody) ImportWithOptions(ctx context.Context, raw []byte, options ImportOptions, cfg ClientConfig) error {
	base, err := s.importBase(ctx)
	if err != nil {
		return err
	}
	return s.importAgainst(ctx, raw, options, cfg, base)
}

type importTransport struct {
	transport http.RoundTripper
	guard     func(context.Context) error
}

func (t importTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := t.guard(r.Context()); err != nil {
		return nil, err
	}
	return t.transport.RoundTrip(r)
}

func (s *PostgresTokenCustody) importAgainst(ctx context.Context, raw []byte, options ImportOptions, cfg ClientConfig, base CredentialCoordinates) error {
	if options.ConfirmServerChange != "" && !ValidServerIdentifier(options.ConfirmServerChange) {
		return ErrServerChanged
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	id := uuid.NewString()
	coords := CredentialCoordinates{Reference: TokenCustodyReference, Version: id}
	token, err := ParseServerToken(raw, coords, s.now())
	if err != nil {
		return err
	}
	expiry := token.expiresAt
	token.Clear()
	// Enforce cancellation, exact expiry and unchanged authenticated base before
	// EVERY exchange, including the existing client's 401 refresh/retry path.
	transport := cfg.Transport
	if transport == nil {
		transport = http.DefaultTransport.(*http.Transport).Clone()
	}
	cfg.Transport = importTransport{transport, func(ctx context.Context) error {
		if ctx.Err() != nil {
			return failure("account", "cancelled", 0)
		}
		if !s.now().Before(expiry) {
			return failure("account", "credential-expired", 0)
		}
		current, err := s.importExchangeBase(ctx, expiry)
		if err != nil {
			return err
		}
		if current != base {
			return ErrStaleImport
		}
		return nil
	}}
	if cfg.Now == nil {
		cfg.Now = s.now
	}
	client, err := NewClient(cfg, importTokenSource{raw, s.now})
	if err != nil {
		return err
	}
	defer client.ClearCredential()
	if err = client.BindCredential(ctx, coords); err != nil {
		return err
	}
	account, err := client.Account(ctx)
	if err != nil {
		return err
	}
	if options.ConfirmServerChange != "" && options.ConfirmServerChange != account.ServerUUID {
		return ErrServerChanged
	}
	binding, err := json.Marshal(tokenBinding{1, raw, account.ServerUUID, account.ServerName, account.AccountHint, expiry})
	if err != nil || len(binding) > maxTokenBytes {
		clear(binding)
		return ErrCustodyUnavailable
	}
	defer clear(binding)
	if s.preparation != nil {
		return s.importPrepared(ctx, id, binding, account, expiry, base, options)
	}
	// The clear-set recheck must observe activations committed while the
	// credential prefix was waiting, not a transaction-start snapshot.
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ErrCustodyUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SET LOCAL lock_timeout='5s'`); err != nil {
		return ErrCustodyUnavailable
	}
	if err = lockADEEligibilityEnrolments(ctx, tx, adeEligibilityReplacement{account.ServerUUID, account.OrgID}, true); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(248159)`); err != nil {
		return ErrCustodyUnavailable
	}
	if err := s.checkOnboardingImportState(ctx, tx, true); err != nil {
		return err
	}
	current, err := importCoordinates(ctx, tx, true)
	if err != nil {
		return err
	}
	if current != base {
		return ErrStaleImport
	}
	if current.Reference != "" {
		previous, err := s.loadBindingFrom(ctx, tx, current)
		if err != nil {
			return err
		}
		defer clear(previous.Token)
		if previous.ServerUUID != account.ServerUUID && options.ConfirmServerChange != account.ServerUUID {
			return ErrServerChanged
		}
		previousOrg, err := tokenRowOrg(ctx, tx, current.Version)
		if err != nil {
			return err
		}
		if accountHintNeedsAcknowledgment(previous.ServerUUID, previous.AccountHint, previousOrg, account) && !options.AcknowledgeAccountHintChange {
			return ErrAccountHintChanged
		}
	}
	if !s.now().Before(expiry) {
		return failure("account", "credential-expired", 0)
	}
	sealed, err := s.envelope.SealMDMADEToken(ctx, id, binding)
	if err != nil {
		return ErrCustodyUnavailable
	}
	if err = lockADEEligibilityEnrolments(ctx, tx, adeEligibilityReplacement{account.ServerUUID, account.OrgID}, false); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,$3,$4,$5,$6)`, id, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
		return ErrCustodyUnavailable
	}
	// Observation only: a catalogue before fragment 1035 (an older schema
	// under a migration or custody harness) has no org_id column. Where it
	// exists the upsert must set it, or a replaced row would keep the prior
	// organisation and look like a renewal to the fragment 1035 clear.
	var orgColumn bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='public.mdm_instance_credentials'::regclass AND attname='org_id' AND NOT attisdropped)`).Scan(&orgColumn); err != nil {
		return ErrCustodyUnavailable
	}
	upsert := `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name) VALUES('ade-token',$1,$2,$3,$4,$5,$6)
 ON CONFLICT(credential_kind) DO UPDATE SET secret_reference=EXCLUDED.secret_reference,secret_version_locator=EXCLUDED.secret_version_locator,expires_at=EXCLUDED.expires_at,account_hint=EXCLUDED.account_hint,server_uuid=EXCLUDED.server_uuid,server_name=EXCLUDED.server_name,ade_cursor=NULL,ade_cursor_observed_at=NULL,updated_at=clock_timestamp()`
	args := []any{coords.Reference, id, adeExpiryDatabaseProjection(expiry), account.AccountHint, account.ServerUUID, account.ServerName}
	if orgColumn {
		upsert = `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name,org_id) VALUES('ade-token',$1,$2,$3,$4,$5,$6,NULLIF($7,''))
 ON CONFLICT(credential_kind) DO UPDATE SET secret_reference=EXCLUDED.secret_reference,secret_version_locator=EXCLUDED.secret_version_locator,expires_at=EXCLUDED.expires_at,account_hint=EXCLUDED.account_hint,server_uuid=EXCLUDED.server_uuid,server_name=EXCLUDED.server_name,org_id=EXCLUDED.org_id,ade_cursor=NULL,ade_cursor_observed_at=NULL,updated_at=clock_timestamp()`
		args = append(args, account.OrgID)
	}
	if _, err = tx.Exec(ctx, upsert, args...); err != nil {
		return ErrCustodyUnavailable
	}
	installed, err := s.loadBindingFrom(ctx, tx, coords)
	clear(installed.Token)
	if err != nil {
		return err
	}
	if !s.now().Before(expiry) {
		return failure("account", "credential-expired", 0)
	}
	if tx.Commit(ctx) != nil {
		return ErrCustodyUnavailable
	}
	return nil
}

func (s *PostgresTokenCustody) Coordinates(ctx context.Context) (CredentialCoordinates, error) {
	c, err := importCoordinates(ctx, s.pool, false)
	if err != nil {
		return CredentialCoordinates{}, err
	}
	if c.Reference == "" {
		return CredentialCoordinates{}, ErrCustodyUnavailable
	}
	return c, nil
}

func (s *PostgresTokenCustody) Load(ctx context.Context, c CredentialCoordinates) (*ServerToken, error) {
	if s.preparation != nil {
		_, token, err := s.preparedBinding(ctx, c, true)
		return token, err
	}
	bound, err := s.loadBinding(ctx, c)
	if err != nil {
		return nil, err
	}
	defer clear(bound.Token)
	return ParseServerToken(bound.Token, c, s.now())
}

// AccountMetadata is an authenticated projection, not SQL identity authority.
// Unlike Load, it can report an authentic expired token for renewal diagnostics.
func (s *PostgresTokenCustody) AccountMetadata(ctx context.Context, c CredentialCoordinates) (AccountIdentity, time.Time, error) {
	bound, err := s.loadBinding(ctx, c)
	if err != nil {
		return AccountIdentity{}, time.Time{}, err
	}
	defer clear(bound.Token)
	return AccountIdentity{ServerUUID: bound.ServerUUID, ServerName: bound.ServerName, AccountHint: bound.AccountHint}, bound.ExpiresAt, nil
}

// Only the PostgreSQL projection truncates; all authority retains exact expiry.
func adeExpiryDatabaseProjection(expiry time.Time) time.Time {
	return expiry.UTC().Truncate(time.Microsecond)
}
func (s *PostgresTokenCustody) loadBinding(ctx context.Context, c CredentialCoordinates) (tokenBinding, error) {
	if s.preparation != nil {
		b, _, err := s.preparedBinding(ctx, c, false)
		return b, err
	}
	return s.loadBindingFrom(ctx, s.pool, c)
}
func (s *PostgresTokenCustody) loadBindingFrom(ctx context.Context, reader tokenBindingReader, c CredentialCoordinates) (tokenBinding, error) {
	if s.preparation != nil {
		return tokenBinding{}, ErrCustodyUnavailable
	}
	bound, err := s.loadBindingEnvelopeFrom(ctx, reader, c)
	if err != nil {
		return tokenBinding{}, err
	}
	if bound.Onboarding != nil {
		if _, err = s.authenticateOnboardingProvenance(ctx, reader, c.Version, bound); err != nil {
			clear(bound.Token)
			return tokenBinding{}, err
		}
	}
	return bound.tokenBinding, nil
}

func (s *PostgresTokenCustody) loadBindingEnvelopeFrom(ctx context.Context, reader tokenBindingReader, c CredentialCoordinates) (onboardingTokenBinding, error) {
	if s.preparation != nil {
		return onboardingTokenBinding{}, ErrCustodyUnavailable
	}
	id, err := canonicalid.Read(c.Version)
	if err != nil || c.Reference != TokenCustodyReference {
		return onboardingTokenBinding{}, ErrCustodyUnavailable
	}
	var sealed brewcrypto.SealedMDMADEToken
	var identity AccountIdentity
	var expiry time.Time
	err = reader.QueryRow(ctx, `SELECT t.dek_generation,t.aad_version,t.nonce,t.ciphertext,t.tag,c.server_uuid,c.server_name,c.account_hint,c.expires_at FROM mdm_ade_token_custody t JOIN mdm_instance_credentials c ON c.secret_version_locator=t.custody_id::text WHERE c.credential_kind='ade-token' AND c.secret_reference=$1 AND c.secret_version_locator=$2`, c.Reference, c.Version).Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag, &identity.ServerUUID, &identity.ServerName, &identity.AccountHint, &expiry)
	if err != nil {
		return onboardingTokenBinding{}, ErrCustodyUnavailable
	}
	raw, err := s.envelope.OpenMDMADEToken(ctx, id.String(), sealed)
	if err != nil {
		return onboardingTokenBinding{}, ErrCustodyUnavailable
	}
	defer clear(raw)
	bound, err := decodeOnboardingTokenBinding(raw, c)
	if err != nil {
		return onboardingTokenBinding{}, err
	}
	if bound.ServerUUID != identity.ServerUUID || bound.ServerName != identity.ServerName || bound.AccountHint != identity.AccountHint || !adeExpiryDatabaseProjection(bound.ExpiresAt).Equal(expiry) {
		clear(bound.Token)
		return onboardingTokenBinding{}, ErrCustodyUnavailable
	}
	return bound, nil
}

func decodeTokenBinding(raw []byte, c CredentialCoordinates) (tokenBinding, error) {
	var bound tokenBinding
	invalid := func() (tokenBinding, error) { clear(bound.Token); return tokenBinding{}, ErrCustodyUnavailable }
	if len(raw) == 0 || len(raw) > maxTokenBytes {
		return invalid()
	}
	fields, err := object(raw)
	if err != nil || len(fields) != 6 {
		return invalid()
	}
	for _, key := range []string{"version", "token", "server_uuid", "server_name", "account_hint", "expires_at"} {
		if _, ok := fields[key]; !ok {
			return invalid()
		}
	}
	// The complete host-only wrapper has exactly six keys. No unsupported
	// onboarding or conversion provenance can silently become a host binding.
	if len(fields) != 6 {
		return invalid()
	}
	if json.Unmarshal(raw, &bound) != nil || bound.Version != 1 || !ValidServerIdentifier(bound.ServerUUID) || !metadataText(bound.ServerName) || !metadataText(bound.AccountHint) || bound.ExpiresAt.IsZero() || bound.ExpiresAt.Location() != time.UTC {
		return invalid()
	}
	token, err := ParseServerToken(bound.Token, c, bound.ExpiresAt.Add(-time.Nanosecond))
	if err != nil {
		return invalid()
	}
	matches := token.expiresAt.Equal(bound.ExpiresAt)
	token.Clear()
	if !matches {
		return invalid()
	}
	return bound, nil
}
