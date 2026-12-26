// Package apitoken owns scoped, digest-only API-token authority.
package apitoken

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

type Scope string

const AgentOperations Scope = "agent:operations"

// AgentEnrolmentProfiles lets an agent credential issue MDM enrolment profiles.
// It is an explicit addition to agent:operations, never minted on its own and
// absent unless the Owner asks for it.
const AgentEnrolmentProfiles Scope = auth.AgentEnrolmentProfilesScope

// AgentDeviceSecrets is an explicit opt-in to the device secret routes.
const AgentDeviceSecrets Scope = auth.AgentDeviceSecretsScope

// AgentEnrolmentPreauthorizations lets an agent credential mint single-use
// enrolment pre-authorisations within fixed bounds. It is an explicit addition
// to agent:operations, never minted on its own and absent unless requested.
const AgentEnrolmentPreauthorizations Scope = auth.AgentEnrolmentPreauthorizationsScope

const (
	// PreauthorizationGrantMinimumLifetimeSeconds and
	// PreauthorizationGrantMaximumLifetimeSeconds bound the per-authorisation
	// lifetime ceiling stored on an agent pre-authorisation grant.
	PreauthorizationGrantMinimumLifetimeSeconds int32 = 60
	PreauthorizationGrantMaximumLifetimeSeconds int32 = 86400
)

// agentAddonScopes are the opt-in permissions a person gives a credential.
var agentAddonScopes = []Scope{AgentEnrolmentProfiles, AgentDeviceSecrets, AgentEnrolmentPreauthorizations}

func isAgentAddon(scope Scope) bool { return slices.Contains(agentAddonScopes, scope) }

// Read scopes are closed "<resource>:read" strings, each mapped to exactly one
// existing capability. They are mintable and admissible only on a Service that
// EnableReadScopes was called on before serving.
const (
	FleetRead           Scope = authz.FleetReadScope
	VulnerabilitiesRead Scope = authz.VulnerabilitiesReadScope
	PolicyRead          Scope = authz.PolicyReadScope
)

// ReadScopes is the complete, ordered read-scope vocabulary.
func ReadScopes() []Scope { return []Scope{FleetRead, VulnerabilitiesRead, PolicyRead} }

// IsReadScope reports whether scope is one of the closed read scopes.
func IsReadScope(scope Scope) bool {
	_, ok := authz.CapabilityForReadScope(string(scope))
	return ok
}

const (
	FleetConfigExport Scope = "fleet-config:export"
	FleetConfigPlan   Scope = "fleet-config:plan"
	FleetConfigApply  Scope = "fleet-config:apply"
)

const bearerPrefix = "bmdm_"

var (
	ErrInvalidInput = errors.New("invalid API token input")
	// ErrLifetimeExceeded names a caller-correctable mint refusal. The service
	// never clamps expiry because that would return a credential with authority
	// different from the requested contract.
	ErrLifetimeExceeded = errors.New("API token lifetime exceeds maximum")
	ErrUnauthorized     = errors.New("API token authentication failed")
	ErrForbidden        = errors.New("API token scope is forbidden")
	ErrNotFound         = errors.New("API token not found")
	ErrUnavailable      = errors.New("API token authority unavailable")
	ErrNotRotatable     = errors.New("API token is not eligible for rotation")
)

// MaximumLifetime limits leaked automation authority to one quarter while
// leaving CI owners enough time to rotate deliberately rather than normalising
// permanent credentials or creating high-frequency rotation pressure.
const MaximumLifetime = 90 * 24 * time.Hour

// RateLimit is intentionally a fixed per-token window. It is persisted with
// the token, so multiple server processes enforce one shared limit.
type RateLimit struct {
	Requests int
	Window   time.Duration
}

var DefaultRateLimit = RateLimit{Requests: 60, Window: time.Minute}

// DefaultBoundaryRateLimit bounds bearer admission per process. Malformed
// presentations and well-formed presentations that fail authorisation spend
// separate windows. A full well-formed window can refuse new lookups;
// the durable per-token limiter remains authoritative after resolution.
var DefaultBoundaryRateLimit = RateLimit{Requests: 600, Window: time.Minute}

type RateLimitedError struct{ RetryAfter int }

func (err *RateLimitedError) Error() string { return "API token rate limit exceeded" }

// PreauthorizationGrant fixes the single-use enrolment pre-authorisation bounds
// on an agent credential carrying AgentEnrolmentPreauthorizations.
type PreauthorizationGrant struct {
	TargetGroupID          string  `json:"targetGroupId"`
	EndpointUpdateVariant  string  `json:"endpointUpdateVariant"`
	Placement              *string `json:"placement"`
	MaximumLifetimeSeconds int32   `json:"maximumLifetimeSeconds"`
}

func clonePreauthorizationGrant(grant *PreauthorizationGrant) *PreauthorizationGrant {
	if grant == nil {
		return nil
	}
	copied := *grant
	if grant.Placement != nil {
		value := *grant.Placement
		copied.Placement = &value
	}
	return &copied
}

type Token struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Scopes          []Scope    `json:"scopes"`
	CreatedByUserID string     `json:"createdByUserId"`
	CreatedAt       time.Time  `json:"createdAt"`
	ExpiresAt       time.Time  `json:"expiresAt"`
	LastUsedAt      *time.Time `json:"lastUsedAt"`
	RevokedAt       *time.Time `json:"revokedAt"`
	// RevokedByUserID is null for an active token and for a token a SCIM
	// credential revoked.
	RevokedByUserID *string `json:"revokedByUserId"`
	RevokedByName   *string `json:"revokedByName,omitempty"`
	// CanRotate is an eligibility hint, not a substitute for fresh authority.
	CanRotate             bool                   `json:"canRotate"`
	PreauthorizationGrant *PreauthorizationGrant `json:"preauthorizationGrant,omitempty"`
}

// AuditEvent is the secret-free operator projection of an API-token audit row.
// Bearer presentations and their digests are structurally absent.
type AuditEvent struct {
	ResourceID       *string  `json:"resourceId,omitempty"`
	RequestOperation *string  `json:"requestOperation,omitempty"`
	DomainEventIDs   []string `json:"domainEventIds,omitempty"`
	ID               string   `json:"id"`
	Operation        string   `json:"operation"`
	ActorKind        string   `json:"actorKind"`
	ActorUserID      *string  `json:"actorUserId"`
	ActorTokenID     *string  `json:"actorTokenId"`
	// ActorSCIMCredentialID names the SCIM bearer credential behind a
	// "scim-credential" revoke.
	ActorSCIMCredentialID *string   `json:"actorScimCredentialId"`
	SubjectTokenID        string    `json:"subjectTokenId"`
	Scopes                []Scope   `json:"scopes"`
	OccurredAt            time.Time `json:"occurredAt"`
}

type MintInput struct {
	Name                  string
	Scopes                []Scope
	ExpiresAt             time.Time
	PreauthorizationGrant *PreauthorizationGrant
}

type Minted struct {
	Token  Token
	Secret string
}

type Actor struct {
	UseID   uuid.UUID
	TokenID string
	Scope   Scope
	// MintedByUserID is the accountable minting user. Apply attributes domain
	// rows to it; the token identity itself is bound in receipts and audit.
	MintedByUserID string
}

type Service struct {
	pool              *pgxpool.Pool
	random            io.Reader
	rate              RateLimit
	boundary          fixedWindowLimiter
	recent            recentlyResolved
	sources           sourceLimiter
	malformedBoundary fixedWindowLimiter
	malformedSources  sourceLimiter
	readScopes        bool
}

// EnableReadScopes turns read-scope minting and bearer admission on. It is
// called once while the service is composed, before it serves requests.
func (service *Service) EnableReadScopes() *Service {
	if service != nil {
		service.readScopes = true
	}
	return service
}

// ReadScopesEnabled reports whether read scopes can be minted and admitted.
func (service *Service) ReadScopesEnabled() bool { return service != nil && service.readScopes }

func NewService(pool *pgxpool.Pool) (*Service, error) {
	return NewServiceWithLimits(pool, DefaultRateLimit, DefaultBoundaryRateLimit)
}

func NewServiceWithRateLimit(pool *pgxpool.Pool, rate RateLimit) (*Service, error) {
	return NewServiceWithLimits(pool, rate, DefaultBoundaryRateLimit)
}

// NewServiceWithLimits sets the durable per-token rate and the rate used by
// each independent boundary window for focused contract tests.
func NewServiceWithLimits(pool *pgxpool.Pool, rate, boundary RateLimit) (*Service, error) {
	if pool == nil || !validRateLimit(rate) || !validRateLimit(boundary) {
		return nil, ErrInvalidInput
	}
	return &Service{
		pool: pool, random: rand.Reader, rate: rate,
		boundary:          fixedWindowLimiter{rate: boundary},
		malformedBoundary: fixedWindowLimiter{rate: boundary},
	}, nil
}

func validRateLimit(rate RateLimit) bool {
	return rate.Requests > 0 && rate.Window == time.Minute
}

func (service *Service) Mint(ctx context.Context, session auth.Session, input MintInput) (Minted, error) {
	if service == nil || service.pool == nil || !validMintShape(input) {
		return Minted{}, ErrInvalidInput
	}
	if session.ReadGrant != nil {
		return Minted{}, ErrForbidden
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Minted{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	by, err := service.authorizeMint(ctx, tx, session, input.Scopes, uuid.Nil)
	if err != nil {
		return Minted{}, err
	}
	minted, err := service.mintInTx(ctx, tx, by, input)
	if err != nil {
		return Minted{}, err
	}
	if tx.Commit(ctx) != nil {
		return Minted{}, ErrUnavailable
	}
	return minted, nil
}

// issuer is the authority behind one token change: the accountable user, the
// credential acting for them if there is one, and the latest expiry a token
// issued now may have.
type issuer struct {
	user, token   uuid.UUID
	now, notAfter time.Time
}

func (by issuer) appendAudit(ctx context.Context, tx pgx.Tx, operation string, subject uuid.UUID, scopes []Scope) error {
	if by.token != uuid.Nil {
		return appendAudit(ctx, tx, operation, "api-token", uuid.Nil, by.token, subject, scopes, by.now)
	}
	return appendAudit(ctx, tx, operation, "browser-user", by.user, uuid.Nil, subject, scopes, by.now)
}

// recordResource links the one token a change issued or revoked to the use of
// the credential that did it.
func (by issuer) recordResource(ctx context.Context, tx pgx.Tx, token uuid.UUID) error {
	if by.token == uuid.Nil {
		return nil
	}
	return auth.RecordAgentResource(ctx, tx, token.String())
}

// authorizeMint checks the authority to issue scopes. replaces is the token a
// rotation replaces, or nil.
func (service *Service) authorizeMint(ctx context.Context, tx pgx.Tx, session auth.Session, scopes []Scope, replaces uuid.UUID) (issuer, error) {
	if hasReadScope(scopes) && !service.readScopes {
		return issuer{}, ErrInvalidInput
	}
	// A person gives an agent credential each optional permission, on a
	// confirmed session. A credential keeps its own when it rotates itself, and
	// cannot pass one on.
	if session.AgentGrant != nil && session.AgentGrant.TokenID != replaces && slices.ContainsFunc(scopes, isAgentAddon) {
		return issuer{}, ErrForbidden
	}
	by, err := authorizeMutation(ctx, tx, session, slices.Contains(scopes, AgentOperations), auth.StepUp)
	if err != nil {
		return issuer{}, err
	}
	// Delegating enrolment profile issuance needs the same native Owner
	// authority (OIDC Owner authority under that mode) as issuing one.
	if slices.Contains(scopes, AgentEnrolmentProfiles) {
		if err := auth.RequireActorOwner(ctx, tx, session, by.now, auth.StepUp); err != nil {
			return issuer{}, ErrForbidden
		}
	}
	if err := authorizeScopeCapabilities(ctx, tx, session, by.now, scopes); err != nil {
		return issuer{}, err
	}
	return by, nil
}

// mintInTx is used only after authorizeMint succeeds in the same transaction.
func (service *Service) mintInTx(ctx context.Context, tx pgx.Tx, by issuer, input MintInput) (Minted, error) {
	actorID, now := by.user, by.now
	if err := validMintInput(input, now); err != nil {
		return Minted{}, err
	}
	if input.ExpiresAt.After(by.notAfter) {
		return Minted{}, ErrLifetimeExceeded
	}
	var targetGroupID uuid.UUID
	if input.PreauthorizationGrant != nil {
		var err error
		targetGroupID, err = canonicalid.Read(input.PreauthorizationGrant.TargetGroupID)
		if err != nil {
			return Minted{}, ErrInvalidInput
		}
		var existingGroup uuid.UUID
		err = tx.QueryRow(ctx, `SELECT id FROM device_groups WHERE id=$1 FOR SHARE`, targetGroupID).Scan(&existingGroup)
		if errors.Is(err, pgx.ErrNoRows) {
			return Minted{}, ErrNotFound
		}
		if err != nil {
			return Minted{}, ErrUnavailable
		}
	}
	raw := make([]byte, 32)
	if _, err := io.ReadFull(service.random, raw); err != nil {
		return Minted{}, ErrUnavailable
	}
	secret := bearerPrefix + base64.RawURLEncoding.EncodeToString(raw)
	digest := digest(raw)
	scopes := canonicalScopes(input.Scopes)
	// authorizeScopeCapabilities has already required the live apply capability
	// of a fresh session; the marker lets use refuse any token minted before
	// that gate existed.
	applyGated := slices.Contains(input.Scopes, FleetConfigApply)
	id := uuid.New()
	name := strings.TrimSpace(input.Name)
	if _, err := tx.Exec(ctx, `INSERT INTO api_tokens (id,name,token_digest,created_by_user_id,created_at,expires_at,apply_mint_gated) VALUES ($1,$2,$3,$4,$5,$6,$7)`, id, name, digest[:], actorID, now, input.ExpiresAt.UTC(), applyGated); err != nil {
		return Minted{}, ErrUnavailable
	}
	for _, scope := range scopes {
		if _, err := tx.Exec(ctx, `INSERT INTO api_token_scopes (token_id,scope) VALUES ($1,$2)`, id, scope); err != nil {
			return Minted{}, ErrUnavailable
		}
	}
	var grant *PreauthorizationGrant
	if input.PreauthorizationGrant != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO api_token_preauthorization_grants (token_id,target_group_id,endpoint_update_variant,placement,maximum_lifetime_seconds) VALUES ($1,$2,$3,$4,$5)`,
			id, targetGroupID, input.PreauthorizationGrant.EndpointUpdateVariant, input.PreauthorizationGrant.Placement, input.PreauthorizationGrant.MaximumLifetimeSeconds); err != nil {
			return Minted{}, ErrUnavailable
		}
		grant = clonePreauthorizationGrant(input.PreauthorizationGrant)
	}
	if err := by.appendAudit(ctx, tx, "mint", id, scopes); err != nil {
		return Minted{}, ErrUnavailable
	}
	if err := by.recordResource(ctx, tx, id); err != nil {
		return Minted{}, ErrUnavailable
	}
	// Even on self-rotation, the calling credential and its successor are distinct.
	canRotate := by.token == uuid.Nil || !slices.ContainsFunc(scopes, isAgentAddon)
	return Minted{Token: Token{ID: id.String(), Name: name, Scopes: scopes, CreatedByUserID: actorID.String(), CreatedAt: now, ExpiresAt: input.ExpiresAt.UTC(), CanRotate: canRotate, PreauthorizationGrant: grant}, Secret: secret}, nil
}

func (service *Service) List(ctx context.Context, session auth.Session) ([]Token, error) {
	if service == nil || service.pool == nil {
		return nil, ErrUnavailable
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := authorizeTokenList(ctx, tx, session); err != nil {
		return nil, err
	}
	now, err := databaseNow(ctx, tx)
	if err != nil {
		return nil, ErrUnavailable
	}
	// Only callers already permitted to read the directory receive labels.
	showRevokerName := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.AccessRead) == nil
	// canRotate: a credential rotates a token with an opt-in permission only when
	// that token is its own.
	var ownToken *uuid.UUID
	if session.AgentGrant != nil {
		ownToken = &session.AgentGrant.TokenID
	}
	rows, err := tx.Query(ctx, `SELECT t.id::text,t.name,t.created_by_user_id::text,t.created_at,t.expires_at,t.last_used_at,t.revoked_at,t.revoked_by_user_id::text,
		revoker.display_name,
		(t.created_by_user_id::text=$2 AND t.revoked_at IS NULL AND t.expires_at > clock_timestamp()
		 AND NOT EXISTS (SELECT 1 FROM api_token_audit_events a WHERE a.subject_token_id=t.id AND a.operation='rotate')
		 AND (t.apply_mint_gated OR NOT EXISTS (SELECT 1 FROM api_token_scopes s WHERE s.token_id=t.id AND s.scope='fleet-config:apply'))
		 AND (g.token_id IS NOT NULL OR NOT EXISTS (SELECT 1 FROM api_token_scopes s WHERE s.token_id=t.id AND s.scope='agent:enrolment-preauthorizations'))
		 AND ($1::uuid IS NULL OR t.id=$1 OR NOT EXISTS (SELECT 1 FROM api_token_scopes s WHERE s.token_id=t.id AND s.scope=ANY($4::text[])))),
		g.target_group_id::text,g.endpoint_update_variant,g.placement,g.maximum_lifetime_seconds
		FROM api_tokens t
		LEFT JOIN api_token_preauthorization_grants g ON g.token_id=t.id
		LEFT JOIN users revoker ON $3::boolean AND revoker.id=t.revoked_by_user_id
		WHERE t.revoked_at IS NOT NULL OR t.expires_at > clock_timestamp()
		ORDER BY t.created_at DESC,t.id DESC`, ownToken, session.UserID, showRevokerName, agentAddonScopes)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	tokens := make([]Token, 0)
	for rows.Next() {
		var token Token
		var grantTargetGroupID, grantVariant, grantPlacement sql.NullString
		var grantMaxLifetime sql.NullInt32
		if err := rows.Scan(&token.ID, &token.Name, &token.CreatedByUserID, &token.CreatedAt, &token.ExpiresAt, &token.LastUsedAt, &token.RevokedAt, &token.RevokedByUserID, &token.RevokedByName, &token.CanRotate, &grantTargetGroupID, &grantVariant, &grantPlacement, &grantMaxLifetime); err != nil {
			return nil, ErrUnavailable
		}
		if grantTargetGroupID.Valid && grantVariant.Valid && grantMaxLifetime.Valid {
			var placement *string
			if grantPlacement.Valid {
				value := grantPlacement.String
				placement = &value
			}
			token.PreauthorizationGrant = &PreauthorizationGrant{
				TargetGroupID:          grantTargetGroupID.String,
				EndpointUpdateVariant:  grantVariant.String,
				Placement:              placement,
				MaximumLifetimeSeconds: grantMaxLifetime.Int32,
			}
		}
		tokens = append(tokens, token)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	rows.Close()
	for index := range tokens {
		scopes, err := tokenScopes(ctx, tx, tokens[index].ID)
		if err != nil {
			return nil, ErrUnavailable
		}
		tokens[index].Scopes = scopes
	}
	if tx.Commit(ctx) != nil {
		return nil, ErrUnavailable
	}
	return tokens, nil
}

// ListAuditEvents makes the dedicated token audit ledger operator-readable
// through the same live Owner/Admin authority as token metadata. This task
// deliberately chooses a bounded read surface rather than copying events into
// the primary audit table: the latter has a schema-closed event vocabulary and
// would require a migration merely to duplicate already durable evidence.
func (service *Service) ListAuditEvents(ctx context.Context, session auth.Session) ([]AuditEvent, error) {
	if service == nil || service.pool == nil {
		return nil, ErrUnavailable
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := authorizeTokenList(ctx, tx, session); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `
		SELECT id::text,operation,actor_kind,actor_user_id::text,actor_token_id::text,actor_scim_credential_id::text,subject_token_id::text,scopes,occurred_at,request_operation,(SELECT resource_id::text FROM api_agent_resource_effects r WHERE r.use_event_id=api_token_audit_events.id),ARRAY(SELECT event_id::text FROM api_agent_domain_events d WHERE d.use_event_id=api_token_audit_events.id ORDER BY event_id)
		FROM api_token_audit_events
		ORDER BY occurred_at DESC,id DESC
		LIMIT 100`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	events := make([]AuditEvent, 0)
	for rows.Next() {
		var event AuditEvent
		var actorUserID, actorTokenID, actorSCIMCredentialID sql.NullString
		var scopes []string
		if err := rows.Scan(&event.ID, &event.Operation, &event.ActorKind, &actorUserID, &actorTokenID, &actorSCIMCredentialID, &event.SubjectTokenID, &scopes, &event.OccurredAt, &event.RequestOperation, &event.ResourceID, &event.DomainEventIDs); err != nil {
			return nil, ErrUnavailable
		}
		event.Scopes = make([]Scope, len(scopes))
		for index, scope := range scopes {
			event.Scopes[index] = Scope(scope)
		}
		if actorUserID.Valid {
			value := actorUserID.String
			event.ActorUserID = &value
		}
		if actorTokenID.Valid {
			value := actorTokenID.String
			event.ActorTokenID = &value
		}
		if actorSCIMCredentialID.Valid {
			value := actorSCIMCredentialID.String
			event.ActorSCIMCredentialID = &value
		}
		events = append(events, event)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	rows.Close()
	if tx.Commit(ctx) != nil {
		return nil, ErrUnavailable
	}
	return events, nil
}

func (service *Service) Revoke(ctx context.Context, session auth.Session, tokenID string) error {
	if service == nil || service.pool == nil {
		return ErrUnavailable
	}
	id, err := canonicalid.Read(tokenID)
	if err != nil {
		return ErrInvalidInput
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Lifecycle operations lock tokens before users, including self-revocation.
	scopes, lookupErr := tokenScopesForID(ctx, tx, id, true)
	// Revocation on the signed-in OIDC session needs no step-up. The token's
	// scope still decides whether the session must belong to an Owner.
	by, err := authorizeMutation(ctx, tx, session, slices.Contains(scopes, AgentOperations), auth.SignedIn)
	if err != nil {
		return err
	}
	if errors.Is(lookupErr, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if lookupErr != nil {
		return ErrUnavailable
	}
	command, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_by_user_id=$3,revoked_at=$2 WHERE id=$1 AND revoked_at IS NULL`, id, by.now, by.user)
	if err != nil {
		return ErrUnavailable
	}
	if command.RowsAffected() != 0 {
		if err := by.appendAudit(ctx, tx, "revoke", id, scopes); err != nil {
			return ErrUnavailable
		}
		if err := by.recordResource(ctx, tx, id); err != nil {
			return ErrUnavailable
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Authorize checks and records ordinary scoped bearer use in one committed
// transaction. Apply is refused here by the service authority itself: callers
// must use AuthorizeInTx so live expiry and revocation are revalidated inside
// their mutation boundary.
func (service *Service) Authorize(ctx context.Context, presentation string, required Scope) (Actor, error) {
	if service == nil || service.pool == nil {
		return Actor{}, ErrUnavailable
	}
	if required == FleetConfigApply || required == AgentOperations || isAgentAddon(required) || IsReadScope(required) {
		return Actor{}, ErrForbidden
	}
	if !validScope(required) {
		return Actor{}, ErrUnauthorized
	}
	admitted, err := service.admit(ctx, presentation, time.Now().UTC())
	if err != nil {
		return Actor{}, err
	}
	actor, err := service.authorizeCommitted(ctx, presentation, required, "")
	service.settle(admitted, err, time.Now().UTC())
	return actor, err
}

// authorizeCommitted owns the durable admission/use transaction. Keeping this
// transaction outside an apply caller's business transaction means a later
// business rollback cannot erase rate capacity, last-use evidence, or audit.
// grants name capabilities the same credential must also carry.
func (service *Service) authorizeCommitted(ctx context.Context, presentation string, required Scope, operation string, grants ...Scope) (Actor, error) {
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Actor{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Ordinary use shares the token row with apply revalidation. Bound its
	// lock wait just as apply admission does, so reads cannot park the pool.
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '2s'`); err != nil {
		return Actor{}, tokenUseFailure(err)
	}

	actor, err := service.authorizeUseInTx(ctx, tx, presentation, required, operation, grants...)
	if err != nil {
		return Actor{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Actor{}, tokenUseFailure(err)
	}
	return actor, nil
}

// AuthorizeInTx is the apply seam. It first commits rate consumption, last-use,
// and use audit independently, then locks and revalidates the exact live token
// and scope inside the caller's transaction. The ordering is intentional: an
// autonomous writer started after the caller locks this row would self-block,
// while putting admission in the caller transaction would erase it on rollback.
func (service *Service) AuthorizeInTx(ctx context.Context, tx pgx.Tx, presentation string, required Scope) (Actor, error) {
	if service == nil || tx == nil || !validScope(required) || IsReadScope(required) {
		return Actor{}, ErrUnauthorized
	}
	if service.pool == nil {
		return Actor{}, ErrUnavailable
	}
	admitted, err := service.admit(ctx, presentation, time.Now().UTC())
	if err != nil {
		return Actor{}, err
	}
	actor, err := service.authorizeCommitted(ctx, presentation, required, "")
	if err == nil {
		err = revalidateUseInTx(ctx, tx, presentation, actor, required)
	}
	service.settle(admitted, err, time.Now().UTC())
	if err != nil {
		return Actor{}, err
	}
	return actor, nil
}

// PreflightApply lets the apply route refuse an unusable presentation before
// it reads a request body. It is read-only: a refusal spends the unresolved
// boundary, and it records no per-token rate, last-use or audit, which
// AuthorizeInTx then records.
func (service *Service) PreflightApply(ctx context.Context, presentation string) error {
	if service == nil || service.pool == nil {
		return ErrUnavailable
	}
	admitted, err := service.admit(ctx, presentation, time.Now().UTC())
	if err != nil {
		return err
	}
	err = service.preflightApply(ctx, admitted.digest)
	service.settle(admitted, err, time.Now().UTC())
	return err
}

func (service *Service) preflightApply(ctx context.Context, presentationDigest [sha256.Size]byte) error {
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var tokenID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM api_tokens WHERE token_digest=$1 AND revoked_at IS NULL AND expires_at > clock_timestamp()`, presentationDigest[:]).Scan(&tokenID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthorized
		}
		return ErrUnavailable
	}
	var granted bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_token_scopes WHERE token_id=$1 AND scope=$2)`, tokenID, FleetConfigApply).Scan(&granted); err != nil {
		return ErrUnavailable
	}
	if !granted {
		return ErrForbidden
	}
	if _, err := requireApplyMinter(ctx, tx, tokenID, FleetConfigApply, false); err != nil {
		return err
	}
	return nil
}

// ErrBusy reports that an apply token is held by a concurrent apply. It is a
// retryable conflict, not an authority decision.
var ErrBusy = errors.New("API token is in use by a concurrent apply")

// AdmitApply commits apply admission (durable rate, last-use and use audit,
// with a refusal spending the unresolved boundary) on its own short transaction, before the caller
// opens its business transaction, so one apply never holds two pooled
// connections at once. A token row held by an in-flight apply waits at most
// briefly and then reports ErrBusy rather than parking a connection.
func (service *Service) AdmitApply(ctx context.Context, presentation string) (Actor, error) {
	if service == nil || service.pool == nil {
		return Actor{}, ErrUnavailable
	}
	admitted, err := service.admit(ctx, presentation, time.Now().UTC())
	if err != nil {
		return Actor{}, err
	}
	actor, err := service.admitApply(ctx, presentation)
	service.settle(admitted, err, time.Now().UTC())
	return actor, err
}

func (service *Service) admitApply(ctx context.Context, presentation string) (Actor, error) {
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Actor{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '2s'`); err != nil {
		return Actor{}, ErrUnavailable
	}
	actor, err := service.authorizeUseInTx(ctx, tx, presentation, FleetConfigApply, "")
	if err != nil {
		return Actor{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Actor{}, tokenUseFailure(err)
	}
	return actor, nil
}

// RevalidateApplyInTx locks and re-checks the exact token, scope and minter
// inside the caller's business transaction after AdmitApply committed.
func (service *Service) RevalidateApplyInTx(ctx context.Context, tx pgx.Tx, presentation string, actor Actor) error {
	if service == nil || tx == nil {
		return ErrUnauthorized
	}
	return revalidateUseInTx(ctx, tx, presentation, actor, FleetConfigApply)
}

func (service *Service) authorizeUseInTx(ctx context.Context, tx pgx.Tx, presentation string, required Scope, operation string, grants ...Scope) (Actor, error) {
	if isAgentAddon(required) {
		return Actor{}, ErrForbidden // Only ever a grant beside agent:operations.
	}
	raw, ok := decodePresentation(presentation)
	if !ok {
		return Actor{}, ErrUnauthorized
	}
	digest := digest(raw)
	var tokenID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM api_tokens WHERE token_digest=$1 AND revoked_at IS NULL AND expires_at > clock_timestamp() FOR UPDATE`, digest[:]).Scan(&tokenID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Actor{}, ErrUnauthorized
		}
		return Actor{}, tokenUseFailure(err)
	}
	var selected Scope
	// The two read-only fleet routes can also admit an explicit Owner grant.
	// Other operations retain their original exact-scope requirement.
	allowGrant := operation != "" && (required == FleetConfigExport || required == FleetConfigPlan || IsReadScope(required))
	err := tx.QueryRow(ctx, `SELECT scope FROM api_token_scopes
 WHERE token_id=$1 AND (scope=$2 OR ($3 AND scope='agent:operations'))
 ORDER BY (scope=$2) DESC LIMIT 1`, tokenID, required, allowGrant).Scan(&selected)
	if errors.Is(err, pgx.ErrNoRows) {
		return Actor{}, ErrForbidden
	}
	if err != nil {
		return Actor{}, tokenUseFailure(err)
	}
	required = selected
	minter, err := requireApplyMinter(ctx, tx, tokenID, required, false)
	if err != nil {
		return Actor{}, err
	}
	// A refused grant spends no rate and records no use: the credential does
	// not reach the operation at all.
	for _, grant := range grants {
		if err := requireGrantedScope(ctx, tx, tokenID, minter, grant); err != nil {
			return Actor{}, err
		}
	}
	if err := service.consumeRate(ctx, tx, tokenID); err != nil {
		return Actor{}, err
	}
	now, err := databaseNow(ctx, tx)
	if err != nil {
		return Actor{}, tokenUseFailure(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE api_tokens SET last_used_at=$2 WHERE id=$1`, tokenID, now); err != nil {
		return Actor{}, tokenUseFailure(err)
	}
	if required == AgentOperations {
		if operation == "" {
			return Actor{}, ErrForbidden
		}
		useID := uuid.New()
		_, err := tx.Exec(ctx, `INSERT INTO api_token_audit_events(id, operation, actor_kind, actor_user_id, actor_token_id, subject_token_id, scopes, request_operation, occurred_at)
VALUES ($1,'use','api-token',$2,$3,$3,$4,$5,$6)`, useID, minter, tokenID, []string{string(required)}, operation, now)
		if err != nil {
			return Actor{}, tokenUseFailure(err)
		}
		return Actor{TokenID: tokenID.String(), Scope: required, MintedByUserID: minter, UseID: useID}, nil
	}
	if IsReadScope(required) || required == FleetConfigApply {
		// These uses are identified by their own audit row: a domain read rechecks
		// exactly this admitted use, and an apply attributes its writes to it. The
		// row carries no request material.
		useID := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO api_token_audit_events (id,operation,actor_kind,actor_token_id,subject_token_id,scopes,occurred_at) VALUES ($1,'use','api-token',$2,$2,$3,$4)`, useID, tokenID, []string{string(required)}, now); err != nil {
			return Actor{}, tokenUseFailure(err)
		}
		return Actor{TokenID: tokenID.String(), Scope: required, MintedByUserID: minter, UseID: useID}, nil
	}
	if err := appendAudit(ctx, tx, "use", "api-token", uuid.Nil, tokenID, tokenID, []Scope{required}, now); err != nil {
		return Actor{}, tokenUseFailure(err)
	}
	return Actor{TokenID: tokenID.String(), Scope: required, MintedByUserID: minter}, nil
}

func revalidateUseInTx(ctx context.Context, tx pgx.Tx, presentation string, actor Actor, required Scope) error {
	raw, ok := decodePresentation(presentation)
	tokenID, idErr := canonicalid.Read(actor.TokenID)
	if !ok || idErr != nil || actor.Scope != required {
		return ErrUnauthorized
	}
	presentationDigest := digest(raw)
	var lockedID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM api_tokens WHERE id=$1 AND token_digest=$2 AND revoked_at IS NULL AND expires_at > clock_timestamp() FOR UPDATE`, tokenID, presentationDigest[:]).Scan(&lockedID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthorized
		}
		return tokenUseFailure(err)
	}
	var granted bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_token_scopes WHERE token_id=$1 AND scope=$2)`, lockedID, required).Scan(&granted); err != nil {
		return tokenUseFailure(err)
	}
	if !granted {
		return ErrForbidden
	}
	minter, err := requireApplyMinter(ctx, tx, lockedID, required, true)
	if err != nil {
		return err
	}
	if minter != actor.MintedByUserID {
		return ErrUnauthorized
	}
	return nil
}

// resolveMinterPrincipal is the live-principal resolver for token use. It is a
// variable only so a test can stand in for a minter who has lost a mapped
// capability while the token row is still live; production never reassigns it.
var resolveMinterPrincipal = auth.ResolveActiveUserPrincipal

// requireApplyMinter refuses any token whose minting user is no longer an
// active user whose current role allows the required scope: a bearer token
// never carries authority its minter has lost. Apply additionally refuses a
// token minted before the fresh-capability gate or a minter without an active
// native credential. With lock set (inside a business transaction) the apply
// minter and credential rows are held FOR SHARE, so a concurrent demotion,
// disable or credential loss serialises against the apply.
func requireApplyMinter(ctx context.Context, tx pgx.Tx, tokenID uuid.UUID, required Scope, lock bool) (string, error) {
	var minter uuid.UUID
	var gated bool
	if err := tx.QueryRow(ctx, `SELECT created_by_user_id,apply_mint_gated FROM api_tokens WHERE id=$1`, tokenID).Scan(&minter, &gated); err != nil {
		return "", tokenUseFailure(err)
	}
	mode := auth.LockNone
	if lock && required == FleetConfigApply {
		mode = auth.LockShare
	}
	principal, err := resolveMinterPrincipal(ctx, tx, minter, mode)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return "", ErrForbidden
	}
	if err != nil {
		return "", tokenUseFailure(err)
	}
	capability, ok := CapabilityForScope(required)
	if !ok {
		return "", ErrForbidden
	}
	if required == AgentOperations {
		if !principal.HasPreset(authz.AdministrativePresets(), capability) || !auth.PrincipalMatchesAgentOperation(ctx, principal) {
			return "", ErrForbidden
		}
		return minter.String(), nil
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.OperationFor("api-tokens.use", capability))
	if err != nil {
		return "", tokenUseFailure(err)
	}
	if decision.Result != auth.Permit {
		return "", ErrForbidden
	}
	if required != FleetConfigApply {
		return minter.String(), nil
	}
	if !gated {
		return "", ErrForbidden
	}
	return minter.String(), nil
}

// requireGrantedScope requires an explicit capability beside agent:operations.
func requireGrantedScope(ctx context.Context, tx pgx.Tx, tokenID uuid.UUID, minter string, grant Scope) error {
	if !isAgentAddon(grant) {
		return ErrForbidden
	}
	var granted bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_token_scopes WHERE token_id=$1 AND scope=$2)`, tokenID, grant).Scan(&granted); err != nil {
		return tokenUseFailure(err)
	}
	minterID, err := canonicalid.Read(minter)
	if err != nil || !granted {
		return ErrForbidden
	}
	if grant == AgentEnrolmentPreauthorizations {
		var hasGrant bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_token_preauthorization_grants WHERE token_id=$1)`, tokenID).Scan(&hasGrant); err != nil {
			return tokenUseFailure(err)
		}
		if !hasGrant {
			return ErrForbidden
		}
	}
	principal, err := resolveMinterPrincipal(ctx, tx, minterID, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return tokenUseFailure(err)
	}
	capability, ok := CapabilityForScope(grant)
	if !ok {
		return ErrForbidden
	}
	switch grant {
	case AgentEnrolmentProfiles:
		decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.Operation{
			Key:   "api-tokens.grant.enrolment-profiles",
			AnyOf: []auth.Requirement{{All: []authz.Capability{capability}, Presets: authz.StructuralOwnerPresets()}},
		})
		if err != nil {
			return tokenUseFailure(err)
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
	case AgentEnrolmentPreauthorizations:
		decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.Operation{
			Key:   "api-tokens.grant.enrolment-preauthorizations",
			AnyOf: []auth.Requirement{{All: []authz.Capability{capability}, Presets: authz.AdministrativePresets()}},
		})
		if err != nil {
			return tokenUseFailure(err)
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
	default:
		if !principal.HasPreset(authz.AdministrativePresets(), capability) {
			return ErrForbidden
		}
	}
	return nil
}

// LockMintedTokensInTx locks every unrevoked token minted by userID, in id
// order, inside a user-lifecycle transaction that may revoke them. Callers take
// it before locking the user row: token use and apply revalidation lock the
// token row and then read or share-lock the minter, so the same order here
// keeps a removal and an in-flight apply from deadlocking. A use already
// holding a token completes first; a use arriving later waits and then sees
// the committed revocation.
func LockMintedTokensInTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	if tx == nil || userID == uuid.Nil {
		return ErrInvalidInput
	}
	if _, err := tx.Exec(ctx, `SELECT id FROM api_tokens WHERE created_by_user_id=$1 AND revoked_at IS NULL ORDER BY id FOR UPDATE`, userID); err != nil {
		return fmt.Errorf("%w: lock minted tokens: %w", ErrUnavailable, err)
	}
	return nil
}

// RevokeMintedTokensInTx revokes, in the caller's lifecycle transaction, every
// unrevoked token minted by minterID that carries a scope the minter's
// remaining role no longer allows. An empty remaining role is a removal and
// revokes them all. Each revocation is attributed to the lifecycle actor and
// audited with the existing closed vocabulary (operation "revoke", actor kind
// "browser-user", or "api-token" when an agent credential made the change); no
// bearer material is read or written.
func RevokeMintedTokensInTx(ctx context.Context, tx pgx.Tx, actorID, minterID uuid.UUID, remaining authz.Role, now time.Time) error {
	if actorID == uuid.Nil || (remaining != "" && !authz.ValidRole(remaining)) {
		return ErrInvalidInput
	}
	by := revoker{kind: "browser-user", userID: actorID}
	if agent, ok := auth.AdmittedAgent(ctx); ok && agent.UserID == actorID.String() {
		by.kind, by.tokenID = "api-token", agent.AgentGrant.TokenID
	}
	return revokeMintedTokens(ctx, tx, by, minterID, remaining, now)
}

// RevokeMintedTokensForSCIMInTx revokes, in the SCIM deprovisioning
// transaction, every unrevoked token minted by minterID. The revoker is the
// SCIM bearer credential that deprovisioned the minter, recorded on the token
// and audited as a "scim-credential" revoke. Callers lock the tokens with
// LockMintedTokensInTx before any OIDC identity or user row.
func RevokeMintedTokensForSCIMInTx(ctx context.Context, tx pgx.Tx, credentialID, minterID uuid.UUID, now time.Time) error {
	if credentialID == uuid.Nil {
		return ErrInvalidInput
	}
	return revokeMintedTokens(ctx, tx, revoker{kind: "scim-credential", scimCredentialID: credentialID}, minterID, "", now)
}

// RevokeDisallowedMintedTokensForSCIMInTx applies a SCIM group-role change
// with the same custody as deprovisioning, retaining tokens whose scopes are
// still allowed. Callers lock all affected minters' tokens before users.
func RevokeDisallowedMintedTokensForSCIMInTx(ctx context.Context, tx pgx.Tx, credentialID, minterID uuid.UUID, remaining authz.Role, now time.Time) error {
	if credentialID == uuid.Nil || !authz.ValidRole(remaining) {
		return ErrInvalidInput
	}
	return revokeMintedTokens(ctx, tx, revoker{kind: "scim-credential", scimCredentialID: credentialID}, minterID, remaining, now)
}

// RevokeDisallowedMintedTokensInTx re-evaluates every unrevoked token minted by
// minterID against minterID's remaining assignments in tx (including custom
// roles and device-group limits) and revokes any token whose scopes are no
// longer completely covered. Callers must already have locked minterID's tokens
// with LockMintedTokensInTx and persisted the new assignments in tx.
func RevokeDisallowedMintedTokensInTx(ctx context.Context, tx pgx.Tx, actorID, minterID uuid.UUID, now time.Time) error {
	if actorID == uuid.Nil {
		return ErrInvalidInput
	}
	by := revoker{kind: "browser-user", userID: actorID}
	if agent, ok := auth.AdmittedAgent(ctx); ok && agent.UserID == actorID.String() {
		by.kind, by.tokenID = "api-token", agent.AgentGrant.TokenID
	}
	return revokeMintedTokensByCurrentAuthority(ctx, tx, by, minterID, now)
}

// revoker is exactly one of a browser user, an agent credential of userID, or a
// SCIM bearer credential.
type revoker struct {
	kind             string
	userID, tokenID  uuid.UUID
	scimCredentialID uuid.UUID
}

func revokeMintedTokensByCurrentAuthority(ctx context.Context, tx pgx.Tx, by revoker, minterID uuid.UUID, now time.Time) error {
	if tx == nil || minterID == uuid.Nil || now.IsZero() {
		return ErrInvalidInput
	}
	rows, err := tx.Query(ctx, `SELECT id FROM api_tokens WHERE created_by_user_id=$1 AND revoked_at IS NULL ORDER BY id FOR UPDATE`, minterID)
	if err != nil {
		return fmt.Errorf("%w: read minted tokens: %w", ErrUnavailable, err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return fmt.Errorf("%w: read minted tokens: %w", ErrUnavailable, err)
	}
	if len(ids) == 0 {
		return nil
	}
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, minterID, auth.LockShare)
	if err != nil && !errors.Is(err, auth.ErrSessionUnavailable) {
		return fmt.Errorf("%w: resolve minter assignments: %w", ErrUnavailable, err)
	}
	hasPrincipal := err == nil
	return revokeTokensUnless(ctx, tx, by, ids, now, func(scopes []Scope) (bool, error) {
		if !hasPrincipal {
			return false, nil
		}
		return principalRetainsScopesInTx(ctx, tx, principal, scopes)
	})
}

func revokeMintedTokens(ctx context.Context, tx pgx.Tx, by revoker, minterID uuid.UUID, remaining authz.Role, now time.Time) error {
	if tx == nil || minterID == uuid.Nil || now.IsZero() {
		return ErrInvalidInput
	}
	rows, err := tx.Query(ctx, `SELECT id FROM api_tokens WHERE created_by_user_id=$1 AND revoked_at IS NULL ORDER BY id FOR UPDATE`, minterID)
	if err != nil {
		return fmt.Errorf("%w: read minted tokens: %w", ErrUnavailable, err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return fmt.Errorf("%w: read minted tokens: %w", ErrUnavailable, err)
	}
	if len(ids) == 0 {
		return nil
	}
	limited := false
	if remaining != "" && !authz.IsStructuralOwner(remaining) {
		restricted, scopeErr := auth.AccessRestricted(ctx, tx, auth.Actor{
			Principal: auth.Principal{
				UserID:      minterID,
				Assignments: []auth.Assignment{{ID: minterID, Role: remaining}},
			},
		}, []uuid.UUID{minterID})
		if scopeErr != nil {
			return fmt.Errorf("%w: read minter scope: %w", ErrUnavailable, scopeErr)
		}
		limited = restricted
	}
	return revokeTokensUnless(ctx, tx, by, ids, now, func(scopes []Scope) (bool, error) {
		return remaining != "" && !limited && roleRetainsScopes(remaining, scopes), nil
	})
}

func revokeTokensUnless(ctx context.Context, tx pgx.Tx, by revoker, ids []uuid.UUID, now time.Time, retain func([]Scope) (bool, error)) error {
	for _, id := range ids {
		scopes, err := tokenScopesForID(ctx, tx, id, false)
		if err != nil {
			return fmt.Errorf("%w: read minted token scopes: %w", ErrUnavailable, err)
		}
		keep, err := retain(scopes)
		if err != nil {
			return fmt.Errorf("%w: evaluate minted token scopes: %w", ErrUnavailable, err)
		}
		if keep {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=$2,revoked_by_user_id=NULLIF($3,'00000000-0000-0000-0000-000000000000'::uuid),revoked_by_scim_credential_id=NULLIF($4,'00000000-0000-0000-0000-000000000000'::uuid) WHERE id=$1 AND revoked_at IS NULL`, id, now, by.userID, by.scimCredentialID); err != nil {
			return fmt.Errorf("%w: revoke minted token: %w", ErrUnavailable, err)
		}
		actor := by.userID
		if by.tokenID != uuid.Nil {
			actor = uuid.Nil // The credential names its issuer.
		}
		if err := appendActorAudit(ctx, tx, "revoke", by.kind, actor, by.tokenID, by.scimCredentialID, id, scopes, now); err != nil {
			return fmt.Errorf("%w: audit minted token revocation: %w", ErrUnavailable, err)
		}
	}
	return nil
}

// principalRetainsScopesInTx evaluates whether the issuer's live assignments
// in tx still satisfy every scope on a token (including device-group limits),
// keeping agent, fleet-configuration and legacy read eligibility distinct.
func principalRetainsScopesInTx(ctx context.Context, tx pgx.Tx, principal auth.Principal, scopes []Scope) (bool, error) {
	if len(principal.Assignments) == 0 || len(scopes) == 0 {
		return false, nil
	}
	actor := auth.Actor{Principal: principal}
	if slices.Contains(scopes, AgentOperations) {
		caps := make([]authz.Capability, 0, len(scopes))
		for _, scope := range scopes {
			capability, ok := CapabilityForScope(scope)
			if !ok {
				return false, nil
			}
			caps = append(caps, capability)
		}
		presets := authz.AdministrativePresets()
		if slices.Contains(scopes, AgentEnrolmentProfiles) {
			presets = authz.StructuralOwnerPresets()
		}
		decision, err := auth.Decide(ctx, tx, actor, auth.Operation{
			Key:   "api-tokens.retain.agent",
			AnyOf: []auth.Requirement{{All: caps, Presets: presets}},
		})
		if err != nil {
			return false, err
		}
		return decision.Result == auth.Permit, nil
	}
	if hasReadScope(scopes) {
		for _, scope := range scopes {
			capability, ok := CapabilityForScope(scope)
			if !ok {
				return false, nil
			}
			decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("api-tokens.retain.read", capability))
			if err != nil {
				return false, err
			}
			if decision.Result != auth.Permit {
				return false, nil
			}
		}
		return true, nil
	}
	caps := make([]authz.Capability, 0, len(scopes))
	for _, scope := range scopes {
		capability, ok := CapabilityForScope(scope)
		if !ok {
			return false, nil
		}
		caps = append(caps, capability)
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("api-tokens.retain.fleet-config", caps...))
	if err != nil {
		return false, err
	}
	return decision.Result == auth.Permit, nil
}

// assignmentsRetainScopes evaluates whether the issuer's remaining assignments
// still satisfy every scope on a token, keeping agent, fleet-configuration and
// legacy read eligibility distinct.
func assignmentsRetainScopes(assignments []auth.Assignment, scopes []Scope) bool {
	if len(assignments) == 0 || len(scopes) == 0 {
		return false
	}
	if slices.Contains(scopes, AgentOperations) {
		needsStructuralOwner := slices.Contains(scopes, AgentEnrolmentProfiles)
		for _, assignment := range assignments {
			if assignment.ID == uuid.Nil || assignment.Limited || !authz.CanIssueAgentGrant(assignment.Role) {
				continue
			}
			if needsStructuralOwner && !authz.IsStructuralOwner(assignment.Role) {
				continue
			}
			allHeld := true
			for _, scope := range scopes {
				capability, ok := CapabilityForScope(scope)
				if !ok || !assignment.Capabilities.Has(capability) {
					allHeld = false
					break
				}
			}
			if allHeld {
				return true
			}
		}
		return false
	}
	if hasReadScope(scopes) {
		for _, scope := range scopes {
			capability, ok := CapabilityForScope(scope)
			if !ok {
				return false
			}
			covered := false
			for _, assignment := range assignments {
				if assignment.ID != uuid.Nil && !assignment.Limited && assignment.Capabilities.Has(capability) {
					covered = true
					break
				}
			}
			if !covered {
				return false
			}
		}
		return true
	}
	// Fleet configuration tokens require one complete fleet-wide assignment.
	for _, assignment := range assignments {
		if assignment.ID == uuid.Nil || assignment.Limited {
			continue
		}
		allHeld := true
		for _, scope := range scopes {
			capability, ok := CapabilityForScope(scope)
			if !ok || !assignment.Capabilities.Has(capability) {
				allHeld = false
				break
			}
		}
		if allHeld {
			return true
		}
	}
	return false
}

func roleRetainsScopes(role authz.Role, scopes []Scope) bool {
	// This is prospective policy input: SCIM callers may not have persisted
	// the new role yet. Never substitute the minter's current database role.
	if !authz.ValidRole(role) {
		return false
	}
	return assignmentsRetainScopes([]auth.Assignment{{
		ID:           uuid.Max,
		Role:         role,
		Capabilities: authz.Preset(role),
	}}, scopes)
}

// tokenUseFailure preserves concurrent-write aborts across the authority seam.
func tokenUseFailure(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "40001", "40P01", "55P03":
			return ErrBusy
		}
	}
	return ErrUnavailable
}

type fixedWindowLimiter struct {
	mu       sync.Mutex
	rate     RateLimit
	started  time.Time
	requests int
	// inflight counts admitted lookups whose outcome is not yet settled. They
	// hold capacity so a concurrent burst cannot all pass the check.
	inflight int
}

func (limiter *fixedWindowLimiter) consume(now time.Time) error {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.started.IsZero() || !limiter.started.Add(limiter.rate.Window).After(now) {
		limiter.started = now
		limiter.requests = 1
		return nil
	}
	if limiter.requests >= limiter.rate.Requests {
		return &RateLimitedError{RetryAfter: windowRetryAfter(limiter.started, limiter.rate.Window, now)}
	}
	limiter.requests++
	return nil
}

// reserve atomically holds one unit of capacity for an admitted lookup, counting
// charged requests in a live window and every unsettled reservation. It reports
// a full window without holding anything. The holder must call release.
func (limiter *fixedWindowLimiter) reserve(now time.Time) (retryAfter int, full bool) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	used := limiter.inflight
	live := !limiter.started.IsZero() && limiter.started.Add(limiter.rate.Window).After(now)
	if live {
		used += limiter.requests
	}
	if used >= limiter.rate.Requests {
		if !live {
			return 1, true
		}
		return windowRetryAfter(limiter.started, limiter.rate.Window, now), true
	}
	limiter.inflight++
	return 0, false
}

func (limiter *fixedWindowLimiter) release() {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	limiter.inflight = max(limiter.inflight-1, 0)
}

func windowRetryAfter(started time.Time, window time.Duration, now time.Time) int {
	retry := int(started.Add(window).Sub(now).Seconds()) + 1
	if retry < 1 {
		return 1
	}
	return retry
}

const (
	// recentlyResolvedCapacity bounds the admission set to a few kilobytes and
	// is far above the automation tokens one instance uses at once.
	recentlyResolvedCapacity = 256
	// recentlyResolvedAge spans several boundary windows, so a polling pipeline
	// stays admitted through a sustained flood while an idle token falls back to
	// ordinary admission.
	recentlyResolvedAge = 5 * time.Minute
	// sourceBucketCapacity bounds per-source state against address rotation.
	sourceBucketCapacity = 1024
	// sourceBoundaryDivisor sets one source's share of the unresolved window, so
	// a single source cannot spend the whole shared window by itself.
	sourceBoundaryDivisor = 5
	// sourceIPv6PrefixBits groups IPv6 by the /64 one subscriber normally holds,
	// so rotating within it does not mint new buckets.
	sourceIPv6PrefixBits = 64
)

// recentlyResolved remembers digests that recently resolved to an authorised
// use. Membership only skips the unresolved-window refusal: every use still
// runs the full durable authorisation.
type recentlyResolved struct {
	mu sync.Mutex
	at map[[sha256.Size]byte]time.Time
}

func (set *recentlyResolved) contains(presentationDigest [sha256.Size]byte, now time.Time) bool {
	set.mu.Lock()
	defer set.mu.Unlock()
	resolved, ok := set.at[presentationDigest]
	if !ok {
		return false
	}
	if !resolved.Add(recentlyResolvedAge).After(now) {
		delete(set.at, presentationDigest)
		return false
	}
	return true
}

func (set *recentlyResolved) record(presentationDigest [sha256.Size]byte, now time.Time) {
	set.mu.Lock()
	defer set.mu.Unlock()
	if set.at == nil {
		set.at = make(map[[sha256.Size]byte]time.Time)
	}
	for key, resolved := range set.at {
		if !resolved.Add(recentlyResolvedAge).After(now) {
			delete(set.at, key)
		}
	}
	if _, present := set.at[presentationDigest]; !present && len(set.at) >= recentlyResolvedCapacity {
		var oldestKey [sha256.Size]byte
		var oldest time.Time
		for key, resolved := range set.at {
			if oldest.IsZero() || resolved.Before(oldest) {
				oldestKey, oldest = key, resolved
			}
		}
		delete(set.at, oldestKey)
	}
	set.at[presentationDigest] = now
}

func (set *recentlyResolved) forget(presentationDigest [sha256.Size]byte) {
	set.mu.Lock()
	defer set.mu.Unlock()
	delete(set.at, presentationDigest)
}

type sourceWindow struct {
	started  time.Time
	requests int
}

// sourceLimiter bounds one admission class by trusted source.
type sourceLimiter struct {
	mu      sync.Mutex
	buckets map[netip.Prefix]sourceWindow
	// inflight holds unsettled reservations per source; an entry exists only
	// while it is positive, so it is bounded by concurrent requests.
	inflight map[netip.Prefix]int
}

// reserve atomically holds one unit for a source, counting charged requests in
// its live window and its unsettled reservations. The holder must call release.
func (limiter *sourceLimiter) reserve(source netip.Prefix, rate RateLimit, now time.Time) (retryAfter int, full bool) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	used := limiter.inflight[source]
	window, present := limiter.buckets[source]
	live := present && window.started.Add(rate.Window).After(now)
	if live {
		used += window.requests
	}
	if used >= rate.Requests {
		if !live {
			return 1, true
		}
		return windowRetryAfter(window.started, rate.Window, now), true
	}
	if limiter.inflight == nil {
		limiter.inflight = make(map[netip.Prefix]int)
	}
	limiter.inflight[source]++
	return 0, false
}

func (limiter *sourceLimiter) release(source netip.Prefix) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.inflight[source] <= 1 {
		delete(limiter.inflight, source)
		return
	}
	limiter.inflight[source]--
}

func (limiter *sourceLimiter) consume(source netip.Prefix, rate RateLimit, now time.Time) error {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.buckets == nil {
		limiter.buckets = make(map[netip.Prefix]sourceWindow)
	}
	window, present := limiter.buckets[source]
	if !present || !window.started.Add(rate.Window).After(now) {
		if !present && len(limiter.buckets) >= sourceBucketCapacity {
			limiter.evict(rate, now)
		}
		limiter.buckets[source] = sourceWindow{started: now, requests: 1}
		return nil
	}
	if window.requests >= rate.Requests {
		return &RateLimitedError{RetryAfter: windowRetryAfter(window.started, rate.Window, now)}
	}
	window.requests++
	limiter.buckets[source] = window
	return nil
}

// evict drops finished windows and, when every window is live, the oldest one.
// The shared boundary still bounds a caller rotating through more sources.
func (limiter *sourceLimiter) evict(rate RateLimit, now time.Time) {
	var oldestKey netip.Prefix
	var oldest time.Time
	for key, window := range limiter.buckets {
		if !window.started.Add(rate.Window).After(now) {
			delete(limiter.buckets, key)
			continue
		}
		if oldest.IsZero() || window.started.Before(oldest) {
			oldestKey, oldest = key, window.started
		}
	}
	if len(limiter.buckets) >= sourceBucketCapacity {
		delete(limiter.buckets, oldestKey)
	}
}

type trustedSourceKey struct{}

// WithTrustedSource names the client address a transport boundary has verified.
// Never pass a value taken from a forwarding header: the server has no trusted
// proxy contract. Without a source only the shared window applies.
func WithTrustedSource(ctx context.Context, address netip.Addr) context.Context {
	address = address.Unmap()
	if !address.IsValid() {
		return ctx
	}
	bits := address.BitLen()
	if address.Is6() {
		bits = sourceIPv6PrefixBits
	}
	source, err := address.WithZone("").Prefix(bits)
	if err != nil {
		return ctx
	}
	return context.WithValue(ctx, trustedSourceKey{}, source)
}

// presentationAdmission carries one presentation from admit to settle.
type presentationAdmission struct {
	digest  [sha256.Size]byte
	source  netip.Prefix
	sourced bool
	// reserved marks capacity held in the shared (and source) window until settle.
	reserved bool
}

func (service *Service) sourceRate() RateLimit {
	rate := service.boundary.rate
	rate.Requests = max(rate.Requests/sourceBoundaryDivisor, 1)
	return rate
}

// chargeUnresolved spends the source bucket first, so a source past its share
// stops draining the window every other client depends on.
func (service *Service) chargeUnresolved(admission presentationAdmission, now time.Time) error {
	if admission.sourced {
		if err := service.sources.consume(admission.source, service.sourceRate(), now); err != nil {
			return err
		}
	}
	return service.boundary.consume(now)
}

// admit decides whether a presentation may reach the durable lookup. A
// presentation that can still resolve holds a reservation, taken atomically
// against charged requests and every other unsettled lookup, so a concurrent
// burst cannot queue more database work than the window allows; settle releases
// it and charges a refusal. Malformed presentations use separate windows, so
// rejecting them cannot take lookup capacity from a valid presentation.
func (service *Service) admit(ctx context.Context, presentation string, now time.Time) (presentationAdmission, error) {
	var admission presentationAdmission
	admission.source, admission.sourced = ctx.Value(trustedSourceKey{}).(netip.Prefix)
	raw, ok := decodePresentation(presentation)
	if !ok {
		// Charge the source before the shared malformed window, as for lookup refusals.
		if admission.sourced {
			if err := service.malformedSources.consume(admission.source, service.sourceRate(), now); err != nil {
				return presentationAdmission{}, err
			}
		}
		if err := service.malformedBoundary.consume(now); err != nil {
			return presentationAdmission{}, err
		}
		return presentationAdmission{}, ErrUnauthorized
	}
	admission.digest = digest(raw)
	if service.recent.contains(admission.digest, now) {
		return admission, nil
	}
	if admission.sourced {
		if retry, full := service.sources.reserve(admission.source, service.sourceRate(), now); full {
			return presentationAdmission{}, &RateLimitedError{RetryAfter: retry}
		}
	}
	if retry, full := service.boundary.reserve(now); full {
		if admission.sourced {
			service.sources.release(admission.source)
		}
		return presentationAdmission{}, &RateLimitedError{RetryAfter: retry}
	}
	admission.reserved = true
	return admission, nil
}

// settle records the durable outcome. An authorised use spends no window; a
// refusal is charged and leaves the recent set; an infrastructure failure or
// per-token limit says nothing about the presentation, so it changes nothing.
func (service *Service) settle(admission presentationAdmission, err error, now time.Time) {
	if admission.reserved {
		service.boundary.release()
		if admission.sourced {
			service.sources.release(admission.source)
		}
	}
	switch {
	case err == nil:
		service.recent.record(admission.digest, now)
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrForbidden):
		service.recent.forget(admission.digest)
		_ = service.chargeUnresolved(admission, now) // The caller already holds its refusal.
	}
}

func (service *Service) consumeRate(ctx context.Context, tx pgx.Tx, tokenID uuid.UUID) error {
	var started *time.Time
	var requests int
	if err := tx.QueryRow(ctx, `SELECT rate_window_started_at,rate_window_requests FROM api_tokens WHERE id=$1 FOR UPDATE`, tokenID).Scan(&started, &requests); err != nil {
		return tokenUseFailure(err)
	}
	now, err := databaseNow(ctx, tx)
	if err != nil {
		return tokenUseFailure(err)
	}
	if started == nil || !started.Add(service.rate.Window).After(now) {
		if _, err := tx.Exec(ctx, `UPDATE api_tokens SET rate_window_started_at=$2,rate_window_requests=1 WHERE id=$1`, tokenID, now); err != nil {
			return tokenUseFailure(err)
		}
		return nil
	}
	if requests >= service.rate.Requests {
		retry := int(started.Add(service.rate.Window).Sub(now).Seconds()) + 1
		if retry < 1 {
			retry = 1
		}
		return &RateLimitedError{RetryAfter: retry}
	}
	if _, err := tx.Exec(ctx, `UPDATE api_tokens SET rate_window_requests=rate_window_requests+1 WHERE id=$1`, tokenID); err != nil {
		return tokenUseFailure(err)
	}
	return nil
}

func requireAgentGrantIssuer(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) error {
	userID, sessionID, err := sessionIDs(session)
	if err != nil {
		return ErrForbidden
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, auth.LockUpdate)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.Operation{
		Key:   "api-tokens.issue-agent",
		AnyOf: []auth.Requirement{{Presets: authz.AdministrativePresets()}},
	})
	if err != nil {
		return ErrUnavailable
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}

func withGlobalTokenOperation(ctx context.Context, key string, capabilities ...authz.Capability) context.Context {
	if _, _, hasOp := auth.OperationFromContext(ctx); hasOp {
		return ctx
	}
	return auth.WithOperation(ctx, auth.OperationFor(key, capabilities...))
}

// authorizeMutation admits a browser session or an admitted agent credential to
// one token change. The caller has already locked the token it changes.
func authorizeMutation(ctx context.Context, tx pgx.Tx, session auth.Session, agentGrant bool, proof auth.Proof) (issuer, error) {
	userID, _, err := auth.OperationIdentity(session)
	if err != nil {
		if session.AgentGrant != nil {
			return issuer{}, ErrForbidden
		}
		return issuer{}, ErrUnauthorized
	}
	now, err := databaseNow(ctx, tx)
	if err != nil {
		return issuer{}, ErrUnavailable
	}
	manageCtx := withGlobalTokenOperation(ctx, "apitoken.manage", authz.AccessMutate)
	if err := auth.RequireActorCapability(manageCtx, tx, session, now, authz.AccessMutate, proof); errors.Is(err, auth.ErrSessionUnavailable) {
		return issuer{}, ErrForbidden
	} else if err != nil {
		// A deadlock or a lost connection says nothing about the caller's rights.
		return issuer{}, ErrUnavailable
	}
	by := issuer{user: userID, now: now, notAfter: now.Add(MaximumLifetime)}
	if session.AgentGrant != nil {
		// The credential proved a live fleet-wide Owner or Admin above. What
		// it issues never outlives it.
		by.token = session.AgentGrant.TokenID
		expiresAt, err := auth.AgentCredentialExpiry(ctx, tx, *session.AgentGrant)
		if err != nil {
			return issuer{}, ErrUnavailable
		}
		if expiresAt.Before(by.notAfter) {
			by.notAfter = expiresAt
		}
		return by, nil
	}
	if agentGrant {
		return by, requireAgentGrantIssuer(manageCtx, tx, session, now)
	}
	return by, nil
}

// authorizeScopeCapabilities stops a token from carrying bearer authority its
// minter's session lacks. Every scope, apply included, must pass the live
// fleet-wide capability check the browser path uses, and a scope with no mapped
// capability is refused, so a scope added later fails closed until it is mapped.
// Use-time checks re-verify apply authority.
func authorizeScopeCapabilities(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, scopes []Scope) error {
	for _, scope := range scopes {
		capability, ok := CapabilityForScope(scope)
		if !ok {
			return ErrInvalidInput
		}
		if scope == AgentOperations {
			// Mint already required fresh fleet-wide AccessMutate and an active
			// Owner or Admin issuer.
			continue
		}
		scopeCtx := withGlobalTokenOperation(ctx, "apitoken.mint.scope", capability)
		if err := auth.RequireActorCapability(scopeCtx, tx, session, now, capability, auth.StepUp); err != nil {
			return ErrForbidden
		}
	}
	return nil
}

// authorizeTokenList admits a fleet-wide browser session, or an agent
// credential in the place of its issuer: both see every token, since both can
// revoke one.
func authorizeTokenList(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	now, err := databaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if session.AgentGrant != nil {
		listCtx := withGlobalTokenOperation(ctx, "apitoken.list", authz.AccessRead, authz.AccessMutate)
		err = auth.RequireAgentGrant(listCtx, tx, session, authz.AccessRead, false, authz.AccessMutate)
	} else {
		var userID, sessionID uuid.UUID
		if userID, sessionID, err = sessionIDs(session); err != nil {
			return ErrUnauthorized
		}
		listCtx := withGlobalTokenOperation(ctx, "apitoken.list", authz.AccessMutate)
		err = auth.RequireSessionCapabilityRead(listCtx, tx, userID, sessionID, now, authz.AccessMutate)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func sessionIDs(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	if session.Scope != authz.GeneralSession {
		return uuid.Nil, uuid.Nil, ErrInvalidInput
	}
	userID, userErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	if userErr != nil || sessionErr != nil {
		return uuid.Nil, uuid.Nil, ErrInvalidInput
	}
	return userID, sessionID, nil
}

func databaseNow(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, err
	}
	return now.UTC(), nil
}

func tokenScopes(ctx context.Context, tx pgx.Tx, tokenID string) ([]Scope, error) {
	id, err := canonicalid.Read(tokenID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	return tokenScopesForID(ctx, tx, id, false)
}

func tokenScopesForID(ctx context.Context, tx pgx.Tx, tokenID uuid.UUID, lock bool) ([]Scope, error) {
	if lock {
		var lockedID uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM api_tokens WHERE id=$1 FOR UPDATE`, tokenID).Scan(&lockedID); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(ctx, `SELECT scope FROM api_token_scopes WHERE token_id=$1 ORDER BY scope`, tokenID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var scopes []Scope
	for rows.Next() {
		var scope Scope
		if err := rows.Scan(&scope); err != nil {
			return nil, err
		}
		scopes = append(scopes, scope)
	}
	if err := rows.Err(); err != nil || len(scopes) == 0 {
		return nil, fmt.Errorf("read token scopes: %w", err)
	}
	return scopes, nil
}

func appendAudit(ctx context.Context, tx pgx.Tx, operation, actorKind string, actorUserID, actorTokenID, subjectTokenID uuid.UUID, scopes []Scope, now time.Time) error {
	return appendActorAudit(ctx, tx, operation, actorKind, actorUserID, actorTokenID, uuid.Nil, subjectTokenID, scopes, now)
}

func appendActorAudit(ctx context.Context, tx pgx.Tx, operation, actorKind string, actorUserID, actorTokenID, actorSCIMCredentialID, subjectTokenID uuid.UUID, scopes []Scope, now time.Time) error {
	values := make([]string, len(scopes))
	for index, scope := range scopes {
		values[index] = string(scope)
	}
	_, err := tx.Exec(ctx, `INSERT INTO api_token_audit_events (id,operation,actor_kind,actor_user_id,actor_token_id,actor_scim_credential_id,subject_token_id,scopes,occurred_at) VALUES ($1,$2,$3,NULLIF($4,'00000000-0000-0000-0000-000000000000'::uuid),NULLIF($5,'00000000-0000-0000-0000-000000000000'::uuid),NULLIF($6,'00000000-0000-0000-0000-000000000000'::uuid),$7,$8,$9)`, uuid.New(), operation, actorKind, actorUserID, actorTokenID, actorSCIMCredentialID, subjectTokenID, values, now)
	return err
}

func validMintInput(input MintInput, now time.Time) error {
	if !validMintShape(input) || now.IsZero() || !input.ExpiresAt.UTC().After(now.UTC()) {
		return ErrInvalidInput
	}
	if input.ExpiresAt.UTC().After(now.UTC().Add(MaximumLifetime)) {
		return ErrLifetimeExceeded
	}
	return nil
}

func hasReadScope(scopes []Scope) bool { return slices.ContainsFunc(scopes, IsReadScope) }

func validMintShape(input MintInput) bool {
	// The Owner grant can carry optional permissions, never a scoped-token permission.
	if slices.Contains(input.Scopes, AgentOperations) && slices.ContainsFunc(input.Scopes, func(scope Scope) bool {
		return scope != AgentOperations && !isAgentAddon(scope)
	}) {
		return false
	}
	if slices.ContainsFunc(input.Scopes, isAgentAddon) && !slices.Contains(input.Scopes, AgentOperations) {
		return false
	}
	// A read set is all read scopes: a mixed read/legacy set is refused.
	if hasReadScope(input.Scopes) && slices.ContainsFunc(input.Scopes, func(scope Scope) bool { return !IsReadScope(scope) }) {
		return false
	}
	hasPreauth := slices.Contains(input.Scopes, AgentEnrolmentPreauthorizations)
	if hasPreauth != (input.PreauthorizationGrant != nil) {
		return false
	}
	if hasPreauth && !validPreauthorizationGrant(input.PreauthorizationGrant) {
		return false
	}
	maxScopes := 3
	if slices.Contains(input.Scopes, AgentOperations) {
		maxScopes = 4
	}
	return validName(input.Name) && !input.ExpiresAt.IsZero() && len(input.Scopes) > 0 && len(input.Scopes) <= maxScopes && len(canonicalScopes(input.Scopes)) == len(input.Scopes)
}

func validPreauthorizationGrant(grant *PreauthorizationGrant) bool {
	if grant == nil {
		return false
	}
	if !canonicalid.Valid(grant.TargetGroupID) {
		return false
	}
	if grant.EndpointUpdateVariant != "test" && grant.EndpointUpdateVariant != "production" {
		return false
	}
	if !validPreauthorizationPlacement(grant.Placement) {
		return false
	}
	return grant.MaximumLifetimeSeconds >= PreauthorizationGrantMinimumLifetimeSeconds &&
		grant.MaximumLifetimeSeconds <= PreauthorizationGrantMaximumLifetimeSeconds
}

func validPreauthorizationPlacement(placement *string) bool {
	if placement == nil {
		return true
	}
	if !utf8.ValidString(*placement) || len(*placement) < 1 || len(*placement) > 256 {
		return false
	}
	for _, ch := range *placement {
		if ch <= 0x1f || ch >= 0x7f && ch <= 0x9f {
			return false
		}
	}
	return true
}

func validName(name string) bool {
	trimmed := strings.TrimSpace(name)
	return trimmed != "" && utf8.ValidString(name) && len(trimmed) <= 128 && !strings.ContainsAny(name, "\r\n\t")
}

func canonicalScopes(input []Scope) []Scope {
	scopes := append([]Scope(nil), input...)
	slices.Sort(scopes)
	for _, scope := range scopes {
		if !validScope(scope) {
			return nil
		}
	}
	for index := 1; index < len(scopes); index++ {
		if scopes[index] == scopes[index-1] {
			return nil
		}
	}
	return scopes
}

// knownScopes is the closed set of mintable scopes; validScope and the
// scope-to-capability mapping test both read it.
var knownScopes = []Scope{FleetConfigExport, FleetConfigPlan, FleetConfigApply, AgentOperations, AgentEnrolmentProfiles, AgentDeviceSecrets, AgentEnrolmentPreauthorizations, FleetRead, VulnerabilitiesRead, PolicyRead}

func validScope(scope Scope) bool {
	return slices.Contains(knownScopes, scope)
}

func CapabilityForScope(scope Scope) (authz.Capability, bool) {
	switch scope {
	case AgentOperations:
		return authz.AccessMutate, true
	case AgentEnrolmentProfiles:
		return authz.IdentityManage, true
	case AgentDeviceSecrets:
		return authz.DeviceSecretsReveal, true
	case AgentEnrolmentPreauthorizations:
		return authz.ApproveDeviceEnrollment, true
	case FleetConfigExport:
		return authz.FleetConfigExport, true
	case FleetConfigPlan:
		return authz.FleetConfigPlan, true
	case FleetConfigApply:
		return authz.FleetConfigApply, true
	default:
		return authz.CapabilityForReadScope(string(scope))
	}
}

func decodePresentation(value string) ([]byte, bool) {
	if !strings.HasPrefix(value, bearerPrefix) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, bearerPrefix))
	return raw, err == nil && len(raw) == 32 && bearerPrefix+base64.RawURLEncoding.EncodeToString(raw) == value
}

func digest(raw []byte) [sha256.Size]byte {
	return sha256.Sum256(append([]byte("brewmdm.api-token.v1\x00"), raw...))
}

// AdmitAgent authenticates a named operation selected by the router. Service
// transactions revalidate the resulting grant before reading or writing.
func (service *Service) AdmitAgent(ctx context.Context, presentation, operation string) (Actor, error) {
	if service == nil || service.pool == nil {
		return Actor{}, ErrUnavailable
	}
	if operation == "" {
		return Actor{}, ErrForbidden
	}
	admitted, err := service.admit(ctx, presentation, time.Now().UTC())
	if err != nil {
		return Actor{}, err
	}
	actor, err := service.authorizeCommitted(ctx, presentation, AgentOperations, operation)
	service.settle(admitted, err, time.Now().UTC())
	return actor, err
}

// AdmitGrantedAgent is AdmitAgent for an operation that also needs an explicit
// capability on the credential. A credential without it, or whose minter no
// longer holds the proof that capability was minted under, gets ErrForbidden
// before any rate is spent or use recorded.
func (service *Service) AdmitGrantedAgent(ctx context.Context, presentation, operation string, grant Scope) (Actor, error) {
	if service == nil || service.pool == nil {
		return Actor{}, ErrUnavailable
	}
	if operation == "" || !isAgentAddon(grant) {
		return Actor{}, ErrForbidden
	}
	admitted, err := service.admit(ctx, presentation, time.Now().UTC())
	if err != nil {
		return Actor{}, err
	}
	actor, err := service.authorizeCommitted(ctx, presentation, AgentOperations, operation, grant)
	service.settle(admitted, err, time.Now().UTC())
	return actor, err
}

// AdmitRead admits a bearer on one named read route. The token must carry the
// route's exact read scope; a live Owner agent credential is also accepted, as
// on every other agent operation, and the returned Actor.Scope says which. A
// token with another scope, or whose minter no longer holds the mapped
// capability, gets ErrForbidden before any rate budget is spent. A service
// without read scopes enabled never admits a read scope.
func (service *Service) AdmitRead(ctx context.Context, presentation string, scope Scope, operation string) (Actor, error) {
	if operation == "" {
		return Actor{}, ErrForbidden
	}
	return service.admitRead(ctx, presentation, scope, operation)
}

func (service *Service) admitRead(ctx context.Context, presentation string, scope Scope, operation string) (Actor, error) {
	if service == nil || service.pool == nil {
		return Actor{}, ErrUnavailable
	}
	if !IsReadScope(scope) || !service.readScopes {
		return Actor{}, ErrForbidden
	}
	admitted, err := service.admit(ctx, presentation, time.Now().UTC())
	if err != nil {
		return Actor{}, err
	}
	actor, err := service.authorizeCommitted(ctx, presentation, scope, operation)
	service.settle(admitted, err, time.Now().UTC())
	return actor, err
}

// AdmitFleetRead accepts the original scoped token or an Owner-issued agent
// grant for the two read-only fleet configuration operations.
func (service *Service) AdmitFleetRead(ctx context.Context, presentation string, scope Scope) (Actor, error) {
	if service == nil || service.pool == nil {
		return Actor{}, ErrUnavailable
	}
	var operation string
	switch scope {
	case FleetConfigPlan:
		operation = "POST /api/v1/fleet-config/plan"
	case FleetConfigExport:
		operation = "POST /api/v1/fleet-config/export"
	default:
		return Actor{}, ErrForbidden
	}
	admitted, err := service.admit(ctx, presentation, time.Now().UTC())
	if err != nil {
		return Actor{}, err
	}
	actor, err := service.authorizeCommitted(ctx, presentation, scope, operation)
	service.settle(admitted, err, time.Now().UTC())
	return actor, err
}
