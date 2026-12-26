package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Deployment change of the startup binding (#1666). `brewmdmd oidc-config
// preflight` runs with the candidate environment while the old process still
// serves: it validates custody and discovery, rejects a subject collision and
// stages one non-secret candidate row. `brewmdmd oidc-config apply` runs while
// the serving process is stopped: it makes no provider request, checks the
// staged row against the same inputs, the expected active binding and the
// database clock, rechecks the collision under the authority locks and
// switches. A failed check leaves the active binding intact; repeating an
// apply that already committed has no further effect. Both refuse a schema from
// before the startup binding and leave it alone: the previous release may still
// be serving, and it cannot restart on a newer schema. Start with an
// intermediate release that can migrate the schema and still serve sign-in.

var (
	ErrBindingCandidateMissing  = errors.New("no OIDC binding candidate is staged")
	ErrBindingCandidateMismatch = errors.New("the staged OIDC binding candidate does not match these inputs")
	ErrBindingCandidateExpired  = errors.New("the staged OIDC binding candidate has expired")
	ErrBindingExpectedMismatch  = errors.New("the active OIDC binding changed after preflight")
	ErrBindingSubjectCollision  = errors.New("the emergency subject already belongs to an ordinary identity")
	// ErrBindingSchemaNotPrepared refuses a database whose schema predates the
	// startup binding. Use an intermediate release that still serves sign-in.
	ErrBindingSchemaNotPrepared = errors.New("the database schema predates the OIDC startup binding")
)

// BindingChange describes a staged or applied change without any secret,
// subject or claim content.
type BindingChange struct {
	Change         audit.OIDCBindingChange
	ConnectionID   uuid.UUID
	Revision       int64
	Generation     int64
	AlreadyApplied bool
}

// RequireStartupBindingSchema refuses a database that does not yet hold the
// startup binding. The whole step is one migration transaction, so one of its
// tables stands for all of it. It only reads the catalogue.
func RequireStartupBindingSchema(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return ErrStartupBindingInvalid
	}
	var prepared bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('public.oidc_binding_candidates') IS NOT NULL`).Scan(&prepared); err != nil {
		return ErrStartupBindingUnavailable
	}
	if !prepared {
		return ErrBindingSchemaNotPrepared
	}
	return nil
}

// PreflightStartupBinding validates the candidate inputs and stages them.
func PreflightStartupBinding(ctx context.Context, pool *pgxpool.Pool, trust StartupTrust, discoveryClient *http.Client) (BindingChange, error) {
	if pool == nil || !trust.valid() || discoveryClient == nil {
		return BindingChange{}, ErrStartupBindingInvalid
	}
	if err := attestStartupCustody(ctx, trust); err != nil {
		return BindingChange{}, err
	}
	metadata, err := NewDiscoveryAcquirer(discoveryClient).Acquire(ctx, trust.Binding, trust.ClientSecret, false)
	if err != nil {
		return BindingChange{}, ErrStartupBindingUnavailable
	}
	digest, err := startupTrustDigest(trust, metadata)
	if err != nil {
		return BindingChange{}, err
	}
	var planned BindingChange
	err = storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return ErrStartupBindingUnavailable
		}
		active, err := readActiveBinding(ctx, tx, false)
		if err != nil {
			return err
		}
		// Preflight may stage on the previous schema while it still serves.
		// A row without this column means SQL NULL here only. Apply brings the
		// schema forward before reading or writing the selector directly.
		selector, err := scanEmergencySelector(tx.QueryRow(ctx, `
SELECT s.connection_id, s.subject, s.claim_name, to_jsonb(s)->>'claim_value', s.generation, s.protected_user_id, s.protected_identity_id
FROM oidc_emergency_selectors s WHERE s.singleton`))
		if err != nil {
			return err
		}
		if err := requireBindingChangeRecovery(trust, active, selector); err != nil {
			return err
		}
		if err := rejectSubjectCollision(ctx, tx, trust, active, selector); err != nil {
			return err
		}
		planned = classifyBindingChange(trust, active, selector)
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrStartupBindingUnavailable
		}
		var expectedID *uuid.UUID
		var expectedRevision *int64
		var expectedDigest []byte
		if active != nil {
			expectedID, expectedRevision, expectedDigest = &active.id, &active.connection.ConfigRevision, active.trustDigest
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oidc_binding_candidates`); err != nil {
			return ErrStartupBindingUnavailable
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO oidc_binding_candidates (
    expected_connection_id, expected_config_revision, expected_trust_digest, candidate_trust_digest,
    issuer, client_id, redirect_uri, client_secret_reference, client_secret_version_locator,
    discovery_document_uri, discovery_document_digest, authorization_endpoint, token_endpoint, jwks_uri,
    emergency_subject, emergency_claim_name, staged_at, expires_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)`,
			expectedID, expectedRevision, expectedDigest, digest[:],
			trust.Binding.Issuer, trust.Binding.ClientID, trust.Binding.RedirectURI, trust.ClientSecret.Reference, trust.ClientSecret.VersionLocator,
			metadata.DiscoveryDocumentURI, metadata.DiscoveryDocumentDigest[:], metadata.AuthorizationEndpoint, metadata.TokenEndpoint, metadata.JWKSURI,
			trust.EmergencySubject, trust.EmergencyClaim, now, now.Add(DefaultLimits().AuthorizationAttemptLifetime)); err != nil {
			return ErrStartupBindingUnavailable
		}
		return nil
	})
	if err != nil {
		return BindingChange{}, bindingError(err)
	}
	return planned, nil
}

// ApplyStartupBinding switches the binding to the staged candidate.
func ApplyStartupBinding(ctx context.Context, pool *pgxpool.Pool, trust StartupTrust, auditor audit.Appender) (BindingChange, error) {
	if pool == nil || !trust.valid() || auditor == nil {
		return BindingChange{}, ErrStartupBindingInvalid
	}
	var result BindingChange
	err := storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		result = BindingChange{}
		var hasRosterLease bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('public.group_protected_target_lease') IS NOT NULL`).Scan(&hasRosterLease); err != nil {
			return ErrStartupBindingUnavailable
		}
		if hasRosterLease {
			if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
				return ErrStartupBindingUnavailable
			}
		}
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return ErrStartupBindingUnavailable
		}
		candidate, err := lockBindingCandidate(ctx, tx)
		if errors.Is(err, ErrBindingCandidateMissing) {
			// A retry of an apply that already committed (and consumed its
			// candidate) succeeds without any further effect.
			active, readErr := readActiveBinding(ctx, tx, false)
			if readErr != nil {
				return readErr
			}
			selector, readErr := readEmergencySelector(ctx, tx, false)
			if readErr != nil {
				return readErr
			}
			if active != nil && trust.boundTo(active, selector) {
				result = BindingChange{Change: audit.OIDCBindingTrust, ConnectionID: active.id, Revision: active.connection.ConfigRevision, Generation: selector.generation, AlreadyApplied: true}
				return nil
			}
			return err
		}
		if err != nil {
			return err
		}
		// The staged digest is the candidate's only custody of the optional
		// claim value. Apply must present the same value and presence again.
		digest, err := startupTrustDigest(trust, candidate.metadata)
		if err != nil || subtle.ConstantTimeCompare(digest[:], candidate.digest[:]) != 1 || !candidate.matches(trust) {
			return ErrBindingCandidateMismatch
		}
		locator, err := readActiveBinding(ctx, tx, false)
		if err != nil {
			return err
		}
		locatorSelector, err := readEmergencySelector(ctx, tx, false)
		if err != nil {
			return err
		}
		if locator != nil && equalOptionalDigest(locator.trustDigest, candidate.digest[:]) && trust.boundTo(locator, locatorSelector) {
			// Already committed: consume the candidate and change nothing else.
			if _, err := tx.Exec(ctx, `DELETE FROM oidc_binding_candidates`); err != nil {
				return ErrStartupBindingUnavailable
			}
			result = BindingChange{Change: classifyBindingChange(trust, locator, locatorSelector).Change, ConnectionID: locator.id,
				Revision: locator.connection.ConfigRevision, Generation: locatorSelector.generation, AlreadyApplied: true}
			return nil
		}
		if !candidate.expects(locator) {
			return ErrBindingExpectedMismatch
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrStartupBindingUnavailable
		}
		if !now.Before(candidate.expiresAt) {
			return ErrBindingCandidateExpired
		}
		planned := classifyBindingChange(trust, locator, locatorSelector)
		// Lock order: roster lease, owner invariant, affected minted tokens, connection,
		// selector, then identities and users.
		if err := lockAffectedMinterTokens(ctx, tx, planned.Change, locator, locatorSelector); err != nil {
			return err
		}
		active, err := readActiveBinding(ctx, tx, true)
		if err != nil {
			return err
		}
		if !sameBindingRow(active, locator) {
			return ErrBindingExpectedMismatch
		}
		selector, err := readEmergencySelector(ctx, tx, true)
		if err != nil {
			return err
		}
		if !sameSelectorRow(selector, locatorSelector) {
			return ErrBindingExpectedMismatch
		}
		if err := requireBindingChangeRecovery(trust, active, selector); err != nil {
			return err
		}
		// JIT or provisioning may have claimed the subject since preflight.
		if err := rejectSubjectCollision(ctx, tx, trust, active, selector); err != nil {
			return err
		}
		result, err = switchBinding(ctx, tx, trust, candidate.metadata, digest, planned.Change, active, selector, now)
		if err != nil {
			return err
		}
		if active == nil || active.id != result.ConnectionID {
			if err := closeFirstOwnerInstall(ctx, tx); err != nil {
				return err
			}
		}
		entry, err := audit.NewOIDCBindingReplaced(result.ConnectionID.String(), result.Revision, result.Generation, result.Change)
		if err != nil {
			return ErrStartupBindingUnavailable
		}
		if err := auditor.Append(ctx, tx, entry); err != nil {
			return ErrStartupBindingUnavailable
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oidc_binding_candidates`); err != nil {
			return ErrStartupBindingUnavailable
		}
		return nil
	})
	if err != nil {
		return BindingChange{}, bindingError(err)
	}
	return result, nil
}

func bindingError(err error) error {
	for _, known := range []error{ErrBindingCandidateMissing, ErrBindingCandidateMismatch, ErrBindingCandidateExpired, ErrBindingExpectedMismatch,
		ErrBindingSubjectCollision, ErrStartupBindingInvalid, ErrStartupBindingMismatch, ErrStartupBindingRequiresApply} {
		if errors.Is(err, known) {
			return known
		}
	}
	return ErrStartupBindingUnavailable
}

type bindingCandidate struct {
	expectedID       *uuid.UUID
	expectedRevision *int64
	expectedDigest   []byte
	digest           [sha256.Size]byte
	metadata         Connection
	subject, claim   string
	expiresAt        time.Time
}

func lockBindingCandidate(ctx context.Context, tx pgx.Tx) (bindingCandidate, error) {
	var candidate bindingCandidate
	var digest, discoveryDigest []byte
	err := tx.QueryRow(ctx, `
SELECT expected_connection_id, expected_config_revision, expected_trust_digest, candidate_trust_digest,
       issuer, client_id, redirect_uri, client_secret_reference, client_secret_version_locator,
       discovery_document_uri, discovery_document_digest, authorization_endpoint, token_endpoint, jwks_uri,
       emergency_subject, emergency_claim_name, expires_at
FROM oidc_binding_candidates WHERE singleton FOR UPDATE`).Scan(&candidate.expectedID, &candidate.expectedRevision, &candidate.expectedDigest, &digest,
		&candidate.metadata.Issuer, &candidate.metadata.ClientID, &candidate.metadata.RedirectURI,
		&candidate.metadata.ClientSecretReference, &candidate.metadata.ClientSecretVersionLocator,
		&candidate.metadata.DiscoveryDocumentURI, &discoveryDigest, &candidate.metadata.AuthorizationEndpoint,
		&candidate.metadata.TokenEndpoint, &candidate.metadata.JWKSURI, &candidate.subject, &candidate.claim, &candidate.expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return bindingCandidate{}, ErrBindingCandidateMissing
	}
	if err != nil || len(digest) != sha256.Size || len(discoveryDigest) != sha256.Size {
		return bindingCandidate{}, ErrStartupBindingUnavailable
	}
	copy(candidate.digest[:], digest)
	copy(candidate.metadata.DiscoveryDocumentDigest[:], discoveryDigest)
	candidate.metadata.TokenEndpointAuthMethod = tokenEndpointAuthClientSecretBasic
	return candidate, nil
}

func (candidate bindingCandidate) matches(trust StartupTrust) bool {
	m := candidate.metadata
	return m.Issuer == trust.Binding.Issuer && m.ClientID == trust.Binding.ClientID && m.RedirectURI == trust.Binding.RedirectURI &&
		m.ClientSecretReference == trust.ClientSecret.Reference && m.ClientSecretVersionLocator == trust.ClientSecret.VersionLocator &&
		candidate.subject == trust.EmergencySubject && candidate.claim == trust.EmergencyClaim
}

// expects compares the active binding with the one preflight staged against.
func (candidate bindingCandidate) expects(active *persistedBinding) bool {
	if active == nil || candidate.expectedID == nil {
		return active == nil && candidate.expectedID == nil
	}
	return *candidate.expectedID == active.id && candidate.expectedRevision != nil && *candidate.expectedRevision == active.connection.ConfigRevision &&
		equalOptionalDigest(candidate.expectedDigest, active.trustDigest)
}

func equalOptionalDigest(left, right []byte) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return subtle.ConstantTimeCompare(left, right) == 1
}

func sameBindingRow(left, right *persistedBinding) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.id == right.id && left.connection.ConfigRevision == right.connection.ConfigRevision && equalOptionalDigest(left.trustDigest, right.trustDigest)
}

func sameSelectorRow(left, right *persistedSelector) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.connectionID == right.connectionID && left.subject == right.subject && left.claim == right.claim &&
		sameOptionalClaimValue(left.claimValue, right.claimValue) && left.generation == right.generation &&
		sameOptionalUUID(left.protectedUserID, right.protectedUserID) && sameOptionalUUID(left.protectedIdentityID, right.protectedIdentityID)
}

func sameNamespace(trust StartupTrust, active *persistedBinding) bool {
	return active != nil && active.connection.Issuer == trust.Binding.Issuer && active.connection.ClientID == trust.Binding.ClientID
}

// classifyBindingChange names the strongest effect of moving from the active
// binding to the candidate.
func classifyBindingChange(trust StartupTrust, active *persistedBinding, selector *persistedSelector) BindingChange {
	switch {
	case active == nil:
		return BindingChange{Change: audit.OIDCBindingInitialised}
	case !sameNamespace(trust, active):
		return BindingChange{Change: audit.OIDCBindingNamespace, ConnectionID: active.id}
	case active.trustDigest == nil:
		return BindingChange{Change: audit.OIDCBindingAdopted, ConnectionID: active.id}
	case !trust.matchesEmergencySelector(active.id, selector):
		return BindingChange{Change: audit.OIDCBindingSelector, ConnectionID: active.id}
	}
	return BindingChange{Change: audit.OIDCBindingTrust, ConnectionID: active.id}
}

// An absent selector is only allowed on the namespace already established
// by first-install startup. Apply cannot remove a configured selector or move
// to a namespace with no recovery path.
func requireBindingChangeRecovery(trust StartupTrust, active *persistedBinding, selector *persistedSelector) error {
	if trust.EmergencySubject == "" && (!sameNamespace(trust, active) || selector == nil || selector.subject != "") {
		return ErrStartupBindingInvalid
	}
	return nil
}

// rejectSubjectCollision refuses a candidate emergency subject that already
// names an active, disabled or historical ordinary identity in the namespace
// it will be reserved in. Only the intact protected binding of the same
// subject is not a collision. A new namespace has no identities.
func rejectSubjectCollision(ctx context.Context, tx pgx.Tx, trust StartupTrust, active *persistedBinding, selector *persistedSelector) error {
	if !sameNamespace(trust, active) {
		return nil
	}
	var protectedIdentity *uuid.UUID
	if selector != nil && selector.connectionID == active.id && selector.subject == trust.EmergencySubject {
		protectedIdentity = selector.protectedIdentityID
	}
	var collision bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM oidc_identities WHERE connection_id = $1 AND subject = $2 AND id IS DISTINCT FROM $3)`,
		active.id, trust.EmergencySubject, protectedIdentity).Scan(&collision); err != nil {
		return ErrStartupBindingUnavailable
	}
	if collision {
		return ErrBindingSubjectCollision
	}
	return nil
}

// affectedMinters are the users whose machine grants the change revokes.
func affectedMinters(ctx context.Context, tx pgx.Tx, change audit.OIDCBindingChange, active *persistedBinding, selector *persistedSelector) ([]uuid.UUID, error) {
	var minters []uuid.UUID
	if selector != nil && selector.protectedUserID != nil {
		minters = append(minters, *selector.protectedUserID)
	}
	if change == audit.OIDCBindingNamespace && active != nil {
		rows, err := tx.Query(ctx, `SELECT DISTINCT user_id FROM oidc_identities WHERE connection_id = $1 ORDER BY user_id`, active.id)
		if err != nil {
			return nil, ErrStartupBindingUnavailable
		}
		users, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return nil, ErrStartupBindingUnavailable
		}
		minters = append(minters, users...)
	}
	return minters, nil
}

func lockAffectedMinterTokens(ctx context.Context, tx pgx.Tx, change audit.OIDCBindingChange, active *persistedBinding, selector *persistedSelector) error {
	minters, err := affectedMinters(ctx, tx, change, active, selector)
	if err != nil {
		return err
	}
	if len(minters) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT id FROM api_tokens WHERE created_by_user_id = ANY($1) AND revoked_at IS NULL ORDER BY id FOR UPDATE`, minters); err != nil {
		return ErrStartupBindingUnavailable
	}
	return nil
}

func switchBinding(ctx context.Context, tx pgx.Tx, trust StartupTrust, metadata Connection, digest [sha256.Size]byte, change audit.OIDCBindingChange, active *persistedBinding, selector *persistedSelector, now time.Time) (BindingChange, error) {
	result := BindingChange{Change: change}
	retireProtected := false
	revokeProtected := false
	switch change {
	case audit.OIDCBindingInitialised, audit.OIDCBindingNamespace:
		if active != nil {
			if err := retireNamespace(ctx, tx, active, now); err != nil {
				return BindingChange{}, err
			}
		}
		id, err := insertBoundConnection(ctx, tx, metadata, digest, now)
		if err != nil {
			return BindingChange{}, err
		}
		result.ConnectionID, result.Revision = id, 1
		retireProtected = true
	case audit.OIDCBindingAdopted, audit.OIDCBindingTrust, audit.OIDCBindingSelector:
		revision := active.connection.ConfigRevision
		if change != audit.OIDCBindingSelector || !connectionTrustUnchanged(active.connection, metadata) ||
			!custodyUnchangedApartFromSelector(trust, metadata, active, selector) {
			revision++
		}
		next := metadata
		next.JITEnabled = change != audit.OIDCBindingAdopted && active.connection.JITEnabled
		next, err := connectionAtRevision(next, revision)
		if err != nil {
			return BindingChange{}, ErrStartupBindingInvalid
		}
		updated, err := tx.Exec(ctx, `
UPDATE oidc_connections
SET client_secret_reference = $2, client_secret_version_locator = $3, redirect_uri = $4,
    discovery_document_uri = $5, discovery_document_digest = $6, authorization_endpoint = $7,
    token_endpoint = $8, jwks_uri = $9, jit_enabled = $10, config_revision = $11, config_digest = $12,
    trust_digest = $13, updated_at = $14
WHERE id = $1 AND state = 'active' AND config_revision = $15`, active.id, next.ClientSecretReference, next.ClientSecretVersionLocator,
			next.RedirectURI, next.DiscoveryDocumentURI, next.DiscoveryDocumentDigest[:], next.AuthorizationEndpoint,
			next.TokenEndpoint, next.JWKSURI, next.JITEnabled, next.ConfigRevision, next.ConfigDigest[:], digest[:], now, active.connection.ConfigRevision)
		if err != nil || updated.RowsAffected() != 1 {
			return BindingChange{}, ErrBindingExpectedMismatch
		}
		result.ConnectionID, result.Revision = active.id, next.ConfigRevision
		if change == audit.OIDCBindingAdopted {
			// Inherited sign-in attempts are already stale by revision; every
			// inherited browser session and its proof ends too.
			if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $1 WHERE revoked_at IS NULL`, now); err != nil {
				return BindingChange{}, ErrStartupBindingUnavailable
			}
		}
		if selector != nil && selector.connectionID == active.id {
			retireProtected = selector.subject != trust.EmergencySubject
			revokeProtected = !retireProtected && !selector.claimMatches(trust)
		} else {
			retireProtected = true
		}
	}
	if selector == nil {
		if err := insertEmergencySelector(ctx, tx, result.ConnectionID, trust, now); err != nil {
			return BindingChange{}, err
		}
		result.Generation = 1
		return result, nil
	}
	if retireProtected || revokeProtected {
		if err := revokeEmergencyAuthority(ctx, tx, selector.protectedUserID, now); err != nil {
			return BindingChange{}, ErrStartupBindingUnavailable
		}
	}
	if retireProtected && selector.protectedUserID != nil {
		// The former emergency actor keeps its ID for attribution and is
		// disabled with its identity; nothing here ever reinstates it.
		if err := withEmergencyWriter(ctx, tx, func() error {
			if _, err := tx.Exec(ctx, `UPDATE oidc_identities SET state = 'disabled', disabled_at = $2 WHERE id = $1 AND state = 'active'`, *selector.protectedIdentityID, now); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE users SET state = 'disabled', disabled_at = $2 WHERE id = $1 AND state = 'active'`, *selector.protectedUserID, now)
			return err
		}); err != nil {
			return BindingChange{}, ErrStartupBindingUnavailable
		}
	}
	generation := selector.generation
	if retireProtected || revokeProtected || selector.connectionID != result.ConnectionID {
		generation++
	}
	clearProtected := retireProtected
	if err := tx.QueryRow(ctx, `
UPDATE oidc_emergency_selectors
SET connection_id = $1, subject = $2, claim_name = $3, claim_value = $4, generation = $5, updated_at = $6,
    protected_user_id = CASE WHEN $7 THEN NULL ELSE protected_user_id END,
    protected_identity_id = CASE WHEN $7 THEN NULL ELSE protected_identity_id END
WHERE singleton
RETURNING generation`, pgx.QueryExecModeExec, result.ConnectionID, trust.EmergencySubject, trust.EmergencyClaim,
		trust.emergencyClaimValue, generation, now, clearProtected).Scan(&result.Generation); err != nil {
		return BindingChange{}, ErrStartupBindingUnavailable
	}
	return result, nil
}

// connectionTrustUnchanged reports whether the persisted connection metadata
// is unchanged. It cannot see custody material rotated under unchanged
// reference and version coordinates; custodyUnchangedApartFromSelector does.
func connectionTrustUnchanged(current, next Connection) bool {
	return current.ClientSecretReference == next.ClientSecretReference && current.ClientSecretVersionLocator == next.ClientSecretVersionLocator &&
		current.RedirectURI == next.RedirectURI && current.DiscoveryDocumentURI == next.DiscoveryDocumentURI &&
		current.DiscoveryDocumentDigest == next.DiscoveryDocumentDigest && current.AuthorizationEndpoint == next.AuthorizationEndpoint &&
		current.TokenEndpoint == next.TokenEndpoint && current.JWKSURI == next.JWKSURI
}

// custodyUnchangedApartFromSelector reports whether the candidate, carrying
// the persisted emergency selector in place of its own, reproduces the active
// trust digest. Only then is every other trust input unchanged, including the
// keyed client-secret and attempt-key verifiers, which detect material
// rotated under the same coordinates. Anything that cannot be shown equal
// counts as changed, so the revision advances and older attempts go stale.
func custodyUnchangedApartFromSelector(trust StartupTrust, metadata Connection, active *persistedBinding, selector *persistedSelector) bool {
	if active == nil || selector == nil || len(active.trustDigest) != sha256.Size {
		return false
	}
	previous := trust
	previous.EmergencySubject, previous.EmergencyClaim = selector.subject, selector.claim
	previous.emergencyClaimValue = selector.claimValue
	digest, err := startupTrustDigest(previous, metadata)
	return err == nil && subtle.ConstantTimeCompare(digest[:], active.trustDigest) == 1
}

// retireNamespace ends the old issuer/client namespace: its row stays for
// historic foreign keys, every session bound to one of its identities and
// every machine grant its users minted ends, and the SCIM bearer credential
// that provisioned into it is retired. Actor IDs and audit are preserved.
func retireNamespace(ctx context.Context, tx pgx.Tx, active *persistedBinding, now time.Time) error {
	minters, err := affectedMinters(ctx, tx, audit.OIDCBindingNamespace, active, nil)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE oidc_connections SET state = 'disabled', disabled_at = $2, updated_at = $2 WHERE id = $1 AND state = 'active'`, active.id, now); err != nil {
		return ErrStartupBindingUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE revoked_at IS NULL AND oidc_identity_id IN (SELECT id FROM oidc_identities WHERE connection_id = $1)`, active.id, now); err != nil {
		return ErrStartupBindingUnavailable
	}
	for _, minter := range minters {
		if err := apitoken.RevokeMintedTokensInTx(ctx, tx, minter, minter, "", now); err != nil {
			return ErrStartupBindingUnavailable
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE scim_bearer_credentials SET state = 'retired', retired_at = $1 WHERE state = 'active'`, now); err != nil {
		return ErrStartupBindingUnavailable
	}
	// Do not leave a directory grant behind for a later local reinstatement.
	var hasAssignments bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.access_assignments') IS NOT NULL`).Scan(&hasAssignments); err != nil {
		return ErrStartupBindingUnavailable
	}
	if hasAssignments {
		if _, err := tx.Exec(ctx, `SELECT u.id FROM users u JOIN scim_identities s ON s.user_id=u.id WHERE s.connection_id=$1 ORDER BY u.id FOR UPDATE OF u`, active.id); err != nil {
			return ErrStartupBindingUnavailable
		}
		removed, err := tx.Exec(ctx, `DELETE FROM access_assignments a USING scim_identities s WHERE s.connection_id=$1 AND s.user_id=a.user_id AND a.role_source='scim'`, active.id)
		if err != nil || removed.RowsAffected() > 0 && secrettarget.PublishAccessChange(ctx, tx) != nil {
			return ErrStartupBindingUnavailable
		}
	}
	// The namespace's directory identities end with it. Its identities, groups,
	// memberships and mappings stay as isolated history: every SCIM read and
	// write is scoped to the active connection, so none of them correlates or
	// grants a role in the new namespace.
	if _, err := tx.Exec(ctx, `UPDATE scim_identities SET active = false, deactivated_at = COALESCE(deactivated_at, $2), updated_at = CASE WHEN active THEN $2 ELSE updated_at END WHERE connection_id = $1 AND active`, active.id, now); err != nil {
		return ErrStartupBindingUnavailable
	}
	return nil
}
