// Package fleetsim drives many synthetic endpoints against the real operation
// state machine so fleet-scale behaviour can be tested without hardware.
//
// A synthetic endpoint is a real row set — a managed endpoint, an active device
// key and an active device session — driven through [command.Store]. It speaks
// the same state machine a real Mac speaks, so delivery, leasing, retry,
// dead-lettering and target roll-ups are exercised exactly as in production.
//
// Fleet.Drive calls command.Store directly. Tests can compose the seeded rows
// with the HTTP transport, but a synthetic endpoint still executes no Homebrew,
// runs no containment coordinator, performs no ECDSA proof, and bypasses
// enrolment and session establishment. Never report a fleetsim pass as real
// endpoint-behaviour evidence; claims about package execution, containment, or
// device-authentication cryptography still require real hardware.
package fleetsim

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
)

// ErrInvalidFleet reports a fleet that cannot be seeded as requested.
var ErrInvalidFleet = errors.New("fleet definition is invalid")

// Fleet is a seeded owner plus a set of synthetic endpoints sharing one
// database. It holds no state of its own beyond the identities it created.
type Fleet struct {
	pool        *pgxpool.Pool
	OwnerUserID string
	SessionID   string
	Bindings    []command.DeviceBinding
}

// Seed creates one active owner with a fresh general session, then
// endpointCount active endpoints each with an active device key and device
// session. It bypasses enrolment on purpose: enrolment is not what a
// fleet-scale test measures, and driving it for every endpoint would dominate
// the run.
func Seed(ctx context.Context, pool *pgxpool.Pool, endpointCount int) (*Fleet, error) {
	if pool == nil || ctx == nil || endpointCount < 1 {
		return nil, ErrInvalidFleet
	}
	fleet := &Fleet{pool: pool, Bindings: make([]command.DeviceBinding, 0, endpointCount)}
	if err := fleet.seedOwner(ctx); err != nil {
		return nil, err
	}
	if err := fleet.seedPolicyFoundation(ctx); err != nil {
		return nil, err
	}
	for index := range endpointCount {
		binding, err := fleet.seedEndpoint(ctx, index)
		if err != nil {
			return nil, err
		}
		fleet.Bindings = append(fleet.Bindings, binding)
	}
	return fleet, nil
}

// EndpointIDs returns the seeded endpoint identifiers in seeding order, ready
// to pass as CreateInput.TargetEndpointIDs.
func (fleet *Fleet) EndpointIDs() []string {
	if fleet == nil {
		return nil
	}
	identifiers := make([]string, 0, len(fleet.Bindings))
	for _, binding := range fleet.Bindings {
		identifiers = append(identifiers, binding.EndpointID)
	}
	return identifiers
}

// Size reports how many synthetic endpoints the fleet holds.
func (fleet *Fleet) Size() int {
	if fleet == nil {
		return 0
	}
	return len(fleet.Bindings)
}

func (fleet *Fleet) seedOwner(ctx context.Context) error {
	binding := digest("fleetsim startup binding")
	if _, err := fleet.pool.Exec(ctx, `INSERT INTO oidc_connections (
		issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,
		discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest,trust_digest)
		VALUES ('https://issuer.fleetsim.invalid','fleetsim','secret://oidc/fleetsim','version/1','client_secret_basic',
		'https://console.fleetsim.invalid/api/v1/auth/oidc/callback','https://issuer.fleetsim.invalid/.well-known/openid-configuration',$1,
		'https://issuer.fleetsim.invalid/authorize','https://issuer.fleetsim.invalid/token','https://issuer.fleetsim.invalid/keys',1,$1,$1)
		ON CONFLICT DO NOTHING`, binding); err != nil {
		return fmt.Errorf("seed fleet identity provider: %w", err)
	}
	token, csrf := digest("fleet-session-token-"+uuid.NewString()), digest("fleet-session-csrf-"+uuid.NewString())
	err := fleet.pool.QueryRow(ctx, `WITH user_record AS (
		INSERT INTO users (state) VALUES ('active') RETURNING id
	), owner_assignment AS (
		INSERT INTO access_assignments (user_id,role,limited) SELECT id,'owner',false FROM user_record RETURNING user_id
	), identity AS (
		INSERT INTO oidc_identities (connection_id,issuer,subject,user_id)
		SELECT connection.id,connection.issuer,'fleet-'||owner_assignment.user_id::text,owner_assignment.user_id
		FROM owner_assignment, oidc_connections AS connection
		WHERE connection.state='active' AND connection.trust_digest IS NOT NULL RETURNING id,user_id
	) INSERT INTO sessions (user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		SELECT user_id,'general',id,$1,$2,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour'
		FROM identity RETURNING user_id::text,id::text`,
		token, csrf).Scan(&fleet.OwnerUserID, &fleet.SessionID)
	if err != nil {
		return fmt.Errorf("seed fleet owner: %w", err)
	}
	return nil
}

// policyRevision is the single effective revision every synthetic endpoint is
// bound to. A fleet-scale test varies endpoint count and behaviour, not policy
// revisions, so one revision keeps the seeding honest and cheap.
const policyRevision int64 = 1

// seedPolicyFoundation creates the fleet-wide policy rows an offer needs: a
// signing root, a baseline at policyRevision, and the matching policy state.
// Per-endpoint effective bundles are seeded alongside each endpoint.
func (fleet *Fleet) seedPolicyFoundation(ctx context.Context) error {
	signingPublicKey := make([]byte, 65)
	signingPublicKey[0] = 4
	if _, err := fleet.pool.Exec(ctx, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton
		ON CONFLICT (epoch) DO NOTHING`,
		signingPublicKey, digest("fleetsim-root"), make([]byte, 12), make([]byte, 32), make([]byte, 16)); err != nil {
		return fmt.Errorf("seed policy signing root: %w", err)
	}
	if _, err := fleet.pool.Exec(ctx, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		VALUES($1,$2,$3,clock_timestamp(),1,$4,$5) ON CONFLICT (revision) DO NOTHING`,
		uuid.New(), policyRevision, fleet.OwnerUserID, []byte("fleetsim-policy"), digest("fleetsim-baseline")); err != nil {
		return fmt.Errorf("seed policy baseline: %w", err)
	}
	if _, err := fleet.pool.Exec(ctx,
		`UPDATE policy_state SET current_baseline_revision=$1,active_signing_epoch=1 WHERE singleton`, policyRevision); err != nil {
		return fmt.Errorf("seed policy state: %w", err)
	}
	return nil
}

func (fleet *Fleet) seedEndpoint(ctx context.Context, index int) (command.DeviceBinding, error) {
	endpointID, keyID := uuid.New(), uuid.New()
	challengeID, sessionID := uuid.New(), uuid.New()
	name := fmt.Sprintf("fleetsim endpoint %04d", index)

	err := pgx.BeginFunc(ctx, fleet.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, endpointID, name, fleet.OwnerUserID); err != nil {
			return fmt.Errorf("endpoint: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at)
			VALUES($1,$2,1,$3,'active',clock_timestamp())`,
			keyID, endpointID, []byte("fleetsim-public-key-"+keyID.String())); err != nil {
			return fmt.Errorf("device key: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at)
			VALUES($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour')`,
			challengeID, endpointID, keyID,
			digest("fleetsim-challenge-"+sessionID.String()), digest("fleetsim-body-"+sessionID.String())); err != nil {
			return fmt.Errorf("authentication challenge: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
			VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`,
			sessionID, endpointID, keyID, challengeID, digest("fleetsim-session-"+sessionID.String())); err != nil {
			return fmt.Errorf("device session: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
			VALUES($1,$2,$2,1,clock_timestamp(),$3,$4,$5,$6)`,
			endpointID, policyRevision,
			digest("fleetsim-effective-"+endpointID.String()),
			digest("fleetsim-envelope-"+endpointID.String()),
			[]byte("fleetsim-transport"), digest("fleetsim-transport-"+endpointID.String())); err != nil {
			return fmt.Errorf("effective policy bundle: %w", err)
		}
		return nil
	})
	if err != nil {
		return command.DeviceBinding{}, fmt.Errorf("seed fleet endpoint %d: %w", index, err)
	}
	return command.DeviceBinding{
		EndpointID: endpointID.String(),
		KeyID:      keyID.String(),
		SessionID:  sessionID.String(),
	}, nil
}

func digest(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}
