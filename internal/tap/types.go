// Package tap owns control-plane authoring, immutable targeting, and durable
// result receipts for the frozen public tap-add contract. Endpoint execution
// and private credential handoff are deliberately outside this package.
package tap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	ConnectionTrust   = "https-system-pki-same-origin/v1"
	CredentialHandoff = "none"
)

var (
	ErrForbidden    = errors.New("tap operation authority is unavailable")
	ErrUnauthorized = errors.New("tap operation device authority is unavailable")
	ErrInvalid      = errors.New("tap operation input is invalid")
	ErrNotFound     = errors.New("tap operation is unavailable")
	ErrConflict     = errors.New("tap operation state conflicts")
	ErrUnavailable  = errors.New("tap operation store is unavailable")
)

type CreateInput struct {
	OwnerUserID        string
	SessionID          string
	Agent              *auth.Session
	IdempotencyDigest  []byte
	RequestFingerprint []byte
	TapName            string
	GitRemoteURL       string
	TargetEndpointIDs  []string
}

// AuthorInput is the closed Owner authoring boundary. Connection trust and
// credential handoff are intentionally absent: the server fixes both values
// and callers cannot widen the frozen public-tap contract.
type AuthorInput struct {
	OwnerUserID        string
	SessionID          string
	Agent              *auth.Session
	IdempotencyDigest  []byte
	RequestFingerprint []byte
	TapName            string
	GitRemoteURL       string
	TargetEndpointIDs  []string
	TargetGroup        *GroupTarget
}

// GroupTarget identifies one immutable static-group revision. A moving
// current revision is deliberately not representable at this boundary.
type GroupTarget struct {
	GroupID  string `json:"groupId"`
	Revision uint64 `json:"revision"`
}

// GroupProvenance identifies the exact immutable static-group revision that
// selected a tap operation's endpoint snapshot.
type GroupProvenance struct {
	GroupID          string `json:"groupId"`
	Revision         uint64 `json:"revision"`
	Name             string `json:"name"`
	MembershipDigest string `json:"membershipDigest"`
	// Skipped is the group members this action left out.
	Skipped []targetplatform.Skipped `json:"skippedTargets,omitempty"`
}

// TargetSelectionResolver resolves one explicit group revision inside the
// authoring transaction. Wiring must delegate to groups.Service.ResolveRevisionTx.
type TargetSelectionResolver func(context.Context, pgx.Tx) ([]string, *GroupProvenance, error)

// AuditRecorder is the integration seam for the control-plane audit
// vocabulary. Implementations append in the caller's transaction so an
// operation or terminal receipt cannot commit without its payload-free audit.
type AuditRecorder interface {
	RecordCreated(context.Context, pgx.Tx, string, string, time.Time) error
	RecordTargetTerminal(context.Context, pgx.Tx, string, string, string, time.Time) error
}

type Operation struct {
	ID                string
	TapName           string
	GitRemoteURL      string
	ConnectionTrust   string
	CredentialHandoff string
	Targets           []protocol.OperationTargetSnapshotEntryV1
	Group             *GroupProvenance
	CreatedAt         time.Time
	Replayed          bool
	// LeftOut names requested Macs with no target. A replay does not repeat it.
	LeftOut []policyservice.LeftOutMac
}

// DeviceBinding is supplied by authenticated endpoint ingress. The store
// rechecks the active key and session in the result transaction.
type DeviceBinding struct {
	EndpointID string
	KeyID      string
	SessionID  string
}

// NextOffer is the authenticated control-plane-to-containment-coordinator
// dispatch boundary. It returns only an already reserved canonical offer.
// The caller must transmit the returned bytes; no row by itself is dispatch.
func (store *Store) NextOffer(ctx context.Context, binding DeviceBinding) (protocol.TapOperationOfferV1, error) {
	if store == nil || store.pool == nil || store.audit == nil || ctx == nil {
		return protocol.TapOperationOfferV1{}, ErrInvalid
	}
	endpointID, err := canonicalUUID(binding.EndpointID)
	if err != nil {
		return protocol.TapOperationOfferV1{}, ErrUnauthorized
	}
	keyID, err := canonicalUUID(binding.KeyID)
	if err != nil {
		return protocol.TapOperationOfferV1{}, ErrUnauthorized
	}
	sessionID, err := canonicalUUID(binding.SessionID)
	if err != nil {
		return protocol.TapOperationOfferV1{}, ErrUnauthorized
	}
	for {
		var offer protocol.TapOperationOfferV1
		noOffer := false
		retryNextTx := false
		err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			offer, noOffer, retryNextTx = protocol.TapOperationOfferV1{}, false, false
			now, err := storepkg.DatabaseNow(ctx, tx)
			if err != nil || now.Unix() < 0 {
				return ErrUnavailable
			}
			// A legacy tap operation with requires_software_manage IS NULL may
			// consult policy at delivery time. Lock policy_state in shared mode
			// before managed_endpoints so this fallback cannot invert against
			// writers or upgrade to FOR UPDATE (#126).
			var legacyNeedsPolicy bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM tap_operation_targets target
				JOIN tap_operations operation ON operation.id=target.operation_id
				WHERE target.endpoint_id=$1 AND target.closed_reason IS NULL
				  AND target.state IN ('offered','queued')
				  AND operation.requires_software_manage IS NULL
			)`, endpointID).Scan(&legacyNeedsPolicy); err != nil {
				return ErrUnavailable
			}
			if legacyNeedsPolicy {
				if _, err := policyservice.LockStateForShare(ctx, tx); err != nil {
					return ErrUnavailable
				}
			}
			if err := lockDeviceAuthority(ctx, tx, endpointID, keyID, sessionID, now); err != nil {
				return err
			}
			var activeKeyID uuid.UUID
			var keyFingerprint, policyDigest []byte
			var authorityVersion, policyRevision int64
			var state string
			var currentAttempt *uuid.UUID
			var operationID uuid.UUID
			var requestDigest, requestJSON []byte
			var principal *auth.DeliveryPrincipal
			var inScope, restricted bool
			var needsSoftware *bool
			var tapName, remote string
			err = tx.QueryRow(ctx, `SELECT target.operation_id,target.active_key_id,target.active_key_fingerprint,target.authority_version,target.policy_effective_revision,target.policy_envelope_digest,target.state,target.current_delivery_attempt_id,operation.request_digest,operation.request_json,
 operation.requires_software_manage,operation.tap_name,operation.git_remote_url,
 public.access_endpoint(requester.user_id,ARRAY[grant_row.id],false,NULL::uuid[],target.endpoint_id),
 public.access_restricted(requester.user_id,ARRAY[grant_row.id],false,NULL::uuid[]),`+auth.DeliveryPrincipalSQL+`
			FROM tap_operation_targets target JOIN tap_operations operation ON operation.id=target.operation_id
			CROSS JOIN LATERAL (SELECT operation.created_by_user_id AS user_id,operation.agent_use_id,false AS secrets) requester
 LEFT JOIN access_assignments grant_row ON grant_row.user_id=requester.user_id
 WHERE target.endpoint_id=$1 AND target.closed_reason IS NULL AND target.state IN ('offered','queued')
			ORDER BY (target.state='offered') DESC,target.operation_id LIMIT 1 FOR UPDATE OF target`, endpointID).Scan(
				&operationID, &activeKeyID, &keyFingerprint, &authorityVersion,
				&policyRevision, &policyDigest, &state, &currentAttempt, &requestDigest, &requestJSON, &needsSoftware, &tapName, &remote, &inScope, &restricted, &principal)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil || activeKeyID != keyID || authorityVersion <= 0 || policyRevision <= 0 || len(keyFingerprint) == 0 || len(policyDigest) != sha256.Size || len(requestDigest) != sha256.Size {
				return ErrUnavailable
			}
			targetBinding := protocol.TargetBindingV1{EndpointID: endpointID.String(), DeviceKeyID: keyID.String(), DeviceKeyFingerprint: encodeDigest(keyFingerprint), AuthorityVersion: uint64(authorityVersion)} // #nosec G115 -- checked positive above.
			policyIdentity := protocol.PolicyIdentityV1{EffectiveRevision: uint64(policyRevision), AuthenticatedEnvelopeDigest: encodeDigest(policyDigest)}                                                         // #nosec G115 -- checked positive above.
			if state == "offered" {
				if currentAttempt == nil {
					return ErrUnavailable
				}
				var offerJSON []byte
				var leaseExpires time.Time
				if err := tx.QueryRow(ctx, `SELECT offer_json,lease_expires_at FROM tap_operation_delivery_attempts WHERE id=$1 AND operation_id=$2 AND endpoint_id=$3 AND state='offered' FOR UPDATE`, *currentAttempt, operationID, endpointID).Scan(&offerJSON, &leaseExpires); err != nil {
					return ErrUnavailable
				}
				if !leaseExpires.After(now) {
					if tag, err := tx.Exec(ctx, `UPDATE tap_operation_delivery_attempts SET state='lease-lost' WHERE id=$1 AND state='offered'`, *currentAttempt); err != nil {
						return storeFault(err)
					} else if tag.RowsAffected() != 1 {
						return ErrConflict
					}
					var attempts uint64
					if err := tx.QueryRow(ctx, `SELECT count(*) FROM tap_operation_delivery_attempts WHERE operation_id=$1 AND endpoint_id=$2`, operationID, endpointID).Scan(&attempts); err != nil {
						return ErrUnavailable
					}
					if attempts >= protocol.OperationTransportMaximumDeliveryAttempts {
						// A tap that keeps lapsing ends, as a package operation does.
						noOffer = true
						return store.failExhaustedTarget(ctx, tx, operationID, endpointID, now)
					}
					if tag, err := tx.Exec(ctx, `UPDATE tap_operation_targets SET state='queued',current_delivery_attempt_id=NULL WHERE operation_id=$1 AND endpoint_id=$2 AND state='offered' AND current_delivery_attempt_id=$3`, operationID, endpointID, *currentAttempt); err != nil {
						return storeFault(err)
					} else if tag.RowsAffected() != 1 {
						return ErrConflict
					}
					noOffer = true
					currentAttempt = nil
				} else {
					stored, err := protocol.DecodeTapOperationOfferV1(offerJSON)
					if err != nil || stored.TargetBinding != targetBinding || stored.PolicyIdentity != policyIdentity {
						return ErrUnavailable
					}
					offer = stored
					return nil
				}
			}
			if currentAttempt != nil {
				return ErrUnavailable
			}
			var allowed bool
			switch {
			case needsSoftware != nil && *needsSoftware:
				allowed = principal.HasFleetWide(authz.SoftwareManage, restricted)
			case needsSoftware != nil:
				allowed = principal.HasFleetWide(authz.SoftwareManage, restricted) || (inScope && principal.Has(authz.OperationsCreate))
			case principal.HasFleetWide(authz.SoftwareManage, restricted):
				allowed = true
			case inScope && principal.Has(authz.OperationsCreate):
				if !legacyNeedsPolicy {
					// A legacy row appeared after the lock-free check. If a
					// lease just expired, return noOffer so the next poll
					// locks policy_state first; otherwise retry now (#126).
					if !noOffer {
						retryNextTx = true
					}
					return nil
				}
				allowed, err = command.TapSetUpShared(ctx, tx, tapName, remote, []uuid.UUID{endpointID}, operationID)
				if err != nil {
					return storeFault(err)
				}
			}
			if !allowed {
				if _, err := tx.Exec(ctx, `UPDATE tap_operation_targets SET state='failed',terminal_at=$3,terminal_disposition='failed',closed_reason='requester-ended'
 WHERE operation_id=$1 AND endpoint_id=$2 AND state='queued'`, operationID, endpointID, now); err != nil {
					return storeFault(err)
				}
				if err := store.audit.RecordTargetTerminal(ctx, tx, operationID.String(), endpointID.String(), "failed", now); err != nil {
					return ErrUnavailable
				}
				noOffer = true
				return nil
			}
			if noOffer {
				return nil
			}
			request, err := protocol.DecodeTapOperationRequestV1(requestJSON)
			if err != nil {
				return ErrUnavailable
			}
			computedRequestDigest, err := protocol.HashTapOperationV1(request)
			if err != nil || request.OperationID != operationID.String() || !bytes.Equal(computedRequestDigest[:], requestDigest) {
				return ErrUnavailable
			}
			attemptID := uuid.New()
			draft := protocol.TapOperationOfferDraftV1{
				OperationID: operationID.String(), DeliveryAttemptID: attemptID.String(), RequestDigest: encodeDigest(requestDigest),
				TargetBinding: targetBinding, Tap: request.Tap, PolicyIdentity: policyIdentity,
				OfferedAt: uint64(now.Unix()), LeaseExpiresAt: uint64(now.Add(time.Duration(protocol.OperationTransportOfferLeaseSeconds) * time.Second).Unix()), // #nosec G115 -- non-negative database time and bounded protocol duration.
			}
			built, err := protocol.BuildTapOperationOfferV1(draft)
			if err != nil {
				return ErrUnavailable
			}
			offerDigest, err := decodeDigest(built.OfferDigest)
			if err != nil {
				return ErrUnavailable
			}
			offerJSON, err := json.Marshal(built)
			if err != nil || !protocol.VerifyTapOperationOfferDigestV1(built) {
				return ErrUnavailable
			}
			leaseExpires := now.Add(time.Duration(protocol.OperationTransportOfferLeaseSeconds) * time.Second)
			if _, err := tx.Exec(ctx, `INSERT INTO tap_operation_delivery_attempts(id,operation_id,endpoint_id,offer_digest,offer_json,state,offered_at,lease_expires_at) VALUES($1,$2,$3,$4,$5,'offered',$6,$7)`, attemptID, operationID, endpointID, offerDigest, offerJSON, now, leaseExpires); err != nil {
				return storeFault(err)
			}
			if tag, err := tx.Exec(ctx, `UPDATE tap_operation_targets SET state='offered',current_delivery_attempt_id=$3 WHERE operation_id=$1 AND endpoint_id=$2 AND state='queued' AND current_delivery_attempt_id IS NULL`, operationID, endpointID, attemptID); err != nil {
				return storeFault(err)
			} else if tag.RowsAffected() != 1 {
				return ErrConflict
			}
			offer = built
			return nil
		})
		if err != nil {
			return protocol.TapOperationOfferV1{}, err
		}
		if retryNextTx {
			continue
		}
		if noOffer {
			return protocol.TapOperationOfferV1{}, ErrNotFound
		}
		return offer, nil
	}
}

func (store *Store) failExhaustedTarget(ctx context.Context, tx pgx.Tx, operationID, endpointID uuid.UUID, now time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE tap_operation_targets SET state='failed',terminal_at=$3,terminal_disposition='failed' WHERE operation_id=$1 AND endpoint_id=$2 AND state='offered'`, operationID, endpointID, now); err != nil {
		return storeFault(err)
	}
	if err := store.audit.RecordTargetTerminal(ctx, tx, operationID.String(), endpointID.String(), "failed", now); err != nil {
		return ErrUnavailable
	}
	return nil
}
