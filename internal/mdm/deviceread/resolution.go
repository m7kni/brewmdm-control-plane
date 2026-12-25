package deviceread

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrConflict               = errors.New("correlation resolution conflicts with its receipt")
	ErrAgentAlreadyCorrelated = errors.New("agent_already_correlated")
	ErrTupleMismatch          = errors.New("tuple_mismatch")
)

// ResolveCorrelation accepts a matching agent for a unique current MDM tuple.
// The explicit resolution and its observation, trigger and audit commit together.
func (service *Service) ResolveCorrelation(ctx context.Context, session auth.Session, deviceChannelID string, agentDeviceID *uuid.UUID, idempotencyKey string) (Correlation, error) {
	return service.ResolveReviewedCorrelation(ctx, session, deviceChannelID, agentDeviceID, nil, idempotencyKey)
}

// ResolveReviewedCorrelation checks a reviewed suggestion under the same lock
// as its resolution. A zero expected ID denotes a conflict with no chosen agent.
// A nil expectation preserves the original unconditional resolution contract.
func (service *Service) ResolveReviewedCorrelation(ctx context.Context, session auth.Session, deviceChannelID string, agentDeviceID, expected *uuid.UUID, idempotencyKey string) (Correlation, error) {
	if service == nil || service.pool == nil || deviceChannelID == "" || len(deviceChannelID) > 255 || !adminapi.MDMIdempotencyKeyLengthOK(len(idempotencyKey)) || strings.TrimSpace(idempotencyKey) != idempotencyKey || agentDeviceID != nil && *agentDeviceID == uuid.Nil {
		return Correlation{}, ErrInvalidInput
	}
	delegated := session.AgentGrant != nil
	actor, err1 := canonicalid.Read(session.UserID)
	if err1 != nil {
		return Correlation{}, ErrForbidden
	}
	var sessionID uuid.UUID
	if !delegated {
		var err2 error
		sessionID, err2 = canonicalid.Read(session.ID)
		if session.Scope != authz.GeneralSession || err2 != nil {
			return Correlation{}, ErrForbidden
		}
	} else if session.ID != "" || session.Scope != "" {
		return Correlation{}, ErrForbidden
	}
	// An agent's keys stay apart from the issuing Owner's browser keys.
	key := idempotencyKey
	if delegated {
		key = session.AgentGrant.TokenID.String() + "\x00" + key
	}
	digest := sha256.Sum256([]byte("brewmdm.correlation.resolution.v1\x00" + key))
	for deadline := time.Now().Add(resolutionLockWait); ; {
		answer, err := service.resolveOnce(ctx, session, delegated, actor, sessionID, deviceChannelID, agentDeviceID, expected, digest)
		if !errors.Is(err, errRaced) {
			return answer, err
		}
		if !time.Now().Before(deadline) {
			return Correlation{}, ErrUnavailable
		}
		select {
		case <-ctx.Done():
			return Correlation{}, ErrUnavailable
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// resolutionLockWait bounds how long a manual resolution keeps trying when
// another writer holds the Mac's channel or endpoint. A try never waits for
// either lock, and rolls back before the next one, so it holds nothing that the
// other writer needs. Even the writer that a try has just waited for can still
// hold the channel: PostgreSQL releases advisory locks last.
const resolutionLockWait = 2 * time.Second

// resolveOnce is one try. It returns errRaced, with nothing written, when
// another writer holds or changed the target.
func (service *Service) resolveOnce(ctx context.Context, session auth.Session, delegated bool, actor, sessionID uuid.UUID, deviceChannelID string, agentDeviceID, expected *uuid.UUID, digest [sha256.Size]byte) (Correlation, error) {
	var answer Correlation
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		authorize := func() error {
			authorityNow, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			// An admitted agent grant issued by an Owner is rechecked here, with
			// its token and issuer share-locked until commit.
			var authErr error
			if delegated {
				authErr = auth.RequireAgentGrant(ctx, tx, session, authz.DeviceGroupsManage, true)
			} else {
				authErr = auth.RequireRoutineSessionCapability(ctx, tx, actor, sessionID, authorityNow, authz.DeviceGroupsManage)
			}
			if errors.Is(authErr, auth.ErrSessionUnavailable) {
				return ErrForbidden
			} else if authErr != nil {
				return authErr
			}
			if !delegated {
				if err := requireLinkReviewer(ctx, tx, session); err != nil {
					return err
				}
			}
			return nil
		}
		// A read check precedes discovery. Lock authority only after acquiring
		// the channel and any group lease, or when replaying a receipt.
		if delegated {
			if err := auth.RequireAgentGrant(ctx, tx, session, authz.DeviceGroupsManage, false); err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return err
			}
		} else if err := requireLinkReviewer(ctx, tx, session); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, hex.EncodeToString(digest[:])); err != nil {
			return err
		}
		var oldChannel, oldResolution string
		var oldAgent *uuid.UUID
		var oldActor uuid.UUID
		var oldCreatedAt time.Time
		err := tx.QueryRow(ctx, `SELECT device_channel_id,resolution,agent_device_id,actor_user_id,created_at FROM mdm_correlation_resolutions WHERE idempotency_digest=$1`, digest[:]).Scan(&oldChannel, &oldResolution, &oldAgent, &oldActor, &oldCreatedAt)
		if err == nil {
			if err := authorize(); err != nil {
				return err
			}
			if oldChannel != deviceChannelID || oldActor != actor || !sameAgent(oldAgent, agentDeviceID) {
				return ErrConflict
			}
			answer = resolutionProjection(oldResolution, oldCreatedAt)
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// Serialise all manual resolutions so two binds cannot both pass the
		// duplicate-agent check before either inserts its correlation row.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.correlation.resolutions.v1',0))`); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT true FROM mdm_devices WHERE device_channel_id=$1 FOR UPDATE`, deviceChannelID).Scan(&exists); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		// Neither the endpoint nor channel acquisition may wait while the
		// resolution and device locks are held. Re-read competing links below.
		if err := mdm.LockCorrelationChange(ctx, tx, deviceChannelID, agentDeviceID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTupleMismatch
			}
			var postgresError *pgconn.PgError
			if errors.Is(err, mdm.ErrTargetMutationSetChanged) || errors.As(err, &postgresError) && postgresError.Code == "55P03" {
				return store.ExpectedRollback(errRaced)
			}
			return ErrUnavailable
		}
		// A browser reviewer can be limited to groups. An agent grant
		// requires a live Owner, who is always fleet-wide. authorize
		// locks that issuer through commit, so a scheduled group refresh
		// can proceed while the agent records its resolution.
		if !delegated {
			held, err := secrettarget.TryGroupDelivery(ctx, tx)
			if err != nil {
				return err
			}
			if !held {
				return store.ExpectedRollback(errRaced)
			}
		}
		if err := authorize(); err != nil {
			return err
		}
		principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, actor, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		accessActor := auth.Actor{Principal: principal, TokenUse: session.AgentUseID()}
		qualified, err := auth.QualifyForList(ctx, tx, accessActor, auth.CapabilityOperation("deviceread.correlation.resolve", authz.DeviceGroupsManage))
		if err != nil {
			return ErrForbidden
		}
		// A link chooses the source of rule facts. A static scope also
		// admits the enrolments linked to its current endpoints.
		var restricted bool
		if err := tx.QueryRow(ctx, `SELECT public.access_restricted($1::uuid,$2::uuid[],false,NULL::uuid[]) AND EXISTS(
 SELECT 1 FROM public.access_rows($1::uuid,$2::uuid[],false,NULL::uuid[]) a
 JOIN device_groups g ON g.id=a.group_id
 WHERE NOT a.fleet AND (EXISTS(SELECT FROM device_group_rules r WHERE r.group_id=g.id)
 OR EXISTS(SELECT FROM device_group_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision
 AND (m.endpoint_id=$3 OR m.endpoint_id IN (SELECT agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id=$4)))))`, actor, qualified, agentDeviceID, deviceChannelID).Scan(&restricted); err != nil {
			return err
		}
		if restricted {
			return ErrForbidden
		}
		if expected != nil {
			if err := checkReviewedLink(ctx, tx, deviceChannelID, expected, agentDeviceID); err != nil {
				return err
			}
		}
		// This timestamp orders durable resolutions by their serialized effects.
		// A transaction may have waited on its digest lock after the authority
		// clock read, while another resolution committed for this channel.
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		status, confidence, resolution := "uncorrelated", "none", "unbind"
		if agentDeviceID != nil {
			var duplicate bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_agent_device_correlations WHERE agent_device_id=$1 AND device_channel_id<>$2)`, *agentDeviceID, deviceChannelID).Scan(&duplicate); err != nil {
				return err
			}
			if duplicate {
				return ErrAgentAlreadyCorrelated
			}
			var serial *string
			if err := tx.QueryRow(ctx, `SELECT serial_number FROM mdm_devices WHERE device_channel_id=$1`, deviceChannelID).Scan(&serial); err != nil {
				return ErrUnavailable
			}
			serials := appendLinkSerial(nil, serial)
			if len(serials) == 0 {
				return ErrTupleMismatch
			}
			devices, err := readMDMDevices(ctx, tx, service.maximumItems, serials)
			if err != nil {
				return err
			}
			agents, err := readAgentDevices(ctx, tx, service.maximumItems, serials)
			if err != nil {
				return err
			}
			if !slices.Contains(mdm.CorrelationCandidates(devices, agents)[deviceChannelID], *agentDeviceID) {
				return ErrTupleMismatch
			}
			status, confidence, resolution = "verified", "verified", "bind"
		}
		// A live, unwithdrawn pairing already binds this endpoint to this
		// channel. Confirming the same bind keeps its occurrence marker, so
		// the next reconciliation still sees the Owner's paired decision.
		paired := false
		if agentDeviceID != nil {
			links, err := readerCorrelations(ctx, tx, agentDeviceID, 1)
			if err != nil {
				return err
			}
			paired = links[*agentDeviceID].paired == deviceChannelID
		}
		projection := mdm.AgentDeviceCorrelation{DeviceChannelID: deviceChannelID, Status: status, Confidence: confidence}
		if agentDeviceID != nil {
			projection.AgentDeviceID = *agentDeviceID
		}
		evidence, encoded, digestEvidence, err := correlationEvidence(projection)
		if err != nil {
			return err
		}
		if paired {
			tag, err := tx.Exec(ctx, `UPDATE mdm_agent_device_correlations SET evaluated_at=GREATEST(evaluated_at,$3) WHERE device_channel_id=$1 AND agent_device_id=$2 AND status='verified'`, deviceChannelID, *agentDeviceID, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrUnavailable
			}
			// The private marker has no identity tuple to disclose.
			evidence = CorrelationEvidence{Basis: "current-correlation-evaluation", Tuple: "unavailable"}
		} else if _, err := tx.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8) ON CONFLICT(device_channel_id) DO UPDATE SET agent_device_id=EXCLUDED.agent_device_id,status=EXCLUDED.status,confidence=EXCLUDED.confidence,evidence=EXCLUDED.evidence,evidence_digest=EXCLUDED.evidence_digest,evaluated_at=EXCLUDED.evaluated_at`, uuid.New(), deviceChannelID, agentDeviceID, status, confidence, string(encoded), digestEvidence[:], now); err != nil {
			return err
		}
		if service.userEnrolment && agentDeviceID != nil && !delegated {
			if err := assignSignedInCustodian(ctx, tx, deviceChannelID, *agentDeviceID, now); err != nil {
				return err
			}
		}
		resolutionID := uuid.New()
		if delegated {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_correlation_resolutions(id,device_channel_id,agent_device_id,resolution,actor_user_id,agent_use_id,idempotency_digest,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, resolutionID, deviceChannelID, agentDeviceID, resolution, actor, session.AgentGrant.UseID, digest[:], now); err != nil {
				return err
			}
			if err := auth.RecordAgentResource(ctx, tx, resolutionID.String()); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `INSERT INTO mdm_correlation_resolutions(id,device_channel_id,agent_device_id,resolution,actor_user_id,actor_session_id,idempotency_digest,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, resolutionID, deviceChannelID, agentDeviceID, resolution, actor, sessionID, digest[:], now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind) VALUES('correlation_resolution')`); err != nil {
			return err
		}
		entry, err := audit.NewMDMCorrelationResolved(actor.String(), resolutionID.String(), resolution, now)
		if err != nil {
			return err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		answer = Correlation{Status: status, Confidence: confidence, Evidence: evidence, EvaluatedAt: now}
		return nil
	})
	return answer, err
}
func sameAgent(left, right *uuid.UUID) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}
func resolutionProjection(resolution string, occurredAt time.Time) Correlation {
	// A replay returns the resolution's stable state even if an automatic pass
	// has since refreshed its observed correlation. No new effect is written.
	status, confidence := "uncorrelated", "none"
	if resolution == "bind" {
		status, confidence = "verified", "verified"
	}
	evidence, _, _, _ := correlationEvidence(mdm.AgentDeviceCorrelation{Status: status, Confidence: confidence})
	return Correlation{Status: status, Confidence: confidence, Evidence: evidence, EvaluatedAt: occurredAt.UTC()}
}
