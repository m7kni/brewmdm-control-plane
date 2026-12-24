package managedscript

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery/deliveryorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ReconcileScriptReadiness returns only committed state. An ambiguous acknowledgement
// must be resolved by inspecting again, not by retrying the same acknowledgement.
func (ingress *Ingress) ReconcileScriptReadiness(ctx context.Context, token endpoint.SessionTokenDigest, in ReadinessInput) (ReadinessResult, error) {
	if ingress == nil || ingress.pool == nil || ctx == nil {
		return ReadinessResult{}, ErrUnavailable
	}
	if len(token) != sha256.Size || in.InstanceID == uuid.Nil || in.DeviceID == uuid.Nil || in.BindingGeneration == uuid.Nil {
		return ReadinessResult{}, ErrUnauthorized
	}
	var result ReadinessResult
	err := store.WithTx(ctx, ingress.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		session, err := deviceauthority.ResolveActiveSession(ctx, tx, token)
		if errors.Is(err, deviceauthority.ErrUnauthorized) {
			return ErrUnauthorized
		}
		if err != nil {
			return ErrUnavailable
		}
		if _, _, err := deliveryorigin.Validate(in.AgentOrigin); err != nil || session.DeviceID != in.DeviceID.String() {
			return ErrUnauthorized
		}
		// ResolveActiveSession already holds the endpoint lock. The instance and
		// first-bound origin are migration-owned, read-only for the application.
		var verified bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
   SELECT FROM managed_endpoints e CROSS JOIN brewmdm_instance_identity i
   WHERE e.id=$1 AND e.platform='macos' AND i.singleton AND i.instance_id=$2 AND i.agent_origin=$3
  )`, in.DeviceID, in.InstanceID, in.AgentOrigin).Scan(&verified); err != nil {
			return ErrUnavailable
		}
		if !verified {
			return ErrUnauthorized
		}
		sessionID, err := canonicalid.Read(session.ID)
		if err != nil {
			return ErrUnavailable
		}
		result, err = reconcileLockedReadiness(ctx, tx, in, sessionID)
		return err
	})
	if err != nil {
		return ReadinessResult{}, err
	}
	return result, nil
}

func inspectionDigest(in ReadinessInput, sessionID, inspectionID uuid.UUID) []byte {
	h := sha256.New()
	h.Write([]byte("brewmdm.script-readiness.inspect\x00"))
	for _, id := range [...]uuid.UUID{in.InstanceID, in.DeviceID, sessionID, in.BindingGeneration, inspectionID} {
		h.Write(id[:])
	}
	h.Write([]byte(in.AgentOrigin))
	return h.Sum(nil)
}

func reconcileLockedReadiness(ctx context.Context, tx pgx.Tx, in ReadinessInput, sessionID uuid.UUID) (ReadinessResult, error) {
	var acknowledged, refused bool
	var publication *uuid.UUID
	var digest []byte
	var result ReadinessResult
	err := tx.QueryRow(ctx, `SELECT first_acknowledged_at IS NOT NULL, publication_id, refused_at IS NOT NULL,
  COALESCE(reason,''), inspection_digest FROM public.managed_script_readiness
  WHERE device_id=$1 AND instance_id=$2 FOR UPDATE`, in.DeviceID, in.InstanceID).
		Scan(&acknowledged, &publication, &refused, &result.Reason, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		if in.Operation == "acknowledge" {
			return ReadinessResult{}, ErrConflict
		}
		return ReadinessResult{State: "unknown"}, nil
	}
	if err != nil {
		return ReadinessResult{}, ErrUnavailable
	}
	if refused {
		if in.Operation == "acknowledge" {
			return ReadinessResult{}, ErrConflict
		}
		return ReadinessResult{State: "refused", Reason: result.Reason}, nil
	}
	result.State = "pending"
	if acknowledged {
		if publication == nil || *publication == uuid.Nil {
			return ReadinessResult{}, ErrUnavailable
		}
		result.State, result.PublicationID = "eligible", *publication
	}
	switch in.Operation {
	case "inspect":
		id, err := uuid.NewRandom()
		if err != nil {
			return ReadinessResult{}, ErrUnavailable
		}
		tag, err := tx.Exec(ctx, `UPDATE public.managed_script_readiness SET inspection_digest=$3
   WHERE device_id=$1 AND instance_id=$2 AND refused_at IS NULL`, in.DeviceID, in.InstanceID, inspectionDigest(in, sessionID, id))
		if err != nil || tag.RowsAffected() != 1 {
			return ReadinessResult{}, ErrUnavailable
		}
		result.InspectionID = id
		return result, nil
	case "acknowledge":
		if in.InspectionID == uuid.Nil || in.PublicationID == uuid.Nil || !bytes.Equal(digest, inspectionDigest(in, sessionID, in.InspectionID)) {
			return ReadinessResult{}, ErrConflict
		}
		// Only a current inspection can turn a publication mismatch into a
		// permanent refusal. A stale acknowledgement must leave no trace.
		if acknowledged && result.PublicationID != in.PublicationID {
			return refuseReadiness(ctx, tx, in, result, "history-invalid")
		}
		tag, err := tx.Exec(ctx, `UPDATE public.managed_script_readiness SET inspection_digest=NULL,
   first_acknowledged_at=COALESCE(first_acknowledged_at,clock_timestamp()),
   publication_id=COALESCE(publication_id,$4), reason=NULL, changed_at=clock_timestamp()
   WHERE device_id=$1 AND instance_id=$2 AND inspection_digest=$3 AND refused_at IS NULL
   AND (publication_id IS NULL OR publication_id=$4)`, in.DeviceID, in.InstanceID, digest, in.PublicationID)
		if err != nil {
			return ReadinessResult{}, ErrUnavailable
		}
		if tag.RowsAffected() != 1 {
			return ReadinessResult{}, ErrConflict
		}
		return ReadinessResult{State: "eligible", PublicationID: in.PublicationID}, nil
	case "refuse":
		return refuseReadiness(ctx, tx, in, result, in.Reason)
	default:
		return ReadinessResult{}, ErrInvalid
	}
}

func refuseReadiness(ctx context.Context, tx pgx.Tx, in ReadinessInput, result ReadinessResult, reason string) (ReadinessResult, error) {
	switch reason {
	case "storage-unavailable":
		result.Reason = reason
	case "history-invalid", "history-missing":
		result = ReadinessResult{State: "refused", Reason: reason}
	default:
		return ReadinessResult{}, ErrInvalid
	}
	tag, err := tx.Exec(ctx, `UPDATE public.managed_script_readiness SET inspection_digest=NULL, reason=$3,
  refused_at=CASE WHEN $3='storage-unavailable' THEN NULL ELSE clock_timestamp() END, changed_at=clock_timestamp()
  WHERE device_id=$1 AND instance_id=$2 AND refused_at IS NULL`, in.DeviceID, in.InstanceID, reason)
	if err != nil || tag.RowsAffected() != 1 {
		return ReadinessResult{}, ErrUnavailable
	}
	return result, nil
}
