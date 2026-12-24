package adebridge

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// SupersedeForProfileReturn ends an active bridge before the successor's
// Authenticate rotates the generation. The signed check-in transaction owns
// the channel, both lineages and the target, and rolls back both or neither.
func (c *BridgeCore) SupersedeForProfileReturn(ctx context.Context, tx pgx.Tx, id uuid.UUID, channel string, signer [32]byte) error {
	if c.enter(ctx, tx) != nil {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	var challenge, certificate []byte
	var enrolment, generation uuid.UUID
	err := tx.QueryRow(ctx, `SELECT h.predecessor_ade_challenge_sha256,h.predecessor_certificate_sha256,h.predecessor_enrolment_id,h.predecessor_authentication_generation
 FROM mdm_rts_successor_handoffs h JOIN mdm_issued_profile_identities i ON i.challenge_sha256=h.successor_challenge_sha256
 WHERE h.id=$1 AND h.device_channel_id=$2 AND h.mode='profile' AND h.state='delivered' AND i.certificate_sha256=$3 AND h.successor_certificate_sha256 IS NULL AND h.expires_at>clock_timestamp() FOR UPDATE OF h`, id, channel, signer[:]).Scan(&challenge, &certificate, &enrolment, &generation)
	if err != nil || len(challenge) != 32 || len(certificate) != 32 {
		return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	l, err := c.lifecycleOrigin(ctx, tx, [32]byte(challenge), channel)
	if err != nil || l.projection.state != "active" || l.projection.actual == nil || *l.projection.actual != enrolment || !activeEnrolment(ctx, tx, l, enrolment) {
		return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	_, prior, err := boundTuple(ctx, tx, l, [32]byte(certificate))
	if err != nil || prior != generation {
		return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	post := l.projection
	post.revision++
	post.state = "superseded"
	post.updated = now
	reason := "rts-profile-transition"
	return advanceEvent(ctx, tx, l.projection, post, "superseded", eventDetail{handoff: &id, reason: &reason})
}
