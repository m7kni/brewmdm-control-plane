package adebridge

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/authenticatemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func NewBridgeCore(preparation *ade.CredentialPreparation, verifier *machineinfo.Verifier) (*BridgeCore, error) {
	if preparation == nil || preparation.InstanceID() == "" || verifier == nil || verifier.PolicyID() != "brewmdm.ade.machineinfo.signed-claim-lineage.v1" {
		return nil, refused(obs.CauseADEEnrolBridgePrecondition)
	}
	c := &BridgeCore{preparation: preparation, verifier: verifier, initial: make(map[initialKey]*initialOperation)}
	c.owner = c
	return c, nil
}

// MatchesPool compares constructor identity only, without preparing resources.
func (c *BridgeCore) MatchesPool(pool *pgxpool.Pool) bool {
	return c.configured() && pool != nil && c.preparation.MatchesConfiguration(pool, c.preparation.InstanceID())
}

func (c *BridgeCore) MatchesPreparation(preparation *ade.CredentialPreparation) bool {
	return c.configured() && preparation != nil && c.preparation == preparation
}

func (c *BridgeCore) MatchesVerifier(verifier *machineinfo.Verifier) bool {
	return c.configured() && verifier != nil && c.verifier == verifier
}

// BeginReservation discovers retained candidates and takes any needed channel/
// sorted lineage prefix BEFORE ADE resources. It never takes an earlier lock
// after the suffix. The issuer may then reserve only a FRESH unpublished lineage.
// It must be the transaction's first lock: it opens with the sync-state fence,
// which queues behind a waiting sync writer.
func (c *BridgeCore) BeginReservation(ctx context.Context, tx pgx.Tx, prepared *ade.PreparedCredential, claims machineinfo.VerifiedClaims, intendedProfile string) (*Reservation, error) {
	if c.enter(ctx, tx) != nil || !c.preparation.OwnsPrepared(prepared) || !exactASCII(intendedProfile, 255) {
		return nil, refused(obs.CauseADEEnrolBridgePrecondition)
	}
	if err := c.verifier.Recheck(ctx, claims); err != nil {
		return nil, machineInfoRecheckRefused(err)
	}
	other, err := c.beginPendingReservation(ctx, tx, prepared, claims.Serial(), claims.UDID(), intendedProfile)
	if err != nil {
		// Keep the inner refusal so its site names the check that fired.
		return nil, err
	}
	facts := prepared.Facts()
	// Open the complete fixed reservation/final-tail relation set now. These are
	// observations, not grants. Missing schema fails closed, not a manual route.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM mdm_ade_profile_provenance LIMIT 0;
	 SELECT 1 FROM mdm_ade_bridge_events LIMIT 0;
	 SELECT 1 FROM mdm_ade_bridge_admissions LIMIT 0;
	 SELECT 1 FROM mdm_retired_profile_lineages LIMIT 0;
	 SELECT 1 FROM mdm_scep_challenges LIMIT 0;
	 SELECT 1 FROM mdm_issued_profile_rights LIMIT 0`); err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeSchemaUnavailable)
	}
	if prepared.CompareHeldResources(ctx, tx) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeRecheck)
	}
	if err := c.verifier.Recheck(ctx, claims); err != nil {
		return nil, machineInfoRecheckRefused(err)
	}
	if _, err := currentAssignment(ctx, tx, prepared, claims.Serial(), intendedProfile); err != nil {
		return nil, err
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || !now.Before(facts.ExpiresAt) {
		return nil, refused(obs.CauseADEEnrolBridgeExpired)
	}
	r := &Reservation{core: c, ctx: ctx, tx: tx, prepared: prepared, claims: claims, profile: intendedProfile, cleanup: other}
	r.owner = r
	return r, nil
}

// RecordReservation stores provenance for the already reserved opaque challenge.
// Its success is provisional; only the issuer's confirmed outer Commit may
// permit profile delivery. A rejected/used reservation cannot be retried.
func (c *BridgeCore) RecordReservation(ctx context.Context, tx pgx.Tx, r *Reservation, challenge [32]byte, rights int, issuedAt time.Time) error {
	if c.enter(ctx, tx) != nil || r == nil || r.owner != r || r.core != c || r.ctx != ctx || r.tx != tx || !c.preparation.OwnsPrepared(r.prepared) || challenge == [32]byte{} || !r.used.CompareAndSwap(false, true) {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	if r.prepared.CompareHeldResources(ctx, tx) != nil {
		return refused(obs.CauseADEEnrolBridgeRecheck)
	}
	if err := c.verifier.Recheck(ctx, r.claims); err != nil {
		return machineInfoRecheckRefused(err)
	}
	facts := r.prepared.Facts()
	var storedRights int
	var storedIssued, deadline, now time.Time
	if tx.QueryRow(ctx, `SELECT p.rights_mask,p.issued_at,s.expires_at,clock_timestamp() FROM mdm_issued_profile_rights p JOIN mdm_scep_challenges s ON s.digest=p.challenge_sha256 WHERE p.challenge_sha256=$1 AND s.consumed_at IS NULL`, challenge[:]).Scan(&storedRights, &storedIssued, &deadline, &now) != nil || rights != storedRights || !issuedAt.Equal(storedIssued) || storedIssued.After(now) || !now.Before(deadline) || !now.Before(facts.ExpiresAt) {
		return refused(obs.CauseADEEnrolBridgeExpired)
	}
	// The immutable SCEP deadline is authoritative here. Its lifetime and the
	// persistence constraint must be qualified against the root-owned limits;
	// this package does not invent or duplicate a numeric lifetime.
	evidence, err := currentAssignment(ctx, tx, r.prepared, r.claims.Serial(), r.profile)
	if err != nil {
		return err
	}
	metadata, err := json.Marshal(r.claims.Metadata())
	if err != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	proof := r.claims.Evidence()
	o := origin{challenge: challenge, server: facts.ServerID, reference: facts.Reference, version: facts.Version, profile: r.profile, serial: r.claims.Serial(), udid: r.claims.UDID(), rights: rights, reserved: storedIssued, deadline: deadline}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, challenge[:], o.server, o.reference, o.version, o.profile, o.serial, o.udid, proof.PolicyID, proof.CMSDigest[:], proof.SignerDigest[:], proof.AnchorDigest[:], metadata, rights, storedIssued, deadline); err != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	post := projection{challenge: challenge, revision: 1, state: "reserved", updated: storedIssued}
	if err = insertEvent(ctx, tx, post, "reserved"); err != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,updated_at) VALUES($1,$2,$3,$4,1,'reserved',$5)`, challenge[:], o.server, o.serial, o.udid, storedIssued); err != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	if err = insertAdmission(ctx, tx, o, post.revision, evidence, facts.ExpiresAt, now); err != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	claims := r.claims
	return c.remember(ctx, tx, &initialOperation{prepared: r.prepared, origin: o, expected: post, claims: &claims, other: r.cleanup})
}

// RecheckInitial is the last, read-only authority tail after deferred validation.
// It retains the operation's original initial classification even after an own
// active write. It neither proves savepoint lock survival nor owns Commit.
func (c *BridgeCore) RecheckInitial(ctx context.Context, tx pgx.Tx, prepared *ade.PreparedCredential, challenge [32]byte) error {
	if c.enter(ctx, tx) != nil || !c.preparation.OwnsPrepared(prepared) {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	key := initialKey{ctx, tx, challenge}
	c.mu.Lock()
	op := c.initial[key]
	c.mu.Unlock()
	if op == nil || op.prepared != prepared {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	// All intended DML, audits and tentative output construction belong BEFORE
	// this call. Keep constraints immediate. After the final time observation,
	// the only permitted production operation is the owned outer Commit.
	if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return refused(obs.CauseADEEnrolBridgeSchemaUnavailable)
	}
	if prepared.CompareHeldResources(ctx, tx) != nil {
		return refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	facts := prepared.Facts()
	if facts.ServerID != op.origin.server || facts.Reference != op.origin.reference || facts.Version != op.origin.version {
		return refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	if _, err := currentAssignment(ctx, tx, prepared, op.origin.serial, op.origin.profile); err != nil {
		return err
	}
	if !sameProjection(ctx, tx, op.expected) {
		return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	for _, other := range op.other {
		if !sameProjection(ctx, tx, other) {
			return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
		}
		if other.state == "expired" {
			var live bool
			if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_scep_identities i JOIN mdm_issued_profile_identities p USING(certificate_sha256) WHERE p.challenge_sha256=$1 AND i.revoked_at IS NULL)`, other.challenge[:]).Scan(&live) != nil || live {
				return refused(obs.CauseADEEnrolBridgePendingUnresolved)
			}
		}
	}
	if !sameCandidateSet(ctx, tx, op.origin, append(append([]projection(nil), op.other...), op.expected)) {
		return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	if op.claims != nil {
		if err := c.verifier.Recheck(ctx, *op.claims); err != nil {
			return machineInfoRecheckRefused(err)
		}
	}
	var denied bool
	if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=$1) OR EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=$2)`, op.origin.udid, challenge[:]).Scan(&denied) != nil || denied {
		return refused(obs.CauseADEEnrolBridgeDeviceRetired)
	}
	var signer *issuedIdentity
	if len(op.expected.current) != 0 {
		var err error
		signer, err = readIssuedIdentity(ctx, tx, op.origin, op.expected)
		if err != nil {
			return refused(obs.CauseADEEnrolBridgeStateUnavailable)
		}
		if op.expected.channel != nil {
			if len(op.expected.current) != 32 {
				return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
			}
			var generation uuid.UUID
			if _, generation, err = boundTuple(ctx, tx, &lockedOrigin{origin: op.origin, projection: op.expected}, [32]byte(op.expected.current)); err != nil || op.priorGeneration != nil && generation == *op.priorGeneration {
				return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
			}
			if op.expected.state == "active" && (op.expected.actual == nil || !activeEnrolment(ctx, tx, &lockedOrigin{origin: op.origin, projection: op.expected}, *op.expected.actual)) {
				return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
			}
		}
	}
	if !recheckReplacementPostimages(ctx, tx, op) {
		return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || now.Before(op.origin.reserved) || !now.Before(op.origin.deadline) || !now.Before(facts.ExpiresAt) || signer != nil && !signer.currentAt(now) {
		return refused(obs.CauseADEEnrolBridgeExpired)
	}
	return nil
}

// AcceptIssued records only the provisional bridge postimage. The SCEP owner
// must consume the challenge and insert the exact certificate/link in this SAME
// outer transaction, then call RecheckInitial before committing. This method
// cannot sign, return a certificate, or make an unconfirmed commit deliverable.
func (c *BridgeCore) AcceptIssued(ctx context.Context, tx pgx.Tx, prepared *ade.PreparedCredential, challenge [32]byte, certificate [32]byte) error {
	if c.enter(ctx, tx) != nil || !c.preparation.OwnsPrepared(prepared) || challenge == [32]byte{} || certificate == [32]byte{} {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	// Discovery is only a hint. The supplied transaction's lifecycle owner must
	// already hold the exact challenge lineage, without acquiring a channel
	// after the ADE suffix. No observation here is a lock/ownership receipt.
	hint, err := readOrigin(ctx, tx, challenge, false)
	if err != nil || hint.projection.state != "reserved" || len(hint.projection.initial) != 0 {
		return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	if prepared.CompareResources(ctx, tx) != nil {
		return refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	facts := prepared.Facts()
	if facts.ServerID != hint.origin.server || facts.Reference != hint.origin.reference || facts.Version != hint.origin.version {
		return refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	if _, err = adesync.ReadBridgeAssignment(ctx, tx, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}, hint.origin.serial, hint.origin.profile); err != nil {
		return refused(assignmentCause(err))
	}
	if lockPending(ctx, tx, []serialTuple{{hint.origin.server, hint.origin.serial}}, []string{hint.origin.udid}) != nil {
		return refused(obs.CauseADEEnrolBridgeLockUnavailable)
	}
	locked, err := readOrigin(ctx, tx, challenge, true)
	if err != nil || !equalOrigin(hint.origin, locked.origin) || !equalProjection(hint.projection, locked.projection) {
		return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	// Open the final-tail relations before tentative writes/constraint flush.
	// The fixed selector also rejects unconsumed-challenge/link substitution.
	var valid bool
	if tx.QueryRow(ctx, `SELECT EXISTS(
	 SELECT 1 FROM mdm_issued_profile_rights r JOIN mdm_scep_challenges s ON s.digest=r.challenge_sha256
	 WHERE r.challenge_sha256=$1 AND r.rights_mask=$2 AND r.issued_at=$3 AND s.expires_at=$4 AND s.consumed_at IS NULL)
	 AND NOT EXISTS(SELECT 1 FROM mdm_issued_profile_identities WHERE challenge_sha256=$1)
	 AND NOT EXISTS(SELECT 1 FROM mdm_scep_identities WHERE certificate_sha256=$5)
	 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=$1)
	 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=$6)
	 AND NOT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE (claimed_udid=$6 OR (server_id=$7 AND serial_number=$8)) AND (server_id<>$7 OR serial_number<>$8 OR claimed_udid<>$6))`, challenge[:], locked.origin.rights, locked.origin.reserved, locked.origin.deadline, certificate[:], locked.origin.udid, locked.origin.server, locked.origin.serial).Scan(&valid) != nil || !valid {
		return refused(obs.CauseADEEnrolBridgeDeviceRetired)
	}
	evidence, err := currentAssignment(ctx, tx, prepared, locked.origin.serial, locked.origin.profile)
	if err != nil || prepared.CompareHeldResources(ctx, tx) != nil {
		return refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || now.Before(locked.origin.reserved) || !now.Before(locked.origin.deadline) || !now.Before(facts.ExpiresAt) {
		return refused(obs.CauseADEEnrolBridgeExpired)
	}
	other, err := otherCandidates(ctx, tx, locked.origin)
	if err != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	post := locked.projection
	post.revision++
	post.initial = append([]byte(nil), certificate[:]...)
	post.current = append([]byte(nil), certificate[:]...)
	post.updated = now
	if err = advanceProjection(ctx, tx, locked.projection, post, "issued"); err != nil {
		return writeRefusal(err)
	}
	if insertAdmission(ctx, tx, locked.origin, post.revision, evidence, facts.ExpiresAt, now) != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	return c.remember(ctx, tx, &initialOperation{prepared: prepared, origin: locked.origin, expected: post, other: other})
}

// Authenticate consumes the ACTUAL raw request through the accepted leaf before
// any authority DML. Its disposition is provisional: the pool-owned check-in
// adapter must perform native lifecycle writes and actual RETURNING-derived H,
// then the appropriate final tail and known outer Commit. It is no DTO grant.
func (c *BridgeCore) Authenticate(ctx context.Context, tx pgx.Tx, p *ade.PreparedCredential, certificate [32]byte, plainUDID string, raw []byte) (AuthDisposition, error) {
	if c.enter(ctx, tx) != nil || certificate == [32]byte{} || !exactASCII(plainUDID, 255) {
		return "", refused(obs.CauseADEEnrolBridgePrecondition)
	}
	hint, err := originForSigner(ctx, tx, certificate)
	if err != nil || hint.origin.udid != plainUDID {
		return "", refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	identity, err := authenticatemessage.Decode(raw, hint.origin.udid)
	if err != nil || identity.UDID != hint.origin.udid || identity.SerialNumber != nil && *identity.SerialNumber != hint.origin.serial || !observedSerialMatches(ctx, tx, hint.origin) {
		return "", refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	if hint.projection.state == "active" {
		if !bytes.Equal(hint.projection.current, certificate[:]) {
			return c.acceptActiveRenewalLocked(ctx, tx, certificate, plainUDID, raw)
		}
		l, e := c.lifecycleOrigin(ctx, tx, hint.origin.challenge, plainUDID)
		if e != nil || !equalOrigin(l.origin, hint.origin) || !equalProjection(l.projection, hint.projection) || !observedSerialMatches(ctx, tx, l.origin) {
			return "", refused(obs.CauseADEEnrolBridgeCandidatesChanged)
		}
		if c.RecheckActive(ctx, tx, certificate, plainUDID) != nil {
			return "", refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
		return AuthRetryNoop, nil
	}
	if hint.projection.state != "reserved" && hint.projection.state != "authenticated" || !bytes.Equal(hint.projection.current, certificate[:]) || !bytes.Equal(hint.projection.initial, certificate[:]) || !c.preparation.OwnsPrepared(p) {
		return "", refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	candidates, err := candidateOrigins(ctx, tx, hint.origin.server, hint.origin.serial, hint.origin.udid, false)
	if err != nil {
		return "", refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	if p.CompareResources(ctx, tx) != nil {
		return "", refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	facts := p.Facts()
	if facts.ServerID != hint.origin.server || facts.Reference != hint.origin.reference || facts.Version != hint.origin.version {
		return "", refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	if _, err = adesync.ReadBridgeAssignment(ctx, tx, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}, hint.origin.serial, hint.origin.profile); err != nil {
		return "", refused(assignmentCause(err))
	}
	if lockPending(ctx, tx, []serialTuple{{hint.origin.server, hint.origin.serial}}, []string{hint.origin.udid}) != nil {
		return "", refused(obs.CauseADEEnrolBridgeLockUnavailable)
	}
	locked, err := candidateOrigins(ctx, tx, hint.origin.server, hint.origin.serial, hint.origin.udid, true)
	if err != nil || !equalOrigins(candidates, locked) {
		return "", refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	var l *lockedOrigin
	var oldActive *lockedOrigin
	for _, candidate := range locked {
		if candidate.origin.server != hint.origin.server || candidate.origin.serial != hint.origin.serial || candidate.origin.udid != hint.origin.udid {
			return "", refused(obs.CauseADEEnrolBridgeCandidatesChanged)
		}
		if candidate.origin.challenge == hint.origin.challenge {
			l = candidate
			continue
		}
		switch candidate.projection.state {
		case "reserved", "authenticated":
			return "", refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		case "active":
			if oldActive != nil || hint.projection.state != "reserved" {
				return "", refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
			}
			oldActive = candidate
		}
	}
	if l == nil || !equalOrigin(l.origin, hint.origin) || !equalProjection(l.projection, hint.projection) || !observedSerialMatches(ctx, tx, l.origin) {
		return "", refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	certificateState, err := readIssuedIdentity(ctx, tx, l.origin, l.projection)
	if err != nil {
		return "", refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	var denied bool
	if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=$1) OR EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=$2)`, plainUDID, l.origin.challenge[:]).Scan(&denied) != nil || denied {
		return "", refused(obs.CauseADEEnrolBridgeDeviceRetired)
	}
	if l.projection.state == "authenticated" {
		if _, _, err = boundTuple(ctx, tx, l, certificate); err != nil {
			return "", refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
		other, e := otherCandidates(ctx, tx, l.origin)
		if e != nil {
			return "", refused(obs.CauseADEEnrolBridgeStateUnavailable)
		}
		if c.remember(ctx, tx, &initialOperation{prepared: p, origin: l.origin, expected: l.projection, other: other}) != nil || c.RecheckInitial(ctx, tx, p, l.origin.challenge) != nil {
			return "", refused(obs.CauseADEEnrolBridgeOperationDuplicated)
		}
		return AuthRetryNoop, nil
	}
	// Open/capture pre-mutation dependencies before native generation rotation.
	// This negative witness is NOT a replacement for the producer's H INSERT
	// carrying its actual local UPDATE RETURNING result in this transaction.
	var prior *uuid.UUID
	if tx.QueryRow(ctx, `SELECT (SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1)`, plainUDID).Scan(&prior) != nil {
		return "", refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	var replaced []replacement
	var oldSigner *issuedIdentity
	if oldActive != nil {
		if len(oldActive.projection.current) != 32 || oldActive.projection.actual == nil {
			return "", refused(obs.CauseADEEnrolBridgeCandidatesChanged)
		}
		oldSigner, _, err = boundTuple(ctx, tx, oldActive, [32]byte(oldActive.projection.current))
		if err != nil || !activeEnrolment(ctx, tx, oldActive, *oldActive.projection.actual) {
			return "", refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
		var issued time.Time
		if tx.QueryRow(ctx, `SELECT issued_at FROM mdm_issued_access_rights WHERE enrolment_id=$1 AND rights_mask=$2`, *oldActive.projection.actual, oldActive.origin.rights).Scan(&issued) != nil {
			return "", refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
		replaced = append(replaced, replacement{origin: oldActive.origin, before: oldActive.projection, issuedAt: issued})
	}
	// Open the archive final-tail relation before any deferred flush. Native
	// archive/revoke/disable/association/H writes are the OWNER's next stage.
	if _, err = tx.Exec(ctx, `SELECT 1 FROM mdm_issued_access_rights_archive LIMIT 0; SELECT 1 FROM mdm_enrolment_queue LIMIT 0; SELECT 1 FROM mdm_device_escrow LIMIT 0; SELECT 1 FROM mdm_ade_bridge_authentications LIMIT 0; SELECT 1 FROM mdm_certificate_auth_associations LIMIT 0; SELECT 1 FROM mdm_enrolments LIMIT 0`); err != nil {
		return "", refused(obs.CauseADEEnrolBridgeSchemaUnavailable)
	}
	evidence, err := currentAssignment(ctx, tx, p, l.origin.serial, l.origin.profile)
	if err != nil || p.CompareHeldResources(ctx, tx) != nil {
		return "", refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || !certificateState.currentAt(now) || oldSigner != nil && !oldSigner.currentAt(now) || now.Before(l.origin.reserved) || !now.Before(l.origin.deadline) || !now.Before(facts.ExpiresAt) {
		return "", refused(obs.CauseADEEnrolBridgeExpired)
	}
	if err = prepareMigration(ctx, tx, l.origin, evidence); err != nil {
		return "", err
	}
	other := make([]projection, 0, len(locked)-1)
	for _, candidate := range locked {
		if candidate.origin.challenge == l.origin.challenge {
			continue
		}
		post := candidate.projection
		if candidate == oldActive {
			post.revision++
			post.state = "superseded"
			post.updated = now
			reason := "replacement"
			if advanceEvent(ctx, tx, candidate.projection, post, "superseded", eventDetail{successor: append([]byte(nil), l.origin.challenge[:]...), reason: &reason}) != nil {
				return "", refused(obs.CauseADEEnrolBridgeStateUnavailable)
			}
		}
		other = append(other, post)
	}
	post := l.projection
	post.revision++
	post.state = "authenticated"
	post.channel = &plainUDID
	post.updated = now
	if err = advanceProjection(ctx, tx, l.projection, post, "authenticated"); err != nil {
		return "", writeRefusal(err)
	}
	if insertAdmission(ctx, tx, l.origin, post.revision, evidence, facts.ExpiresAt, now) != nil {
		return "", refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	if c.remember(ctx, tx, &initialOperation{prepared: p, origin: l.origin, expected: post, other: other, priorGeneration: prior, replaced: replaced, newAuthentication: true}) != nil {
		return "", refused(obs.CauseADEEnrolBridgeOperationDuplicated)
	}
	return AuthNew, nil
}

// Activate accepts only the actual upsert-returned plain-device UUID in this
// transaction. The token/rights/escrow producer owns those writes and Commit.
func (c *BridgeCore) Activate(ctx context.Context, tx pgx.Tx, prepared *ade.PreparedCredential, certificate [32]byte, deviceChannel string, actualID uuid.UUID) error {
	if c.enter(ctx, tx) != nil || certificate == [32]byte{} || !exactASCII(deviceChannel, 255) || actualID == uuid.Nil {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	hint, err := originForSigner(ctx, tx, certificate)
	if err != nil || hint.origin.udid != deviceChannel {
		return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	if hint.projection.state == "active" {
		if hint.projection.actual == nil || *hint.projection.actual != actualID || !bytes.Equal(hint.projection.current, certificate[:]) {
			return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
		}
		c.mu.Lock()
		initial := c.initial[initialKey{ctx, tx, hint.origin.challenge}]
		c.mu.Unlock()
		if initial != nil {
			return c.RecheckInitial(ctx, tx, prepared, hint.origin.challenge)
		}
		return c.RecheckActive(ctx, tx, certificate, deviceChannel)
	}
	if hint.projection.state != "authenticated" || !c.preparation.OwnsPrepared(prepared) || prepared.CompareResources(ctx, tx) != nil {
		return refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	facts := prepared.Facts()
	if facts.ServerID != hint.origin.server || facts.Reference != hint.origin.reference || facts.Version != hint.origin.version {
		return refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	if _, err = adesync.ReadBridgeAssignment(ctx, tx, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}, hint.origin.serial, hint.origin.profile); err != nil {
		return refused(assignmentCause(err))
	}
	l, err := c.lifecycleOrigin(ctx, tx, hint.origin.challenge, deviceChannel)
	if err != nil || !equalProjection(l.projection, hint.projection) || !equalOrigin(l.origin, hint.origin) {
		return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	signer, generation, err := boundTuple(ctx, tx, l, certificate)
	if err != nil || !activeEnrolment(ctx, tx, l, actualID) {
		return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	evidence, err := currentAssignment(ctx, tx, prepared, l.origin.serial, l.origin.profile)
	if err != nil || prepared.CompareHeldResources(ctx, tx) != nil {
		return refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || !signer.currentAt(now) || now.Before(l.origin.reserved) || !now.Before(l.origin.deadline) || !now.Before(facts.ExpiresAt) {
		return refused(obs.CauseADEEnrolBridgeExpired)
	}
	other, err := otherCandidates(ctx, tx, l.origin)
	if err != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	post := l.projection
	post.revision++
	post.state = "active"
	post.actual = &actualID
	post.updated = now
	if err = advanceProjection(ctx, tx, l.projection, post, "activated"); err != nil {
		return writeRefusal(err)
	}
	if insertAdmission(ctx, tx, l.origin, post.revision, evidence, facts.ExpiresAt, now) != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	if err = activateMigration(ctx, tx, l.origin, evidence, generation, actualID, now); err != nil {
		return err
	}
	return c.remember(ctx, tx, &initialOperation{prepared: prepared, origin: l.origin, expected: post, other: other})
}

// This private non-claims stage is exercised from persisted preconditions only.
// BeginReservation must first recheck its real original verifier claims.
func (c *BridgeCore) beginPendingReservation(ctx context.Context, tx pgx.Tx, p *ade.PreparedCredential, serial, udid, profile string) ([]projection, error) {
	if c.enter(ctx, tx) != nil || !c.preparation.OwnsPrepared(p) || !exactASCII(serial, 127) || !exactASCII(udid, 255) || !exactASCII(profile, 255) {
		return nil, refused(obs.CauseADEEnrolBridgePrecondition)
	}
	facts := p.Facts()
	// The sync-state fence is this transaction's first lock, before the
	// channel, lineage and ADE credential locks, as in every other bridge
	// reader (BMC-0338). Taking it through the fair gate queues the
	// reservation behind a waiting sync or assignment writer instead of
	// overtaking it, so overlapping reservations cannot starve that writer
	// (BMC-0340); being first, it holds nothing while it queues. The
	// assignment read below then finds the row already held.
	if adesync.HoldBridgeAssignmentFence(ctx, tx, facts.ServerID) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeLockUnavailable)
	}
	hints, err := candidateOrigins(ctx, tx, facts.ServerID, serial, udid, false)
	if err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	for _, h := range hints {
		if h.origin.server != facts.ServerID || h.origin.serial != serial || h.origin.udid != udid {
			return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
		}
	}
	// Existing lineages can be touched only after their earlier lifecycle locks.
	// Changed discovery after the suffix refuses; never lock a new lineage late.
	if len(hints) > 0 {
		if mdmboundary.LockDeviceChannel(ctx, tx, udid) != nil {
			return nil, refused(obs.CauseADEEnrolBridgeLockUnavailable)
		}
		for _, h := range hints {
			if mdmboundary.LockProfileLineage(ctx, tx, h.origin.challenge[:]) != nil {
				return nil, refused(obs.CauseADEEnrolBridgeLockUnavailable)
			}
		}
	}
	if p.CompareResources(ctx, tx) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeResourcesChanged)
	}
	if _, err = adesync.ReadBridgeAssignment(ctx, tx, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}, serial, profile); err != nil {
		return nil, refused(assignmentCause(err))
	}
	if lockPending(ctx, tx, []serialTuple{{facts.ServerID, serial}}, []string{udid}) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeLockUnavailable)
	}
	locked, err := candidateOrigins(ctx, tx, facts.ServerID, serial, udid, true)
	if err != nil || !equalOrigins(hints, locked) {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	var retired bool
	if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=$1)`, udid).Scan(&retired) != nil || retired {
		return nil, refused(obs.CauseADEEnrolBridgeDeviceRetired)
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || !now.Before(facts.ExpiresAt) {
		return nil, refused(obs.CauseADEEnrolBridgeExpired)
	}
	result := make([]projection, 0, len(locked))
	for _, l := range locked {
		post := l.projection
		if post.state == "reserved" || post.state == "authenticated" {
			if now.Before(l.origin.reserved) {
				return nil, refused(obs.CauseADEEnrolBridgeExpired)
			}
			reason := ""
			switch {
			case !now.Before(l.origin.deadline):
				reason = "deadline"
			case l.origin.version != facts.Version:
				reason = "credential-version"
			case l.origin.profile != profile:
				reason = "eligibility-lost"
			default:
				return nil, refused(obs.CauseADEEnrolBridgePendingUnresolved)
			}
			// A DIFFERENT intended profile is dead only because the complete
			// qualified reader above proved this new exact profile current under
			// the same fence. A generic reader/SQL error never authorizes cleanup.
			if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=$1)`, l.origin.challenge[:]).Scan(&retired) != nil || retired {
				return nil, refused(obs.CauseADEEnrolBridgeDeviceRetired)
			}
			// Revoke ONLY unactivated pending identities. A contradictory enabled
			// channel means the earlier lifecycle classification is incomplete;
			// refuse rather than destroy possible active authority as cleanup.
			var activated bool
			if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_issued_profile_identities p JOIN mdm_scep_identities i USING(certificate_sha256) JOIN mdm_enrolments n ON n.device_channel_id=i.device_channel_id WHERE p.challenge_sha256=$1 AND n.enabled)`, l.origin.challenge[:]).Scan(&activated) != nil || activated {
				return nil, refused(obs.CauseADEEnrolBridgePendingUnresolved)
			}
			post.revision++
			post.state = "expired"
			post.updated = now
			if advanceEvent(ctx, tx, l.projection, post, "expired", eventDetail{reason: &reason}) != nil {
				return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
			}
			if _, err = tx.Exec(ctx, `UPDATE mdm_scep_identities i SET revoked_at=$2 FROM mdm_issued_profile_identities p WHERE p.certificate_sha256=i.certificate_sha256 AND p.challenge_sha256=$1 AND i.revoked_at IS NULL`, l.origin.challenge[:], now); err != nil {
				return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
			}
		}
		result = append(result, post)
	}
	return result, nil
}

func currentAssignment(ctx context.Context, tx pgx.Tx, prepared *ade.PreparedCredential, serial, profile string) (assignmentEvidence, error) {
	var e assignmentEvidence
	facts := prepared.Facts()
	observation, err := adesync.ReadBridgeAssignmentHeld(ctx, tx, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}, serial, profile)
	if err != nil {
		return e, refused(assignmentCause(err))
	}
	if observation.MigrationDeadline != nil && !observation.MigrationProfileHolds {
		return e, refused(obs.CauseADEEnrolBridgeAssignmentEvidence)
	}
	e.observation = observation
	// Read identities from the exact fenced projection qualified by the shared
	// predicate. This does not implement a second eligibility predicate. The
	// immutable receipt and unique (intent,serial) edge bind the admission row.
	err = tx.QueryRow(ctx, `SELECT envelope.envelope_revision,head.receipt_id::text,a.intent_id::text,r.assignment_receipt_id
	 FROM instance_dek_envelopes envelope
	 JOIN mdm_ade_bridge_readbacks head ON head.server_id=$1 AND head.serial_number=$3
	 JOIN mdm_ade_profile_assignments a ON a.server_id=head.server_id AND a.serial_number=head.serial_number AND a.profile_uuid=$4 AND a.credential_version=$2
	 JOIN mdm_ade_bridge_assignment_receipts r ON r.intent_id=a.intent_id AND r.serial_number=a.serial_number
	 WHERE envelope.singleton`, facts.ServerID, facts.Version, serial, profile).Scan(&e.envelope, &e.readback, &e.intent, &e.receipt)
	if err != nil {
		return assignmentEvidence{}, refused(obs.CauseADEEnrolBridgeAssignmentEvidence)
	}
	return e, nil
}

func insertAdmission(ctx context.Context, tx pgx.Tx, o origin, revision int64, e assignmentEvidence, expires, checked time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO mdm_ade_bridge_admissions(challenge_sha256,revision,envelope_revision,credential_expires_at,receipt_id,baseline_receipt_id,readback_receipt_id,assignment_intent_id,assignment_receipt_id,sync_started_at,sync_completed_at,checked_at)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, o.challenge[:], revision, e.envelope, expires, e.observation.ReceiptID, e.observation.BaselineReceiptID, e.readback, e.intent, e.receipt, e.observation.SyncStartedAt, e.observation.SyncCompletedAt, checked)
	return err
}
