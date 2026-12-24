package adebridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

type serialTuple struct{ server, serial string }

func serialKey(value serialTuple) (string, error) {
	if !exactASCII(value.server, 255) || !exactASCII(value.serial, 127) {
		return "", refused(obs.CauseADEEnrolBridgePrecondition)
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode([2]string{value.server, value.serial}); err != nil {
		return "", refused(obs.CauseADEEnrolBridgePrecondition)
	}
	return "brewmdm.mdm-ade-bridge-serial/v1:" + string(bytes.TrimSuffix(buffer.Bytes(), []byte{'\n'})), nil
}

// lockPending implements only the allocated pending suffix. It does not prove
// that a caller acquired the earlier channel, lineage or resource prefix.
func lockPending(ctx context.Context, tx pgx.Tx, serials []serialTuple, udids []string) error {
	if !validOperation(ctx, tx) {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	serialSet := make(map[string]bool)
	udidSet := make(map[string]bool)
	for _, value := range serials {
		key, err := serialKey(value)
		if err != nil {
			return err
		}
		serialSet[key] = true
	}
	for _, value := range udids {
		if !exactASCII(value, 255) {
			return refused(obs.CauseADEEnrolBridgePrecondition)
		}
		udidSet["brewmdm.mdm-ade-bridge-udid/v1:"+value] = true
	}
	// Validate the complete set before locking, then serial tuples before global
	// UDIDs. Sorting includes exact JSON escapes, not delimiter-joined aliases.
	for _, set := range []map[string]bool{serialSet, udidSet} {
		keys := make([]string, 0, len(set))
		for key := range set {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key); err != nil {
				return refused(obs.CauseADEEnrolBridgeLockUnavailable)
			}
		}
	}
	return nil
}

func insertEvent(ctx context.Context, tx pgx.Tx, p projection, kind string) error {
	return insertEventDetail(ctx, tx, p, kind, eventDetail{})
}

func insertEventDetail(ctx context.Context, tx pgx.Tx, p projection, kind string, detail eventDetail) error {
	var previous *int64
	if p.revision > 1 {
		v := p.revision - 1
		previous = &v
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,previous_revision,kind,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,occurred_at,renewal_certificate_sha256,successor_challenge_sha256,retirement_id,reason,rts_handoff_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, p.challenge[:], p.revision, previous, kind, p.state, p.initial, p.current, p.channel, p.actual, p.updated, detail.renewal, detail.successor, detail.retirement, detail.reason, detail.handoff)
	return err
}

func sameProjection(ctx context.Context, tx pgx.Tx, expected projection) bool {
	var actual projection
	actual.challenge = expected.challenge
	if tx.QueryRow(ctx, `SELECT revision,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,updated_at FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, expected.challenge[:]).Scan(&actual.revision, &actual.state, &actual.initial, &actual.current, &actual.channel, &actual.actual, &actual.updated) != nil {
		return false
	}
	return equalProjection(actual, expected)
}

func equalProjection(left, right projection) bool {
	return left.challenge == right.challenge && left.revision == right.revision && left.state == right.state && bytes.Equal(left.initial, right.initial) && bytes.Equal(left.current, right.current) && samePointer(left.channel, right.channel) && samePointer(left.actual, right.actual) && left.updated.Equal(right.updated)
}

// lockedOrigin is SQL state only; even a FOR UPDATE read cannot establish the
// caller's earlier channel/lineage prefix, outer ownership or output authority.
type lockedOrigin struct {
	origin     origin
	projection projection
}

func readOrigin(ctx context.Context, tx pgx.Tx, challenge [32]byte, lock bool) (*lockedOrigin, error) {
	result := &lockedOrigin{}
	result.origin.challenge, result.projection.challenge = challenge, challenge
	query := `SELECT p.server_id,p.credential_reference,p.credential_version::text,p.intended_profile_uuid,p.serial_number,p.claimed_udid,p.rights_mask,p.reserved_at,p.pending_deadline,
	 b.revision,b.state,b.initial_certificate_sha256,b.current_certificate_sha256,b.device_channel_id,b.actual_enrolment_id,b.updated_at
	 FROM mdm_ade_profile_provenance p JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256,server_id,serial_number,claimed_udid)
	 WHERE p.challenge_sha256=$1 AND p.signer_policy_id='brewmdm.ade.machineinfo.signed-claim-lineage.v1'`
	if lock {
		query += ` FOR UPDATE OF b`
	}
	o, p := &result.origin, &result.projection
	if tx.QueryRow(ctx, query, challenge[:]).Scan(&o.server, &o.reference, &o.version, &o.profile, &o.serial, &o.udid, &o.rights, &o.reserved, &o.deadline, &p.revision, &p.state, &p.initial, &p.current, &p.channel, &p.actual, &p.updated) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	return result, nil
}

func equalOrigin(left, right origin) bool {
	return left.challenge == right.challenge && left.server == right.server && left.reference == right.reference && left.version == right.version && left.profile == right.profile && left.serial == right.serial && left.udid == right.udid && left.rights == right.rights && left.reserved.Equal(right.reserved) && left.deadline.Equal(right.deadline)
}

func advanceProjection(ctx context.Context, tx pgx.Tx, before, after projection, kind string) error {
	return advanceEvent(ctx, tx, before, after, kind, eventDetail{})
}

func advanceEvent(ctx context.Context, tx pgx.Tx, before, after projection, kind string, detail eventDetail) error {
	if before.challenge != after.challenge || after.revision != before.revision+1 || !sameProjection(ctx, tx, before) {
		return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	if insertEventDetail(ctx, tx, after, kind, detail) != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	result, err := tx.Exec(ctx, `UPDATE mdm_ade_enrolment_bridges SET revision=$3,state=$4,initial_certificate_sha256=$5,current_certificate_sha256=$6,device_channel_id=$7,actual_enrolment_id=$8,updated_at=$9 WHERE challenge_sha256=$1 AND revision=$2`, before.challenge[:], before.revision, after.revision, after.state, after.initial, after.current, after.channel, after.actual, after.updated)
	if err != nil || result.RowsAffected() != 1 {
		return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	return nil
}

type issuedIdentity struct {
	certificate *x509.Certificate
}

func (i *issuedIdentity) currentAt(now time.Time) bool {
	return i != nil && i.certificate != nil && !now.Before(i.certificate.NotBefore) && now.Before(i.certificate.NotAfter)
}

// The supplied digest must identify the actual persisted DER and same challenge,
// not just an association or a certificate name. It takes no row/advisory lock;
// the final caller must already cover its relation/row/selector waiting edges.
func readIssuedIdentity(ctx context.Context, tx pgx.Tx, o origin, p projection) (*issuedIdentity, error) {
	var der []byte
	var expires time.Time
	if tx.QueryRow(ctx, `SELECT i.certificate_der,i.expires_at FROM mdm_scep_identities i
	 JOIN mdm_issued_profile_identities link USING(certificate_sha256)
	 JOIN mdm_scep_challenges s ON s.digest=link.challenge_sha256
	 JOIN mdm_issued_profile_rights r ON r.challenge_sha256=link.challenge_sha256
	 WHERE i.certificate_sha256=$1 AND link.challenge_sha256=$2 AND i.revoked_at IS NULL
	 AND i.device_channel_id IS NOT DISTINCT FROM $3::varchar AND s.consumed_at IS NOT NULL
	 AND s.expires_at=$4 AND r.rights_mask=$5 AND r.issued_at=$6`, p.current, o.challenge[:], p.channel, o.deadline, o.rights, o.reserved).Scan(&der, &expires) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	certificate, err := x509.ParseCertificate(der)
	digest := sha256.Sum256(der)
	if err != nil || !bytes.Equal(digest[:], p.current) || !expires.Equal(certificate.NotAfter) {
		return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	return &issuedIdentity{certificate: certificate}, nil
}

// All lifecycle entries run AFTER the caller's channel/complete sorted lineage/
// target prefix. Discovery is a hint; changing it refuses rather than acquiring
// an earlier lock after this pending suffix. These are not outer-owner proofs.
func (c *BridgeCore) lifecycleOrigin(ctx context.Context, tx pgx.Tx, challenge [32]byte, channel string) (*lockedOrigin, error) {
	hint, err := readOrigin(ctx, tx, challenge, false)
	if err != nil || hint.origin.udid != channel {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	if lockPending(ctx, tx, []serialTuple{{hint.origin.server, hint.origin.serial}}, []string{hint.origin.udid}) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeLockUnavailable)
	}
	locked, err := c.requireOriginLocked(ctx, tx, challenge, channel)
	if err != nil || !equalOrigin(hint.origin, locked.origin) || !equalProjection(hint.projection, locked.projection) {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	return locked, nil
}

func (c *BridgeCore) requireOriginLocked(ctx context.Context, tx pgx.Tx, challenge [32]byte, channel string) (*lockedOrigin, error) {
	l, err := readOrigin(ctx, tx, challenge, true)
	if err != nil || l.origin.udid != channel || l.projection.channel == nil || *l.projection.channel != channel {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	return l, nil
}

func originForSigner(ctx context.Context, tx pgx.Tx, signer [32]byte) (*lockedOrigin, error) {
	var digest []byte
	if tx.QueryRow(ctx, `SELECT challenge_sha256 FROM mdm_issued_profile_identities WHERE certificate_sha256=$1`, signer[:]).Scan(&digest) != nil || len(digest) != sha256.Size {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	return readOrigin(ctx, tx, [32]byte(digest), false)
}

// boundTuple verifies historical H against the CURRENT device generation and
// exact-one current association. Immutable origin alone is never live authority.
// Callers retain their original initial/maintenance/terminal classification.
func boundTuple(ctx context.Context, tx pgx.Tx, l *lockedOrigin, signer [32]byte) (*issuedIdentity, uuid.UUID, error) {
	var generation uuid.UUID
	p, o := l.projection, l.origin
	if p.channel == nil || *p.channel != o.udid || !bytes.Equal(p.current, signer[:]) {
		return nil, generation, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	i, err := readIssuedIdentity(ctx, tx, o, p)
	if err != nil {
		return nil, generation, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	if tx.QueryRow(ctx, `SELECT h.authentication_generation
	 FROM mdm_ade_bridge_authentications h JOIN mdm_devices d ON d.device_channel_id=h.device_channel_id AND d.authentication_generation=h.authentication_generation
	 JOIN mdm_certificate_auth_associations a ON a.device_channel_id=d.device_channel_id AND a.certificate_sha256=$2
	 WHERE h.challenge_sha256=$1 AND h.certificate_sha256=$3 AND h.device_channel_id=$4
	 AND (d.serial_number IS NULL OR d.serial_number='' OR d.serial_number=$5)
	 AND (SELECT count(*) FROM mdm_certificate_auth_associations WHERE device_channel_id=$4)=1
	 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=$4)
	 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=$1)
	 AND NOT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE (claimed_udid=$4 OR (server_id=$6 AND serial_number=$5)) AND (server_id<>$6 OR serial_number<>$5 OR claimed_udid<>$4))`, o.challenge[:], signer[:], p.initial, o.udid, o.serial, o.server).Scan(&generation) != nil || generation == uuid.Nil {
		return nil, generation, refused(obs.CauseADEEnrolBridgeDeviceRetired)
	}
	return i, generation, nil
}

func activeEnrolment(ctx context.Context, tx pgx.Tx, l *lockedOrigin, id uuid.UUID) bool {
	var valid bool
	return id != uuid.Nil && tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments n JOIN mdm_issued_access_rights r ON r.enrolment_id=n.id
	 WHERE n.id=$1 AND n.device_channel_id=$2 AND n.normalised_id=$2 AND n.user_channel_id IS NULL AND n.enrolment_type='device' AND n.enabled AND NOT n.checked_out AND r.rights_mask=$3)
	 AND NOT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE state='active' AND challenge_sha256<>$4 AND (device_channel_id=$2 OR claimed_udid=$2 OR (server_id=$5 AND serial_number=$6)))`, id, l.origin.udid, l.origin.rights, l.origin.challenge[:], l.origin.server, l.origin.serial).Scan(&valid) == nil && valid
}

func candidateOrigins(ctx context.Context, tx pgx.Tx, server, serial, udid string, lock bool) ([]*lockedOrigin, error) {
	rows, err := tx.Query(ctx, `SELECT challenge_sha256 FROM mdm_ade_enrolment_bridges WHERE (server_id=$1 AND serial_number=$2) OR claimed_udid=$3 ORDER BY challenge_sha256`, server, serial, udid)
	if err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	var digests [][32]byte
	for rows.Next() {
		var d []byte
		if rows.Scan(&d) != nil || len(d) != 32 {
			rows.Close()
			return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
		digests = append(digests, [32]byte(d))
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	result := make([]*lockedOrigin, 0, len(digests))
	for _, d := range digests {
		l, e := readOrigin(ctx, tx, d, lock)
		if e != nil {
			return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
		}
		result = append(result, l)
	}
	return result, nil
}
func otherCandidates(ctx context.Context, tx pgx.Tx, o origin) ([]projection, error) {
	set, err := candidateOrigins(ctx, tx, o.server, o.serial, o.udid, false)
	if err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	result := make([]projection, 0, len(set))
	for _, l := range set {
		if l.origin.challenge != o.challenge {
			result = append(result, l.projection)
		}
	}
	return result, nil
}
func sameCandidateSet(ctx context.Context, tx pgx.Tx, o origin, expected []projection) bool {
	actual, err := candidateOrigins(ctx, tx, o.server, o.serial, o.udid, false)
	if err != nil || len(actual) != len(expected) {
		return false
	}
	sort.Slice(expected, func(i, j int) bool { return bytes.Compare(expected[i].challenge[:], expected[j].challenge[:]) < 0 })
	for i, l := range actual {
		if !equalProjection(l.projection, expected[i]) {
			return false
		}
	}
	return true
}

func observedSerialMatches(ctx context.Context, tx pgx.Tx, o origin) bool {
	var conflict bool
	return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_devices WHERE device_channel_id=$1 AND serial_number IS NOT NULL AND serial_number<>'' AND serial_number<>$2)`, o.udid, o.serial).Scan(&conflict) == nil && !conflict
}

func recheckReplacementPostimages(ctx context.Context, tx pgx.Tx, op *initialOperation) bool {
	if op.newAuthentication && op.expected.state == "authenticated" {
		var inconsistent bool
		if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1 AND (enabled OR checked_out OR token_update_tally<>0 OR topic IS NOT NULL OR push_magic IS NOT NULL OR token_hex IS NOT NULL))
		 OR EXISTS(SELECT 1 FROM mdm_issued_access_rights r JOIN mdm_enrolments n ON n.id=r.enrolment_id WHERE n.device_channel_id=$1)
		 OR EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_enrolments n ON n.id=q.enrolment_id WHERE n.device_channel_id=$1)
		 OR EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='bootstrap')`, op.origin.udid).Scan(&inconsistent) != nil || inconsistent {
			return false
		}
	}
	for _, old := range op.replaced {
		if old.before.actual == nil {
			return false
		}
		var valid bool
		if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_issued_access_rights_archive WHERE enrolment_id=$1 AND certificate_sha256=$2 AND challenge_sha256=$3 AND rights_mask=$4 AND issued_at=$5)
		 AND NOT EXISTS(SELECT 1 FROM mdm_scep_identities i JOIN mdm_issued_profile_identities p USING(certificate_sha256) WHERE p.challenge_sha256=$3 AND i.revoked_at IS NULL)
		 AND NOT EXISTS(SELECT 1 FROM mdm_certificate_auth_associations a JOIN mdm_issued_profile_identities p USING(certificate_sha256) WHERE a.device_channel_id=$6 AND p.challenge_sha256=$3)
		 AND NOT EXISTS(SELECT 1 FROM mdm_issued_access_rights WHERE enrolment_id=$1)
		 AND EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1 AND device_channel_id=$6 AND normalised_id=$6 AND user_channel_id IS NULL AND enrolment_type='device' AND NOT enabled AND NOT checked_out AND token_update_tally=0 AND topic IS NULL AND push_magic IS NULL AND token_hex IS NULL)`, *old.before.actual, old.before.current, old.origin.challenge[:], old.origin.rights, old.issuedAt, old.origin.udid).Scan(&valid) != nil || !valid {
			return false
		}
		var post *projection
		for i := range op.other {
			if op.other[i].challenge == old.origin.challenge {
				post = &op.other[i]
			}
		}
		if post == nil || post.state != "superseded" {
			return false
		}
		reason := "replacement"
		if !sameEvent(ctx, tx, *post, "superseded", eventDetail{successor: op.origin.challenge[:], reason: &reason}) {
			return false
		}
	}
	return true
}

func samePointer[T comparable](left, right *T) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}
