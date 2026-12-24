package adebridge

import (
	"bytes"
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func (c *BridgeCore) CheckOut(ctx context.Context, tx pgx.Tx, signerDER []byte, channel string) (*Maintenance, error) {
	if c.enter(ctx, tx) != nil || !exactASCII(channel, 255) {
		return nil, refused(obs.CauseADEEnrolBridgePrecondition)
	}
	return c.checkoutLocked(ctx, tx, signerDER, channel)
}
func (c *BridgeCore) checkoutLocked(ctx context.Context, tx pgx.Tx, signerDER []byte, channel string) (*Maintenance, error) {
	_, signer, err := parsedCertificate(signerDER)
	if err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	hint, err := originForSigner(ctx, tx, signer)
	if err != nil || hint.projection.state != "active" && hint.projection.state != "authenticated" {
		return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	l, err := c.lifecycleOrigin(ctx, tx, hint.origin.challenge, channel)
	if err != nil || !equalOrigin(l.origin, hint.origin) || !equalProjection(l.projection, hint.projection) {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	certificate, _, err := boundTuple(ctx, tx, l, signer)
	if err != nil || !bytes.Equal(certificate.certificate.Raw, signerDER) {
		return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	id, enabled, checked, err := checkoutSelection(ctx, tx, channel)
	if err != nil || checked {
		return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	if l.projection.state == "active" {
		if id == nil || l.projection.actual == nil || *id != *l.projection.actual || !enabled || !activeEnrolment(ctx, tx, l, *id) {
			return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
		}
	} else {
		var other bool
		if l.projection.actual != nil || enabled || tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled) OR EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE state='active' AND claimed_udid=$1)`, channel).Scan(&other) != nil || other {
			return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || !certificate.currentAt(now) {
		return nil, refused(obs.CauseADEEnrolBridgeExpired)
	}
	if id != nil {
		result, e := tx.Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,updated_at=$3 WHERE id=$1 AND normalised_id=$2 AND device_channel_id=$2 AND user_channel_id IS NULL AND enrolment_type='device' AND NOT checked_out`, *id, channel, now)
		if e != nil || result.RowsAffected() != 1 {
			return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
	}
	post := l.projection
	post.revision++
	post.state = "checked-out"
	post.updated = now
	reason := "signed-checkout"
	detail := eventDetail{reason: &reason}
	if advanceEvent(ctx, tx, l.projection, post, "checked-out", detail) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	m := c.maintenance(ctx, tx, "checked-out", l, post)
	m.detail = detail
	m.signer = signer
	m.signerDER = append([]byte(nil), signerDER...)
	m.enrolment = id
	return m, nil
}

func checkoutSelection(ctx context.Context, tx pgx.Tx, channel string) (*uuid.UUID, bool, bool, error) {
	rows, err := tx.Query(ctx, `SELECT id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,checked_out FROM mdm_enrolments WHERE normalised_id=$1 OR (device_channel_id=$1 AND user_channel_id IS NULL) ORDER BY id`, channel)
	if err != nil {
		return nil, false, false, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	defer rows.Close()
	var chosen *uuid.UUID
	var enabled, checked bool
	for rows.Next() {
		var id uuid.UUID
		var normal, device, kind string
		var user *string
		if chosen != nil || rows.Scan(&id, &normal, &device, &user, &kind, &enabled, &checked) != nil || normal != channel || device != channel || user != nil || kind != "device" {
			return nil, false, false, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
		chosen = &id
	}
	if rows.Err() != nil {
		return nil, false, false, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	return chosen, enabled, checked, nil
}
func checkoutPostimage(ctx context.Context, tx pgx.Tx, m *Maintenance) bool {
	id, enabled, checked, err := checkoutSelection(ctx, tx, m.origin.udid)
	if err != nil || !samePointer(id, m.enrolment) || enabled {
		return false
	}
	if id == nil {
		return m.before.actual == nil
	}
	var exact bool
	return checked && tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1 AND token_update_tally=0 AND topic IS NULL AND push_magic IS NULL AND token_hex IS NULL AND updated_at=$2)
 AND ($3::uuid IS NULL OR EXISTS(SELECT 1 FROM mdm_issued_access_rights WHERE enrolment_id=$3 AND rights_mask=$4))`, *id, m.expected[0].updated, m.before.actual, m.origin.rights).Scan(&exact) == nil && exact
}

// RetirementLineages discovers a COMPLETE set, including unissued reservations
// and retained history. It grants nothing and acquires no row/advisory locks.
// The native owner retains its existing cardinality bound; no set is truncated.
func (c *BridgeCore) RetirementLineages(ctx context.Context, tx pgx.Tx, channel string) ([][32]byte, error) {
	if c.enter(ctx, tx) != nil || !exactASCII(channel, 255) {
		return nil, refused(obs.CauseADEEnrolBridgePrecondition)
	}
	rows, err := tx.Query(ctx, `SELECT digest FROM (
 SELECT p.challenge_sha256 digest FROM mdm_ade_profile_provenance p LEFT JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256) WHERE p.claimed_udid=$1 OR b.device_channel_id=$1
 UNION SELECT p.challenge_sha256 FROM mdm_issued_profile_identities p JOIN mdm_scep_identities i USING(certificate_sha256) WHERE i.device_channel_id=$1 OR EXISTS(SELECT 1 FROM mdm_certificate_auth_associations a WHERE a.device_channel_id=$1 AND a.certificate_sha256=i.certificate_sha256)
 UNION SELECT a.challenge_sha256 FROM mdm_issued_access_rights_archive a JOIN mdm_enrolments e ON e.id=a.enrolment_id WHERE e.device_channel_id=$1
 ) complete_set
 WHERE NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages retired JOIN mdm_device_channel_reinstatements reinstated ON reinstated.retirement_id=retired.retirement_id WHERE retired.challenge_sha256=complete_set.digest)
 ORDER BY digest`, channel)
	if err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	defer rows.Close()
	result := make([][32]byte, 0)
	for rows.Next() {
		var digest []byte
		if rows.Scan(&digest) != nil || len(digest) != 32 {
			return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
		result = append(result, [32]byte(digest))
	}
	if rows.Err() != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	return result, nil
}
func sameLineages(left, right [][32]byte) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func (c *BridgeCore) Retire(ctx context.Context, tx pgx.Tx, retirement uuid.UUID, channel string, lineages [][32]byte) (*Maintenance, error) {
	if c.enter(ctx, tx) != nil || retirement == uuid.Nil || !exactASCII(channel, 255) {
		return nil, refused(obs.CauseADEEnrolBridgePrecondition)
	}
	return c.retireLocked(ctx, tx, retirement, channel, lineages)
}
func (c *BridgeCore) retireLocked(ctx context.Context, tx pgx.Tx, retirement uuid.UUID, channel string, lineages [][32]byte) (*Maintenance, error) {
	// Actor, channel, sorted complete lineage and physical target locks belong to
	// the native retirement owner BEFORE this suffix. A receipt is no actor grant.
	before, err := c.RetirementLineages(ctx, tx, channel)
	if err != nil || !sameLineages(before, lineages) || len(lineages) == 0 {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	origins, err := channelOrigins(ctx, tx, channel, false)
	if err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	serials := make([]serialTuple, 0, len(origins))
	udids := []string{channel}
	for _, l := range origins {
		serials = append(serials, serialTuple{l.origin.server, l.origin.serial})
		udids = append(udids, l.origin.udid)
	}
	if lockPending(ctx, tx, serials, udids) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeLockUnavailable)
	}
	after, err := c.RetirementLineages(ctx, tx, channel)
	if err != nil || !sameLineages(before, after) {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	locked, err := channelOrigins(ctx, tx, channel, true)
	if err != nil || !equalOrigins(origins, locked) {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	receipt, err := retirementReceipt(ctx, tx, retirement, channel, lineages)
	if err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeExpired)
	}
	m := &Maintenance{core: c, ctx: ctx, tx: tx, kind: "retired", origin: origin{udid: channel}, lineages: append([][32]byte(nil), lineages...), receipt: receipt}
	m.owner = m
	reason := "owner-retirement"
	m.detail = eventDetail{retirement: &retirement, reason: &reason}
	for _, l := range locked {
		switch l.projection.state {
		case "reserved", "authenticated", "active":
			post := l.projection
			post.revision++
			post.state = "retired"
			post.updated = now
			if advanceEvent(ctx, tx, l.projection, post, "retired", m.detail) != nil {
				return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
			}
			m.expected = append(m.expected, post)
		}
	}
	context.AfterFunc(ctx, func() { m.closed.Store(true) })
	return m, nil
}

func channelOrigins(ctx context.Context, tx pgx.Tx, channel string, lock bool) ([]*lockedOrigin, error) {
	rows, err := tx.Query(ctx, `SELECT challenge_sha256 FROM mdm_ade_enrolment_bridges WHERE device_channel_id=$1 OR claimed_udid=$1 ORDER BY challenge_sha256`, channel)
	if err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	var digests [][32]byte
	for rows.Next() {
		var b []byte
		if rows.Scan(&b) != nil || len(b) != 32 {
			rows.Close()
			return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
		digests = append(digests, [32]byte(b))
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
func equalOrigins(a, b []*lockedOrigin) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !equalOrigin(a[i].origin, b[i].origin) || !equalProjection(a[i].projection, b[i].projection) {
			return false
		}
	}
	return true
}
func retirementReceipt(ctx context.Context, tx pgx.Tx, id uuid.UUID, channel string, lineages [][32]byte) (string, error) {
	digests := make([][]byte, len(lineages))
	for i, d := range lineages {
		digests[i] = append([]byte(nil), d[:]...)
	}
	var receipt string
	if tx.QueryRow(ctx, `SELECT to_jsonb(r)::text FROM mdm_enrolment_retirement_receipts r JOIN mdm_retired_device_channels c ON c.retirement_id=r.id AND c.device_channel_id=r.device_channel_id AND c.retired_at=r.retired_at
 JOIN mdm_enrolments n ON n.id=r.target_enrolment_id AND n.device_channel_id=r.device_channel_id
 WHERE r.id=$1 AND r.device_channel_id=$2 AND r.lineage_count=cardinality($3::bytea[])
 AND NOT EXISTS(SELECT 1 FROM unnest($3::bytea[]) d WHERE NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages l WHERE l.challenge_sha256=d AND l.retirement_id=r.id AND l.retired_at=r.retired_at))
 AND (SELECT count(*) FROM mdm_retired_profile_lineages WHERE retirement_id=r.id)=r.lineage_count`, id, channel, digests).Scan(&receipt) != nil {
		return "", refused(obs.CauseADEEnrolBridgeDeviceRetired)
	}
	return receipt, nil
}
func (c *BridgeCore) recheckRetirement(ctx context.Context, tx pgx.Tx, m *Maintenance) error {
	if m.detail.retirement == nil {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	lineages, err := c.RetirementLineages(ctx, tx, m.origin.udid)
	if err != nil || !sameLineages(lineages, m.lineages) {
		return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	receipt, err := retirementReceipt(ctx, tx, *m.detail.retirement, m.origin.udid, lineages)
	if err != nil || receipt != m.receipt {
		return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	var live bool
	if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE (claimed_udid=$1 OR device_channel_id=$1) AND state IN ('reserved','authenticated','active'))`, m.origin.udid).Scan(&live) != nil || live {
		return refused(obs.CauseADEEnrolBridgePendingUnresolved)
	}
	// Fresh native actor authority, archive/disable/queue/audit and outer Commit
	// remain the owner’s obligations. This checks no actor or delivery permission.
	return nil
}
