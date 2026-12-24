package aderead

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"time"

	"github.com/jackc/pgx/v5"
)

type lineage struct {
	challenge, current, der                          []byte
	channel, actual                                  *string
	server, serial, udid, state, version, profile    string
	reserved, deadline, updated                      time.Time
	expiry                                           *time.Time
	origin, issued, bound, enabled, observedConflict bool
}

// projection is one serial's enrolment. The channel of an active enrolment finds
// its agent and never leaves this package. A serial that cannot be projected
// keeps its own error, so a filter that stops before it is not refused.
type projection struct {
	Enrollment
	channel string
	err     error
}

// needsAssignment marks a pending lineage that waits for its assignment check.
const needsAssignment = "needs-assignment"

// enrollments projects each serial, in order, without its agent.
// This is a non-authorizing projection of persisted lineage, not a copy of the
// core's private operation handles or retained-lock/outer-commit guarantees.
func (s *Service) enrollments(ctx context.Context, snap *snapshot, serials []string) ([]projection, error) {
	if len(serials) == 0 {
		return nil, nil
	}
	lineages, err := s.lineages(ctx, snap, serials)
	if err != nil {
		return nil, err
	}
	out, states := make([]projection, len(serials)), make([][]string, len(serials))
	pending, active := []assignment{}, [][]byte{}
	for i, serial := range serials {
		for _, l := range lineages[serial] {
			state, err := qualification(snap, l)
			if err != nil {
				out[i].err = err
				break
			}
			states[i] = append(states[i], state)
			if state == needsAssignment {
				pending = append(pending, assignment{serial: l.serial, profile: l.profile})
			}
			if state == "active" && l.server == snap.server && l.serial == serial {
				active = append(active, l.challenge)
			}
		}
	}
	assigned, err := s.assignments(ctx, snap, pending)
	if err != nil {
		return nil, err
	}
	activated, err := activations(ctx, snap, active)
	if err != nil {
		return nil, err
	}
	for i, serial := range serials {
		if out[i].err != nil {
			continue
		}
		for j, l := range lineages[serial] {
			if states[i][j] == needsAssignment {
				states[i][j] = pendingState(snap, l, assigned[assignment{serial: l.serial, profile: l.profile}])
			}
		}
		out[i] = project(snap, serial, lineages[serial], states[i], activated)
	}
	return out, nil
}

func activations(ctx context.Context, snap *snapshot, challenges [][]byte) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	if len(challenges) == 0 {
		return out, nil
	}
	rows, err := snap.tx.Query(ctx, `SELECT challenge_sha256,occurred_at FROM mdm_ade_bridge_events WHERE challenge_sha256=ANY($1::bytea[]) AND kind='activated'`, challenges)
	if err != nil {
		return nil, ErrUnavailable
	}
	var challenge []byte
	var at time.Time
	if _, err = pgx.ForEachRow(rows, []any{&challenge, &at}, func() error {
		out[string(challenge)] = at
		return nil
	}); err != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

func project(snap *snapshot, serial string, candidates []lineage, states []string, activated map[string]time.Time) projection {
	out := projection{Enrollment: Enrollment{State: "unknown", History: []History{}}}
	for i, l := range candidates {
		if l.server == snap.server && l.serial == serial && states[i] == "history" {
			out.History = append(out.History, History{State: l.state, At: l.updated, EnrolmentID: l.actual})
		}
	}
	for i, l := range candidates {
		if l.server == snap.server && l.serial == serial && states[i] == "conflict" {
			out.State = "conflict"
			return out
		}
	}
	// Only genuinely qualified current candidates compete. An expired/stale
	// pending attempt or terminal history cannot displace a current active origin.
	// Same-origin active+pending is normal; no timestamp selects a winner.
	for i, l := range candidates {
		if l.server != snap.server || l.serial != serial || (states[i] != "active" && states[i] != "pending") {
			continue
		}
		for j, other := range candidates {
			if i == j || (states[j] != "active" && states[j] != "pending" && states[j] != "conflict") {
				continue
			}
			overlap := l.udid == other.udid || (l.server == other.server && l.serial == other.serial)
			different := l.server != other.server || l.serial != other.serial || l.udid != other.udid
			if overlap && different {
				out.State = "conflict"
				return out
			}
		}
	}
	stale, unproven := false, false
	for i, l := range candidates {
		if l.server != snap.server || l.serial != serial {
			continue
		}
		switch states[i] {
		case "active":
			if out.Active != nil {
				out.State = "conflict"
				out.Active = nil
				out.Pending = nil
				return out
			}
			at, ok := activated[string(l.challenge)]
			if !ok || at.After(snap.at) {
				out.err = ErrUnavailable
				return out
			}
			out.Active, out.channel = &Active{EnrolmentID: *l.actual, ActivatedAt: at}, *l.channel
		case "pending":
			if out.Pending != nil {
				out.State = "conflict"
				out.Active = nil
				out.Pending = nil
				return out
			}
			out.Pending = &Pending{State: l.state, ReservedAt: l.reserved, Deadline: l.deadline}
		case "stale":
			stale = true
		case "unproven":
			unproven = true
		}
	}
	switch {
	case out.Active != nil:
		out.State = "active"
	case out.Pending != nil:
		out.State = "pending"
	case stale:
		out.State = "stale"
	case unproven:
		out.State = "unproven"
	case len(out.History) > 0:
		out.State = "history"
	}
	return out
}

// qualification judges one lineage. A pending one that passes every other check
// still needs its assignment.
func qualification(snap *snapshot, l lineage) (string, error) {
	switch l.state {
	case "expired", "superseded", "checked-out", "retired":
		return "history", nil
	}
	if l.state != "active" && l.state != "reserved" && l.state != "authenticated" {
		return "", ErrUnavailable
	}
	if l.reserved.After(snap.at) || l.updated.After(snap.at) || !l.origin {
		return "unproven", nil
	}
	if l.state != "active" && (!snap.at.Before(l.deadline) || l.server != snap.server || l.version != snap.version || !snap.at.Before(snap.expires)) {
		return "stale", nil
	}
	certificateOK, certificateStale := currentCertificate(l, snap.at)
	if l.state == "active" {
		if l.observedConflict {
			return "conflict", nil
		}
		if l.actual == nil || l.channel == nil || *l.channel != l.udid || !l.bound || !l.enabled || !certificateOK {
			if certificateStale {
				return "stale", nil
			}
			return "unproven", nil
		}
		return "active", nil
	}
	if len(l.current) != 0 && !certificateOK {
		if certificateStale {
			return "stale", nil
		}
		return "unproven", nil
	}
	if l.state == "authenticated" && (l.channel == nil || *l.channel != l.udid || !l.bound) {
		return "unproven", nil
	}
	return needsAssignment, nil
}

func pendingState(snap *snapshot, l lineage, assigned bool) string {
	switch {
	case !assigned && snap.sync.Status == "stale":
		return "stale"
	case !assigned:
		return "unproven"
	case l.observedConflict:
		return "conflict"
	}
	return "pending"
}

// lineages returns, for each serial, its own lineages and every other lineage
// that claims one of its identifiers, in challenge order.
func (s *Service) lineages(ctx context.Context, snap *snapshot, serials []string) (map[string][]lineage, error) {
	rows, err := snap.tx.Query(ctx, `SELECT own.requested,b.challenge_sha256,b.current_certificate_sha256,b.device_channel_id,b.actual_enrolment_id::text,
 p.server_id,p.serial_number,p.claimed_udid,b.state,p.credential_version::text,p.intended_profile_uuid,p.reserved_at,p.pending_deadline,b.updated_at,
 i.certificate_der,i.expires_at,
 COALESCE(c.expires_at=p.pending_deadline AND rights.rights_mask=p.rights_mask AND rights.issued_at=p.reserved_at
   AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=p.claimed_udid)
   AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=p.challenge_sha256),false),
 COALESCE(link.challenge_sha256=p.challenge_sha256 AND i.revoked_at IS NULL
   AND i.device_channel_id IS NOT DISTINCT FROM b.device_channel_id
   AND c.consumed_at IS NOT NULL AND c.expires_at=p.pending_deadline
   AND rights.rights_mask=p.rights_mask AND rights.issued_at=p.reserved_at,false),
 COALESCE(h.certificate_sha256=b.initial_certificate_sha256 AND h.device_channel_id=b.device_channel_id
   AND h.authentication_generation=d.authentication_generation
   AND EXISTS(SELECT 1 FROM mdm_certificate_auth_associations a WHERE a.device_channel_id=b.device_channel_id AND a.certificate_sha256=b.current_certificate_sha256)
   AND (SELECT count(*) FROM mdm_certificate_auth_associations WHERE device_channel_id=b.device_channel_id)=1
   AND (d.serial_number IS NULL OR d.serial_number='' OR d.serial_number=p.serial_number)
   AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=b.device_channel_id)
   AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=p.challenge_sha256),false),
 COALESCE(n.id=b.actual_enrolment_id AND n.device_channel_id=p.claimed_udid AND n.normalised_id=p.claimed_udid
   AND n.user_channel_id IS NULL AND n.enrolment_type='device' AND n.enabled AND NOT n.checked_out AND issued.rights_mask=p.rights_mask,false),
 EXISTS(SELECT 1 FROM mdm_devices observed WHERE observed.device_channel_id=p.claimed_udid AND observed.serial_number IS NOT NULL AND observed.serial_number<>'' AND observed.serial_number<>p.serial_number)
 FROM (SELECT DISTINCT serial_number,claimed_udid FROM mdm_ade_profile_provenance WHERE server_id=$1 AND serial_number=ANY($2::text[])) own(requested,udid)
 JOIN mdm_ade_profile_provenance p ON p.claimed_udid=own.udid
 JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256,server_id,serial_number,claimed_udid)
 JOIN mdm_ade_bridge_events e ON e.challenge_sha256=b.challenge_sha256 AND e.revision=b.revision
   AND (e.state,e.initial_certificate_sha256,e.current_certificate_sha256,e.device_channel_id,e.actual_enrolment_id,e.occurred_at)
     IS NOT DISTINCT FROM (b.state,b.initial_certificate_sha256,b.current_certificate_sha256,b.device_channel_id,b.actual_enrolment_id,b.updated_at)
 LEFT JOIN mdm_scep_identities i ON i.certificate_sha256=b.current_certificate_sha256
 LEFT JOIN mdm_issued_profile_identities link ON link.certificate_sha256=b.current_certificate_sha256
 LEFT JOIN mdm_scep_challenges c ON c.digest=p.challenge_sha256
 LEFT JOIN mdm_issued_profile_rights rights ON rights.challenge_sha256=p.challenge_sha256
 LEFT JOIN mdm_ade_bridge_authentications h ON h.challenge_sha256=p.challenge_sha256
 LEFT JOIN mdm_devices d ON d.device_channel_id=b.device_channel_id
 LEFT JOIN mdm_enrolments n ON n.id=b.actual_enrolment_id
 LEFT JOIN mdm_issued_access_rights issued ON issued.enrolment_id=n.id
 WHERE p.signer_policy_id='brewmdm.ade.machineinfo.signed-claim-lineage.v1'
 ORDER BY own.requested,b.challenge_sha256 LIMIT $3`, snap.server, serials, s.maximumItems*uint64(len(serials))+1)
	if err != nil {
		return nil, ErrUnavailable
	}
	out := map[string][]lineage{}
	var requested string
	var l lineage
	if _, err = pgx.ForEachRow(rows, []any{&requested, &l.challenge, &l.current, &l.channel, &l.actual, &l.server, &l.serial, &l.udid, &l.state, &l.version, &l.profile, &l.reserved, &l.deadline, &l.updated, &l.der, &l.expiry, &l.origin, &l.issued, &l.bound, &l.enabled, &l.observedConflict}, func() error {
		out[requested] = append(out[requested], l)
		return s.withinBound(uint64(len(out[requested])))
	}); err != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

func currentCertificate(l lineage, at time.Time) (bool, bool) {
	if len(l.current) == 0 {
		return false, false
	}
	c, err := x509.ParseCertificate(l.der)
	if err != nil || l.expiry == nil {
		return false, false
	}
	digest := sha256.Sum256(l.der)
	if !l.issued || !bytes.Equal(digest[:], l.current) || !c.NotAfter.Equal(*l.expiry) {
		return false, false
	}
	if at.Before(c.NotBefore) || !at.Before(c.NotAfter) {
		return false, true
	}
	return true, false
}

// assignment is one device and profile whose assignment is in question.
type assignment struct{ serial, profile string }

// This is the landed assignment-observation predicate evaluated without locks
// against one RR snapshot and its DB clock. Unlike ReadBridgeAssignment it is
// NOT an admission seam, usable-custody proof or retained-resource guarantee.
// An assignment that is missing from the result is not proven.
func (s *Service) assignments(ctx context.Context, snap *snapshot, wanted []assignment) (map[assignment]bool, error) {
	out := map[assignment]bool{}
	if len(wanted) == 0 {
		return out, nil
	}
	var serials, profiles []string
	for _, w := range wanted {
		serials = append(serials, w.serial)
		profiles = append(profiles, w.profile)
	}
	rows, err := snap.tx.Query(ctx, `SELECT wanted.serial_number,wanted.profile_uuid
 FROM unnest($3::text[],$4::text[]) AS wanted(serial_number,profile_uuid)
 CROSS JOIN LATERAL (
 SELECT true
 FROM mdm_ade_sync_state s
 JOIN mdm_ade_sync_receipts r ON r.receipt_id=s.bridge_receipt_id AND r.server_id=s.server_id AND r.credential_version=s.credential_version
 JOIN mdm_ade_sync_receipts baseline ON baseline.receipt_id=r.baseline_receipt_id AND baseline.server_id=r.server_id AND baseline.credential_version=r.credential_version AND baseline.full_fetch
 JOIN mdm_ade_devices d ON d.server_id=s.server_id AND d.serial_number=wanted.serial_number AND NOT d.deleted
 JOIN mdm_ade_bridge_readbacks head ON head.server_id=d.server_id AND head.serial_number=d.serial_number
 JOIN mdm_ade_sync_receipts readback ON readback.receipt_id=head.receipt_id AND readback.server_id=s.server_id AND readback.credential_version=s.credential_version AND readback.baseline_receipt_id=r.baseline_receipt_id
 JOIN mdm_ade_profiles p ON p.server_id=s.server_id AND p.profile_uuid=wanted.profile_uuid AND p.defined_credential_version IS NOT NULL
 JOIN mdm_ade_profile_assignments a ON a.server_id=s.server_id AND a.profile_uuid=p.profile_uuid AND a.serial_number=d.serial_number AND a.credential_version=s.credential_version AND a.state='SUCCESS'
 JOIN mdm_ade_assignment_intents command ON command.intent_id=a.intent_id AND command.server_id=s.server_id AND command.credential_version=s.credential_version AND command.profile_uuid=wanted.profile_uuid AND wanted.serial_number=ANY(command.serials) AND command.attempt=a.attempt
 JOIN mdm_ade_assignment_completions completion ON completion.intent_id=command.intent_id AND completion.completed_at=a.observed_at
 JOIN mdm_ade_bridge_assignment_receipts success ON success.intent_id=command.intent_id AND success.server_id=s.server_id AND success.credential_version=s.credential_version AND success.profile_uuid=wanted.profile_uuid AND success.serial_number=wanted.serial_number AND success.state='SUCCESS'
 WHERE s.server_id=$1 AND s.credential_version=$2
 AND r.attempt_id=(SELECT max(attempt_id) FROM mdm_ade_sync_attempts WHERE server_id=$1 AND credential_version=$2)
 AND r.sync_started_at<=r.sync_completed_at AND r.sync_completed_at<=$6
 AND $6-r.sync_started_at < make_interval(secs => $5)
 AND baseline.sync_completed_at<=r.sync_completed_at
 AND readback.sync_started_at>a.observed_at AND readback.sync_completed_at<=r.sync_completed_at
 AND readback.sync_started_at<=readback.sync_completed_at AND readback.sync_completed_at<=$6
 AND $6-readback.sync_started_at < make_interval(secs => $5)
 AND d.document->>'profile_uuid'=wanted.profile_uuid AND d.document->>'profile_status' IN ('assigned','pushed')
 AND NOT EXISTS (
 SELECT 1 FROM mdm_ade_bridge_observations o JOIN mdm_ade_sync_receipts witness ON witness.receipt_id=o.receipt_id
 WHERE witness.server_id=$1 AND witness.credential_version=$2 AND o.serial_number=wanted.serial_number AND witness.sync_completed_at>a.observed_at
 AND (o.deleted
  OR (o.profile_uuid IS NOT DISTINCT FROM wanted.profile_uuid AND (o.profile_status IS NULL OR o.profile_status NOT IN ('assigned','pushed')))
  OR (o.profile_uuid IS DISTINCT FROM wanted.profile_uuid AND (o.profile_uuid IS NULL OR o.profile_status IS DISTINCT FROM 'removed'))))
 AND NOT EXISTS (
 SELECT 1 FROM mdm_ade_assignment_intents uncertain WHERE uncertain.server_id=$1 AND wanted.serial_number=ANY(uncertain.serials)
 AND NOT EXISTS(SELECT 1 FROM mdm_ade_assignment_completions known WHERE known.intent_id=uncertain.intent_id))
 AND NOT EXISTS (
 SELECT 1 FROM mdm_ade_bridge_assignment_receipts other LEFT JOIN mdm_ade_assignment_intents other_command ON other_command.intent_id=other.intent_id
 WHERE other.server_id=$1 AND other.serial_number=wanted.serial_number AND other.profile_uuid<>wanted.profile_uuid AND other.state='SUCCESS'
 AND (other_command.command_order>command.command_order OR other.observed_at>=a.observed_at))
 LIMIT 1) eligible`, snap.server, snap.version, serials, profiles, s.assignmentAge.Seconds(), snap.at)
	if err != nil {
		return nil, ErrUnavailable
	}
	var found assignment
	if _, err = pgx.ForEachRow(rows, []any{&found.serial, &found.profile}, func() error {
		out[found] = true
		return nil
	}); err != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}
