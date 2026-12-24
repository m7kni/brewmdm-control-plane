package enrolmentlife

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
)

// NewADE binds exact configuration only. No token/readiness query or resource
// preparation is needed by active maintenance or native Owner retirement.
func NewADE(config Config, core *adebridge.BridgeCore) (*Service, error) {
	if !core.MatchesPool(config.Pool) {
		return nil, ErrUnavailable
	}
	s, err := New(config)
	if err != nil {
		return nil, err
	}
	s.adeCore = core
	return s, nil
}

func (s *Service) retireADELocked(ctx context.Context, tx pgx.Tx, id uuid.UUID, channel string, lineages [][]byte) (*adebridge.Maintenance, error) {
	if s.adeCore == nil {
		return nil, nil
	} // legacy origin absence was checked twice before writes
	set := make([][32]byte, len(lineages))
	for i, d := range lineages {
		if len(d) != 32 {
			return nil, ErrUnavailable
		}
		copy(set[i][:], d)
	}
	return s.adeCore.Retire(ctx, tx, id, channel, set)
}

// A retained receipt remains native idempotency, not permission to leave a
// newly discovered or legacy-unclosed ADE origin live. Replay writes nothing.
func (s *Service) recheckRetirementReplay(ctx context.Context, tx pgx.Tx, receipt RetirementReceipt) error {
	// Once the device has come back from this retirement on a freshly issued
	// profile, its live origins belong to the newer enrolment, not this one.
	var reinstated bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_channel_reinstatements WHERE retirement_id=$1)`, receipt.RetirementID).Scan(&reinstated); err != nil {
		return ErrUnavailable
	}
	if reinstated {
		return nil
	}
	channel, err := retirementTarget(ctx, tx, receipt.TargetEnrolmentID)
	if err != nil {
		return err
	}
	set, err := s.retirementLineages(ctx, tx, channel)
	if err != nil {
		return err
	}
	var exact bool
	err = tx.QueryRow(ctx, `SELECT
 (SELECT COALESCE(array_agg(challenge_sha256 ORDER BY challenge_sha256),ARRAY[]::bytea[]) FROM mdm_retired_profile_lineages WHERE retirement_id=$1)=$2::bytea[]
 AND NOT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE (claimed_udid=$3 OR device_channel_id=$3) AND state IN ('reserved','authenticated','active'))`, receipt.RetirementID, set, channel).Scan(&exact)
	if err != nil || !exact {
		return ErrUnavailable
	}
	return nil
}

// State is projected from locked preimages BEFORE native writes. Only native
// random IDs are bound afterwards, never arbitrary returned business fields.
// Existing immutable archive IDs are separately retained; new archive IDs do
// not teach the expected provenance, rights, issue time or archive time.
type retirementPostimage struct {
	channel           string
	at                time.Time
	state             []byte
	oldArchives       []byte
	archives          []byte
	auditID, outboxID uuid.UUID
}

// The predicted enrolment postimage includes ade=false: a checkout ends the
// ADE eligibility epoch in the database (fragment 1038).
const retirementStateSQL = `SELECT jsonb_build_object(
 'enrolments',(SELECT COALESCE(jsonb_agg(v ORDER BY v::text),'[]') FROM (
   SELECT CASE WHEN $3 THEN to_jsonb(e)||jsonb_build_object('enabled',false,'checked_out',true,'ade',false,'token_update_tally',0,'topic',NULL,'push_magic',NULL,'token_hex',NULL,'updated_at',$2::timestamptz) ELSE to_jsonb(e) END v
   FROM mdm_enrolments e WHERE device_channel_id=$1) s),
 'queue',(SELECT COALESCE(jsonb_agg(v ORDER BY v::text),'[]') FROM (
   SELECT CASE WHEN $3 AND q.state IN ('queued','in_flight') THEN to_jsonb(q)||jsonb_build_object('state','parked','parked_at',$2::timestamptz,'park_reason','enrolment-retired','updated_at',$2::timestamptz) ELSE to_jsonb(q) END v
   FROM mdm_enrolment_queue q JOIN mdm_enrolments e ON e.id=q.enrolment_id WHERE e.device_channel_id=$1) s),
 'identities',(SELECT COALESCE(jsonb_agg(to_jsonb(i) ORDER BY i.certificate_sha256),'[]') FROM mdm_scep_identities i
   WHERE i.device_channel_id=$1 OR EXISTS(SELECT 1 FROM mdm_issued_profile_identities p WHERE p.certificate_sha256=i.certificate_sha256 AND p.challenge_sha256 IN (
    SELECT p2.challenge_sha256 FROM mdm_issued_profile_identities p2 JOIN mdm_scep_identities i2 USING(certificate_sha256) WHERE i2.device_channel_id=$1 OR EXISTS(SELECT 1 FROM mdm_certificate_auth_associations a WHERE a.device_channel_id=$1 AND a.certificate_sha256=i2.certificate_sha256)
    UNION SELECT a.challenge_sha256 FROM mdm_issued_access_rights_archive a JOIN mdm_enrolments e ON e.id=a.enrolment_id WHERE e.device_channel_id=$1
    UNION SELECT p3.challenge_sha256 FROM mdm_ade_profile_provenance p3 LEFT JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256) WHERE p3.claimed_udid=$1 OR b.device_channel_id=$1))),
 'associations',(SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY a.certificate_sha256),'[]') FROM mdm_certificate_auth_associations a WHERE a.device_channel_id=$1),
 'liveRights',CASE WHEN $3 THEN '[]'::jsonb ELSE (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.enrolment_id),'[]') FROM mdm_issued_access_rights r JOIN mdm_enrolments e ON e.id=r.enrolment_id WHERE e.device_channel_id=$1) END,
 'archives',(SELECT COALESCE(jsonb_agg(v ORDER BY v::text),'[]') FROM (
   SELECT to_jsonb(a)-'id' v FROM mdm_issued_access_rights_archive a JOIN mdm_enrolments e ON e.id=a.enrolment_id WHERE e.device_channel_id=$1
   UNION ALL SELECT jsonb_build_object('enrolment_id',r.enrolment_id,'certificate_sha256',a.certificate_sha256,'challenge_sha256',p.challenge_sha256,'rights_kind',r.rights_kind,'rights_mask',r.rights_mask,'issued_at',r.issued_at,'archived_at',$2::timestamptz)
   FROM mdm_issued_access_rights r JOIN mdm_enrolments e ON e.id=r.enrolment_id JOIN mdm_certificate_auth_associations a ON a.device_channel_id=e.device_channel_id
   JOIN mdm_issued_profile_identities p ON p.certificate_sha256=a.certificate_sha256 JOIN mdm_issued_profile_rights pr ON pr.challenge_sha256=p.challenge_sha256 AND pr.rights_kind=r.rights_kind AND pr.rights_mask=r.rights_mask
   WHERE $3 AND e.device_channel_id=$1) s))`

func prepareRetirementPostimage(ctx context.Context, tx pgx.Tx, channel string, at time.Time) (*retirementPostimage, error) {
	p := &retirementPostimage{channel: channel, at: at}
	// Open every final-tail relation before flush. These observations are not
	// locks or actor grants; native owners retain the channel/lineage/target prefix.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM audit_events LIMIT 0; SELECT 1 FROM outbox_events LIMIT 0;
 SELECT 1 FROM mdm_retirement_enrolments LIMIT 0; SELECT 1 FROM mdm_retirement_identities LIMIT 0;
 SELECT 1 FROM mdm_retired_device_channels LIMIT 0; SELECT 1 FROM mdm_retired_profile_lineages LIMIT 0`); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, retirementStateSQL, channel, at, true).Scan(&p.state); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY a.id),'[]') FROM mdm_issued_access_rights_archive a JOIN mdm_enrolments e ON e.id=a.enrolment_id WHERE e.device_channel_id=$1`, channel).Scan(&p.oldArchives); err != nil {
		return nil, err
	}
	return p, nil
}
func (p *retirementPostimage) bindProducedIDs(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	// A unique fresh retirement UUID selects this operation's producer output.
	// The non-default fields remain the independently declared expectation below.
	rows, err := tx.Query(ctx, `SELECT id FROM audit_events WHERE subject_id=$1`, id)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(ids) != 1 || ids[0] == uuid.Nil {
		return ErrUnavailable
	}
	p.auditID = ids[0]
	rows, err = tx.Query(ctx, `SELECT id FROM outbox_events WHERE payload->>'auditEventId'=$1`, p.auditID.String())
	if err != nil {
		return err
	}
	ids, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(ids) != 1 || ids[0] == uuid.Nil {
		return ErrUnavailable
	}
	p.outboxID = ids[0]
	// Bind each native archive ID to its declared non-default row, not merely
	// an ID set that could survive a permutation between two produced rows.
	var exact bool
	err = tx.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY a.id),'[]'),
 COALESCE(jsonb_agg(to_jsonb(a)-'id' ORDER BY (to_jsonb(a)-'id')::text),'[]')=($2::jsonb)->'archives'
 AND COALESCE(bool_and(a.id<>$3::uuid),true)
 FROM mdm_issued_access_rights_archive a JOIN mdm_enrolments e ON e.id=a.enrolment_id WHERE e.device_channel_id=$1`, p.channel, p.state, uuid.Nil).Scan(&p.archives, &exact)
	if err != nil || !exact {
		return ErrUnavailable
	}
	return nil
}
func (p *retirementPostimage) recheck(ctx context.Context, tx pgx.Tx, r RetirementRequest, receipt RetirementReceipt, lineages, identities [][]byte, data audit.MDMEnrolmentRetirementData) error {
	var state []byte
	if tx.QueryRow(ctx, retirementStateSQL, p.channel, p.at, false).Scan(&state) != nil || !bytes.Equal(state, p.state) {
		return ErrUnavailable
	}
	stored, found, err := readRetirement(ctx, tx, r)
	if err != nil || !found || !reflect.DeepEqual(stored, receipt) {
		return ErrUnavailable
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var exact bool
	err = tx.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM mdm_enrolment_retirement_receipts WHERE id=$1 AND schema_version=1 AND idempotency_digest=$2 AND request_fingerprint=$3 AND device_channel_id=$4)
 AND (SELECT COALESCE(array_agg(challenge_sha256 ORDER BY challenge_sha256),ARRAY[]::bytea[]) FROM mdm_retired_profile_lineages WHERE retirement_id=$1)=$5::bytea[]
 AND (SELECT COALESCE(array_agg(certificate_sha256 ORDER BY certificate_sha256),ARRAY[]::bytea[]) FROM mdm_retirement_identities WHERE retirement_id=$1)=$6::bytea[]
 AND (SELECT count(*) FROM audit_events WHERE subject_id=$1)=1
 AND EXISTS(SELECT 1 FROM audit_events WHERE id=$7 AND event_type='mdm.enrolment.retired' AND actor_user_id=$8 AND actor_device_id IS NULL AND subject_id=$1 AND occurred_at=$9 AND data=$10::jsonb)
 AND (SELECT count(*) FROM outbox_events WHERE payload->>'auditEventId'=$7::text)=1
 AND EXISTS(SELECT 1 FROM outbox_events WHERE id=$11 AND topic='audit.event-recorded' AND payload=jsonb_build_object('auditEventId',$7::text) AND created_at=$9 AND available_at=$9 AND lease_until IS NULL AND lease_generation=0 AND attempts=0 AND delivered_at IS NULL AND dead_lettered_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements($12::jsonb) old WHERE NOT EXISTS(SELECT 1 FROM mdm_issued_access_rights_archive a WHERE to_jsonb(a)=old))
 AND (SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY a.id),'[]') FROM mdm_issued_access_rights_archive a JOIN mdm_enrolments e ON e.id=a.enrolment_id WHERE e.device_channel_id=$4)=$13::jsonb`, receipt.RetirementID, r.IdempotencyDigest[:], r.RequestFingerprint[:], p.channel, lineages, identities, p.auditID, r.OwnerUserID, p.at, raw, p.outboxID, p.oldArchives, p.archives).Scan(&exact)
	if err != nil || !exact {
		return ErrUnavailable
	}
	return nil
}
