package enrolmentlife

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

func (s *Service) Retire(ctx context.Context, r RetirementRequest) (RetirementReceipt, error) {
	if s == nil || s.config.Pool == nil || s.config.Audit == nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := s.config.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	operation := retireAgentOperation
	if r.Guard != nil {
		operation = inactiveApplyAgentOperation
	}
	if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, operation); err != nil {
		return RetirementReceipt{}, err
	}
	if err = lockKey(ctx, tx, "brewmdm.mdm-enrolment-retire/v1:", r.IdempotencyDigest); err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, operation); err != nil {
		return RetirementReceipt{}, err
	}
	receipt, found, err := readRetirement(ctx, tx, r)
	if err != nil {
		return RetirementReceipt{}, err
	}
	if found {
		if err = s.recheckRetirementReplay(ctx, tx, receipt); err != nil {
			return RetirementReceipt{}, err
		}
		if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, operation); err != nil {
			return RetirementReceipt{}, err
		}
		return receipt, nil
	}
	if r.ReceiptOnly {
		return RetirementReceipt{}, ErrConflict
	}
	channel, err := retirementTarget(ctx, tx, r.EnrolmentID)
	if err != nil {
		return RetirementReceipt{}, err
	}
	if err = mdmboundary.LockEnrolmentChange(ctx, tx, channel); err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, operation); err != nil {
		return RetirementReceipt{}, err
	}
	reselected, err := retirementTarget(ctx, tx, r.EnrolmentID)
	if err != nil {
		return RetirementReceipt{}, err
	}
	if reselected != channel {
		return RetirementReceipt{}, ErrConflict
	}
	// A connect, a threshold or exclusion change, or another retirement that
	// committed before this point is visible here; one that starts later waits on
	// the device-channel lock (connect, retirement) or the settings row lock
	// (settings) until this transaction ends.
	if r.Guard != nil {
		if err = r.Guard.require(ctx, tx, r.EnrolmentID); err != nil {
			return RetirementReceipt{}, err
		}
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); err != nil {
		return RetirementReceipt{}, classifyRetirement(err)
	}
	lineages, err := s.retirementLineages(ctx, tx, channel)
	if err != nil {
		return RetirementReceipt{}, err
	}
	for _, digest := range lineages {
		if err = mdmboundary.LockProfileLineage(ctx, tx, digest); err != nil {
			return RetirementReceipt{}, ErrUnavailable
		}
		if err = mdmboundary.RequireActiveProfileLineage(ctx, tx, digest); err != nil {
			return RetirementReceipt{}, classifyRetirement(err)
		}
	}
	if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, operation); err != nil {
		return RetirementReceipt{}, err
	}
	again, err := s.retirementLineages(ctx, tx, channel)
	if err != nil {
		return RetirementReceipt{}, err
	}
	if !sameDigests(lineages, again) {
		return RetirementReceipt{}, ErrConflict
	}
	enrolments, err := retirementEnrolments(ctx, tx, channel)
	if err != nil {
		return RetirementReceipt{}, err
	}
	identities, err := retirementIdentities(ctx, tx, channel, lineages)
	if err != nil {
		return RetirementReceipt{}, err
	}
	// The target must carry exact live or archived issued provenance. Every bound
	// or associated identity must have a lineage, including historical identities.
	var complete bool
	err = tx.QueryRow(ctx, `SELECT
  (EXISTS(SELECT 1 FROM mdm_issued_access_rights rights
    JOIN mdm_certificate_auth_associations association ON association.device_channel_id=$2
    JOIN mdm_issued_profile_identities identity ON identity.certificate_sha256=association.certificate_sha256
    JOIN mdm_issued_profile_rights profile ON profile.challenge_sha256=identity.challenge_sha256 AND profile.rights_mask=rights.rights_mask
    WHERE rights.enrolment_id=$1)
   OR EXISTS(SELECT 1 FROM mdm_issued_access_rights_archive WHERE enrolment_id=$1))
  AND NOT EXISTS(SELECT 1 FROM mdm_scep_identities identity
    WHERE (identity.device_channel_id=$2 OR EXISTS(SELECT 1 FROM mdm_certificate_auth_associations a WHERE a.device_channel_id=$2 AND a.certificate_sha256=identity.certificate_sha256))
    AND NOT EXISTS(SELECT 1 FROM mdm_issued_profile_identities p WHERE p.certificate_sha256=identity.certificate_sha256))
  AND NOT EXISTS(SELECT 1 FROM mdm_certificate_auth_associations a WHERE a.device_channel_id=$2
    AND NOT EXISTS(SELECT 1 FROM mdm_issued_profile_identities p WHERE p.certificate_sha256=a.certificate_sha256))`, r.EnrolmentID, channel).Scan(&complete)
	if err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	if !complete {
		return RetirementReceipt{}, ErrConflict
	}
	// Lock pending queue entries in stable UUID order before fixing the one receipt
	// timestamp. Existing results and already-terminal entries remain untouched.
	queueRows, err := tx.Query(ctx, `SELECT q.id FROM mdm_enrolment_queue q JOIN mdm_enrolments e ON e.id=q.enrolment_id WHERE e.device_channel_id=$1 AND q.state IN ('queued','in_flight') ORDER BY q.id FOR UPDATE OF q`, channel)
	if err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	var queueCount int64
	for queueRows.Next() {
		queueCount++
	}
	err = queueRows.Err()
	queueRows.Close()
	if err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	now, err := requireLifecycleAuthority(ctx, tx, r.IssueRequest, operation)
	if err != nil {
		return RetirementReceipt{}, err
	}
	retirementID, err := uuid.NewRandom()
	if err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	receipt = RetirementReceipt{RetirementID: retirementID, RetiredByOwnerUserID: r.OwnerUserID, RetiredAt: now, TargetEnrolmentID: r.EnrolmentID, EnrolmentIDs: enrolments, PublicState: "retired", IdentityDisposition: "retired-enrolment-denied", IdentityCount: len(identities), LineageCount: len(lineages), ParkedCommandCount: queueCount}
	if !receipt.Valid() {
		return RetirementReceipt{}, ErrUnavailable
	}
	post, err := prepareRetirementPostimage(ctx, tx, channel, now)
	if err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, receipt.RetirementID, r.IdempotencyDigest[:], r.OwnerUserID, r.RequestFingerprint[:], r.EnrolmentID, channel, now, len(enrolments), len(identities), len(lineages), queueCount)
	if err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) VALUES($1,$2,$3)`, channel, receipt.RetirementID, now); err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	for _, digest := range lineages {
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_retired_profile_lineages(challenge_sha256,retirement_id,retired_at) VALUES($1,$2,$3)`, digest, receipt.RetirementID, now); err != nil {
			return RetirementReceipt{}, ErrUnavailable
		}
	}
	for _, id := range enrolments {
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_retirement_enrolments(retirement_id,enrolment_id) VALUES($1,$2)`, receipt.RetirementID, id); err != nil {
			return RetirementReceipt{}, ErrUnavailable
		}
	}
	for _, digest := range identities {
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_retirement_identities(retirement_id,certificate_sha256) VALUES($1,$2)`, receipt.RetirementID, digest); err != nil {
			return RetirementReceipt{}, ErrUnavailable
		}
	}
	if err = mdmboundary.ArchiveIssuedRights(ctx, tx, channel, now); err != nil {
		return RetirementReceipt{}, classifyRetirement(err)
	}
	result, err := tx.Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,updated_at=$2 WHERE device_channel_id=$1`, channel, now)
	if err != nil || result.RowsAffected() != int64(len(enrolments)) {
		return RetirementReceipt{}, ErrUnavailable
	}
	result, err = tx.Exec(ctx, `UPDATE mdm_enrolment_queue q SET state='parked',parked_at=$2,park_reason='enrolment-retired',updated_at=$2 FROM mdm_enrolments e WHERE e.id=q.enrolment_id AND e.device_channel_id=$1 AND q.state IN ('queued','in_flight')`, channel, now)
	if err != nil || result.RowsAffected() != queueCount {
		return RetirementReceipt{}, ErrUnavailable
	}
	enrolmentIDs := make([]string, len(enrolments))
	for i, id := range enrolments {
		enrolmentIDs[i] = id.String()
		if err = deviceassignment.RetireNativeTx(ctx, tx, id, r.OwnerUserID, now); err != nil {
			return RetirementReceipt{}, ErrUnavailable
		}
	}
	if err = deviceassignment.RetireForMDMChannelTx(ctx, tx, channel, enrolmentIDs, now); err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	maintenance, err := s.retireADELocked(ctx, tx, receipt.RetirementID, channel, lineages)
	if err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	data := audit.MDMEnrolmentRetirementData{SchemaVersion: 1, TargetEnrolmentID: r.EnrolmentID, EnrolmentCount: len(enrolments), IdentityCount: len(identities), LineageCount: len(lineages), ParkedCommandCount: queueCount, IdentityDisposition: receipt.IdentityDisposition, RetiredAt: now}
	entry, err := audit.NewMDMEnrolmentRetired(r.OwnerUserID, receipt.RetirementID, data)
	if err != nil || s.config.Audit.Append(ctx, tx, entry) != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	if err = post.bindProducedIDs(ctx, tx, receipt.RetirementID); err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	// All intended writes and output construction precede the flush. The core
	// checks its own exact ledger/projection; native postimages and actor remain
	// this owner's obligations. No preparation or initial-token check occurs.
	if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	if maintenance != nil && s.adeCore.RecheckMaintenance(ctx, tx, maintenance) != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	if err = post.recheck(ctx, tx, r, receipt, lineages, identities, data); err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	if _, err = requireLifecycleAuthority(ctx, tx, r.IssueRequest, operation); err != nil {
		return RetirementReceipt{}, err
	}
	if ctx.Err() != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return RetirementReceipt{}, ErrUnavailable
	}
	return receipt, nil
}

func classifyRetirement(err error) error {
	if errors.Is(err, mdmboundary.ErrEnrolmentRetired) || errors.Is(err, mdmboundary.ErrIssuedRightsProvenance) {
		return ErrConflict
	}
	return ErrUnavailable
}
func retirementTarget(ctx context.Context, tx pgx.Tx, id uuid.UUID) (string, error) {
	var channel string
	err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL AND enrolment_type IN ('device','user-enrollment-device')`, id).Scan(&channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrConflict
	}
	if err != nil {
		return "", ErrUnavailable
	}
	return channel, nil
}
func (s *Service) retirementLineages(ctx context.Context, tx pgx.Tx, channel string) ([][]byte, error) {
	if s.adeCore != nil {
		set, err := s.adeCore.RetirementLineages(ctx, tx, channel)
		if err != nil {
			return nil, ErrUnavailable
		}
		result := make([][]byte, len(set))
		for i := range set {
			result[i] = append([]byte(nil), set[i][:]...)
		}
		return boundedRetirementLineages(result)
	}
	// A legacy service must not retire ADE history without its real owner.
	// Missing schema/query errors refuse, never become manual-origin absence.
	var adeOrigin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_profile_provenance p LEFT JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256) WHERE p.claimed_udid=$1 OR b.device_channel_id=$1)`, channel).Scan(&adeOrigin); err != nil || adeOrigin {
		return nil, ErrUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT lineage FROM (
   SELECT p.challenge_sha256 lineage FROM mdm_issued_profile_identities p JOIN mdm_scep_identities i USING(certificate_sha256)
   WHERE i.device_channel_id=$1 OR EXISTS(SELECT 1 FROM mdm_certificate_auth_associations a WHERE a.device_channel_id=$1 AND a.certificate_sha256=i.certificate_sha256)
   UNION SELECT a.challenge_sha256 FROM mdm_issued_access_rights_archive a JOIN mdm_enrolments e ON e.id=a.enrolment_id WHERE e.device_channel_id=$1
 ) sources
 WHERE NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages retired JOIN mdm_device_channel_reinstatements reinstated ON reinstated.retirement_id=retired.retirement_id WHERE retired.challenge_sha256=sources.lineage)
 ORDER BY lineage LIMIT 4097`, channel)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return nil, ErrUnavailable
	}
	return boundedRetirementLineages(result)
}
func boundedRetirementLineages(result [][]byte) ([][]byte, error) {
	if len(result) < 1 || len(result) > 4096 {
		return nil, ErrConflict
	}
	for i, digest := range result {
		if len(digest) != 32 || (i > 0 && bytes.Compare(result[i-1], digest) >= 0) {
			return nil, ErrConflict
		}
	}
	return result, nil
}
func sameDigests(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}
func retirementEnrolments(ctx context.Context, tx pgx.Tx, channel string) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 ORDER BY id LIMIT 1025 FOR UPDATE`, channel)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, ErrUnavailable
	}
	if len(ids) < 1 || len(ids) > 1024 {
		return nil, ErrConflict
	}
	sortIDs(ids)
	return ids, nil
}
func retirementIdentities(ctx context.Context, tx pgx.Tx, channel string, lineages [][]byte) ([][]byte, error) {
	rows, err := tx.Query(ctx, `SELECT i.certificate_sha256 FROM mdm_scep_identities i JOIN mdm_issued_profile_identities p USING(certificate_sha256) WHERE p.challenge_sha256=ANY($1::bytea[]) ORDER BY i.certificate_sha256 LIMIT 4097 FOR UPDATE OF i`, lineages)
	if err != nil {
		return nil, ErrUnavailable
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return nil, ErrUnavailable
	}
	if len(ids) < 1 || len(ids) > 4096 {
		return nil, ErrConflict
	}
	var foreign bool
	err = tx.QueryRow(ctx, `SELECT
   EXISTS(SELECT 1 FROM mdm_scep_identities WHERE certificate_sha256=ANY($1::bytea[]) AND device_channel_id IS NOT NULL AND device_channel_id<>$2)
   OR EXISTS(SELECT 1 FROM mdm_certificate_auth_associations WHERE certificate_sha256=ANY($1::bytea[]) AND device_channel_id<>$2)
   OR EXISTS(SELECT 1 FROM mdm_issued_access_rights_archive a JOIN mdm_enrolments e ON e.id=a.enrolment_id WHERE a.challenge_sha256=ANY($3::bytea[]) AND e.device_channel_id<>$2)`, ids, channel, lineages).Scan(&foreign)
	if err != nil {
		return nil, ErrUnavailable
	}
	if foreign {
		return nil, ErrConflict
	}
	return ids, nil
}

func readRetirement(ctx context.Context, tx pgx.Tx, r RetirementRequest) (RetirementReceipt, bool, error) {
	var receipt RetirementReceipt
	var fingerprint []byte
	var channel string
	var count int
	err := tx.QueryRow(ctx, `SELECT id,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count FROM mdm_enrolment_retirement_receipts WHERE idempotency_digest=$1`, r.IdempotencyDigest[:]).Scan(&receipt.RetirementID, &receipt.RetiredByOwnerUserID, &fingerprint, &receipt.TargetEnrolmentID, &channel, &receipt.RetiredAt, &count, &receipt.IdentityCount, &receipt.LineageCount, &receipt.ParkedCommandCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return receipt, false, nil
	}
	if err != nil {
		return receipt, false, ErrUnavailable
	}
	if receipt.RetiredByOwnerUserID != r.OwnerUserID || receipt.TargetEnrolmentID != r.EnrolmentID || len(fingerprint) != 32 || [32]byte(fingerprint) != r.RequestFingerprint {
		return RetirementReceipt{}, false, ErrConflict
	}
	rows, err := tx.Query(ctx, `SELECT enrolment_id FROM mdm_retirement_enrolments WHERE retirement_id=$1 ORDER BY enrolment_id LIMIT 1025`, receipt.RetirementID)
	if err != nil {
		return RetirementReceipt{}, false, ErrUnavailable
	}
	receipt.EnrolmentIDs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return RetirementReceipt{}, false, ErrUnavailable
	}
	// A retirement the device has since come back from (a reinstatement, see
	// internal/mdm/checkin/reinstatement.go) keeps its immutable lineages and
	// identities; its channel, enrolment and queue state belong to the newer
	// enrolment.
	var consistent bool
	err = tx.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM mdm_retirement_identities WHERE retirement_id=$1)=$4
  AND (SELECT count(*) FROM mdm_retired_profile_lineages WHERE retirement_id=$1 AND retired_at=$3)=$5
  AND NOT EXISTS(SELECT 1 FROM mdm_retirement_enrolments m JOIN mdm_enrolments e ON e.id=m.enrolment_id WHERE m.retirement_id=$1 AND e.device_channel_id<>$2)
  AND ((EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=$2 AND retirement_id=$1 AND retired_at=$3)
    AND (SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_retirement_enrolments m ON m.enrolment_id=q.enrolment_id WHERE m.retirement_id=$1 AND q.state='parked' AND q.park_reason='enrolment-retired' AND q.parked_at=$3)=$6
    AND NOT EXISTS(SELECT 1 FROM mdm_retirement_enrolments m JOIN mdm_enrolments e ON e.id=m.enrolment_id WHERE m.retirement_id=$1 AND (e.enabled OR NOT e.checked_out)))
   OR EXISTS(SELECT 1 FROM mdm_device_channel_reinstatements WHERE retirement_id=$1 AND device_channel_id=$2 AND retired_at=$3))
  AND NOT EXISTS(SELECT 1 FROM mdm_retirement_identities m JOIN mdm_issued_profile_identities p USING(certificate_sha256) WHERE m.retirement_id=$1 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages l WHERE l.retirement_id=$1 AND l.challenge_sha256=p.challenge_sha256))`, receipt.RetirementID, channel, receipt.RetiredAt, receipt.IdentityCount, receipt.LineageCount, receipt.ParkedCommandCount).Scan(&consistent)
	if err != nil || !consistent || len(receipt.EnrolmentIDs) != count {
		return RetirementReceipt{}, false, ErrUnavailable
	}
	receipt.RetiredAt = receipt.RetiredAt.UTC()
	receipt.PublicState = "retired"
	receipt.IdentityDisposition = "retired-enrolment-denied"
	if !receipt.Valid() {
		return RetirementReceipt{}, false, ErrUnavailable
	}
	return receipt, true, nil
}
