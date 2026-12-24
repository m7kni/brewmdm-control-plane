package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

//go:embed return-to-service-limits.v1.json
var returnToServiceLimitsJSON []byte

var returnToServiceLimits = func() struct {
	DefaultPlanLifetimeSeconds int64 `json:"defaultPlanLifetimeSeconds"`
	MaximumPlanLifetimeSeconds int64 `json:"maximumPlanLifetimeSeconds"`
} {
	var limits struct {
		DefaultPlanLifetimeSeconds int64 `json:"defaultPlanLifetimeSeconds"`
		MaximumPlanLifetimeSeconds int64 `json:"maximumPlanLifetimeSeconds"`
	}
	if err := json.Unmarshal(returnToServiceLimitsJSON, &limits); err != nil || limits.DefaultPlanLifetimeSeconds <= 0 || limits.MaximumPlanLifetimeSeconds < limits.DefaultPlanLifetimeSeconds {
		panic("invalid embedded RTS limits")
	}
	return limits
}()

// ReturnToServiceWithCertificate consumes approval under the same prefix as
// Authenticate. Single use is not freshness: a captured request can win first
// consumption of a later same-signer plan. Lost committed replies are not cached.
// There is no plan authoring or ADE-provenance writer in this consumer.
func (service *PostgresService) ReturnToServiceWithCertificate(ctx context.Context, witness *x509.Certificate, request *ReturnToServiceRequest) ([]byte, error) {
	if service.pool == nil || witness == nil || request == nil {
		return nil, ErrUnauthenticated
	}
	der := append([]byte(nil), witness.Raw...)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(&mdm.Enrollment{UDID: request.UDID})
	if err != nil || channel.Type != "device" || channel.UserChannelID != "" || len(request.UDID) > 255 {
		return nil, ErrUnauthenticated
	}
	digest := sha256.Sum256(der)
	var prepared *preparedRTS
	var metadata *rtsMetadata
	if service.escrow != nil {
		metadata, err = service.discoverRTSMetadata(ctx, der, request)
		if err != nil {
			return nil, err
		}
		// The private negative transcript contains NO material and cannot be
		// consumed by a positive path. Crypto failures never select this branch.
		if metadata.reason == "" {
			prepared, err = service.escrow.prepareRTS(ctx, der, request)
			if err != nil {
				return nil, err
			}
			defer prepared.close()
			if !metadata.matchesPrepared(ctx, prepared) {
				// A competing consumer can terminalise the SAME plan between
				// discovery and preparation. Discard the material unused; the
				// locked native reselection below classifies that transition
				// as a negative or refuses. True still needs a matching prepared.
				prepared.close()
				prepared = nil
			}
		}
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = lockMDMDeviceChannel(ctx, tx, channel.DeviceChannelID); err != nil {
		return nil, err
	}
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel.DeviceChannelID}, CertificateSHA256: [][]byte{digest[:]}, RequireIssuedIdentity: true}); err != nil {
		if errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return nil, ErrUnauthenticated
		}
		return nil, err
	}
	q := mdmdb.New(tx)
	if metadata != nil {
		selected, selectErr := metadata.reselectNative(ctx, tx, service)
		if selectErr != nil {
			return nil, selectErr
		}
		if selected != metadata {
			// A competing SAME-plan terminal transition is a native negative,
			// not permission to use stale prepared plaintext or a fallback plan.
			if prepared != nil {
				prepared.close()
				prepared = nil
			}
			metadata = selected
		}
	}
	if prepared != nil {
		if err = lockEscrowEnvelope(ctx, tx, &prepared.preparedEscrow); err != nil {
			return nil, err
		}
		if err = compareRTSLocked(ctx, tx, prepared); err != nil {
			return nil, err
		}
	}
	var transition *rtsTransition
	var audit *rtsAuditPostimage
	finalTail := func() error {
		if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
			return err
		}
		if err := audit.compare(ctx, tx); err != nil {
			return err
		}
		if transition != nil {
			return transition.compare(ctx, tx)
		}
		if metadata != nil {
			return metadata.compare(ctx, tx, service)
		}
		return nil
	}
	signerParams := mdmdb.GetMDMReturnToServiceSignerParams{DeviceChannelID: channel.DeviceChannelID, CertificateSha256: digest[:], CertificateDer: der}
	signer, err := q.GetMDMReturnToServiceSigner(ctx, signerParams)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	validateSigner := func() error {
		if _, err := q.GetMDMReturnToServiceSigner(ctx, signerParams); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUnauthenticated
			}
			return err
		}
		now, err := q.GetMDMReturnToServiceClock(ctx)
		if err != nil {
			return err
		}
		if now.Time.Before(cert.NotBefore) || !now.Time.Before(cert.NotAfter) {
			return ErrUnauthenticated
		}
		return nil
	}
	if err = validateSigner(); err != nil {
		return nil, err
	}
	answerFalse := func(plan pgtype.UUID, reason string) ([]byte, error) {
		if err := validateSigner(); err != nil {
			return nil, err
		}
		body, err := plist.Marshal(map[string]any{"ReturnToService": map[string]any{"Enabled": false}})
		if err != nil {
			return nil, err
		}
		audit, err = rtsAudit(ctx, tx, "mdm.return-to-service.answered", signer.ID, plan, false, reason, false, false)
		if err != nil {
			clear(body)
			return nil, err
		}
		if err = finalTail(); err == nil {
			err = validateSigner()
		}
		if err != nil {
			clear(body)
			return nil, err
		}
		if err = tx.Commit(ctx); err != nil {
			clear(body)
			return nil, err
		}
		return body, nil
	}
	if !rtsEligible(signer) {
		return answerFalse(pgtype.UUID{}, "ineligible")
	}
	plan, err := q.GetMDMReturnToServicePlanForUpdate(ctx, mdmdb.GetMDMReturnToServicePlanForUpdateParams{EnrolmentID: signer.ID, DeviceChannelID: channel.DeviceChannelID})
	if errors.Is(err, pgx.ErrNoRows) {
		if prepared != nil {
			if err = compareRTSLocked(ctx, tx, prepared); err != nil {
				return nil, err
			}
		}
		return answerFalse(pgtype.UUID{}, "no-plan")
	}
	if err != nil {
		return nil, err
	}
	if metadata != nil {
		if err = metadata.compare(ctx, tx, service); err != nil {
			return nil, err
		}
	}
	if prepared != nil {
		if err = compareRTSLocked(ctx, tx, prepared); err != nil {
			return nil, err
		}
	}
	if plan.State != "approved" {
		reason := plan.State
		if reason == "consumed" {
			reason = "already-consumed"
		}
		return answerFalse(plan.ID, reason)
	}
	now, err := q.GetMDMReturnToServiceClock(ctx)
	if err != nil {
		return nil, err
	}
	if !now.Time.Before(plan.ExpiresAt.Time) {
		transition, err = beginRTSTransition(ctx, tx, metadata, prepared, signer.ID, plan.ID, channel.DeviceChannelID, "expired", nil)
		if err != nil {
			return nil, err
		}
		stamp, expireErr := q.ExpireMDMReturnToServicePlan(ctx, plan.ID)
		if errors.Is(expireErr, pgx.ErrNoRows) {
			return nil, ErrUnsupported
		}
		if expireErr != nil {
			return nil, expireErr
		}
		if err = transition.bind(ctx, tx, stamp); err != nil {
			return nil, err
		}
		if err = q.DeleteMDMReturnToServiceWiFi(ctx, plan.ID); err != nil {
			return nil, err
		}
		return answerFalse(plan.ID, "expired")
	}
	if !bytes.Equal(plan.ApprovedCertificateSha256, digest[:]) {
		return answerFalse(plan.ID, "digest-mismatch")
	}
	if !plan.ApprovedAt.Valid || !plan.ExpiresAt.Valid || now.Time.Before(plan.ApprovedAt.Time) || plan.ExpiresAt.Time.Sub(plan.ApprovedAt.Time) > time.Duration(returnToServiceLimits.MaximumPlanLifetimeSeconds)*time.Second {
		return answerFalse(plan.ID, "ineligible")
	}
	if err = requireRTSApproval(ctx, tx, plan.ID); err != nil {
		return nil, err
	}
	if metadata != nil && (metadata.reason != "" || prepared == nil) {
		return nil, ErrUnauthenticated
	}
	response := map[string]any{"Enabled": true}
	var wifi, bootstrap []byte
	defer func() { clear(wifi); clear(bootstrap) }()
	if len(plan.WifiSha256) != 0 {
		sealed, err := q.GetMDMReturnToServiceWiFi(ctx, plan.ID)
		if err != nil {
			return nil, mdmboundary.ErrEscrowUnavailable
		}
		expected := rtsWiFiRecordID(uuid.UUID(plan.ID.Bytes))
		if !sealed.RecordID.Valid || uuid.UUID(sealed.RecordID.Bytes) != expected || sealed.DekGeneration != 1 || sealed.AadVersion != 1 {
			return nil, mdmboundary.ErrEscrowUnavailable
		}
		if prepared == nil {
			return nil, mdmboundary.ErrEscrowUnavailable
		}
		prepared.material.mu.Lock()
		if prepared.valid(ctx) {
			wifi = bytes.Clone(prepared.material.wifi)
		} else {
			err = ErrUnauthenticated
		}
		prepared.material.mu.Unlock()
		if err != nil {
			return nil, err
		}
		wifiDigest := sha256.Sum256(wifi)
		if !bytes.Equal(wifiDigest[:], plan.WifiSha256) {
			return nil, mdmboundary.ErrEscrowUnavailable
		}
		response["WiFiProfileData"] = wifi
	}
	if plan.AppPreservation {
		escrow, err := q.GetMDMBootstrapEscrow(ctx, channel.DeviceChannelID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			if escrow.DekGeneration != 1 || escrow.AadVersion != 1 || uuid.UUID(escrow.ID.Bytes) != escrowRecordID("bootstrap", channel.DeviceChannelID) {
				return nil, mdmboundary.ErrEscrowUnavailable
			}
			if prepared == nil {
				return nil, mdmboundary.ErrEscrowUnavailable
			}
			prepared.material.mu.Lock()
			if prepared.valid(ctx) {
				bootstrap = bytes.Clone(prepared.material.bootstrap)
			} else {
				err = ErrUnauthenticated
			}
			prepared.material.mu.Unlock()
			if err != nil {
				return nil, err
			}
			response["BootstrapToken"] = bootstrap
		}
	}
	envelope := map[string]any{"ReturnToService": response}
	if plan.PreserveDataPlan && rtsVersionAtLeast(signer.OsVersion, 26, 4) {
		envelope["PreserveDataPlan"] = true
	}
	if plan.ShouldRetryEnrollment && rtsVersionAtLeast(signer.OsVersion, 27, 0) {
		response["ShouldRetryEnrollment"] = true
	}
	// MDMProfileData is never constructed. Marshal before authority is committed.
	body, err := plist.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	keepBody := false
	defer func() {
		if !keepBody {
			clear(body)
		}
	}()
	if err = validateSigner(); err != nil {
		return nil, err
	}
	transition, err = beginRTSTransition(ctx, tx, metadata, prepared, signer.ID, plan.ID, channel.DeviceChannelID, "consumed", request.BodySHA256[:])
	if err != nil {
		return nil, err
	}
	stamp, consumeErr := q.ConsumeMDMReturnToServicePlan(ctx, mdmdb.ConsumeMDMReturnToServicePlanParams{PlanID: plan.ID, EnrolmentID: signer.ID, DeviceChannelID: channel.DeviceChannelID, CertificateSha256: digest[:], CertificateDer: der, BodySha256: request.BodySHA256[:]})
	if consumeErr != nil && !errors.Is(consumeErr, pgx.ErrNoRows) {
		return nil, consumeErr
	}
	if errors.Is(consumeErr, pgx.ErrNoRows) {
		if err = validateSigner(); err != nil {
			return nil, err
		}
		// Consume wrote zero rows; do not consume its meaningless return value.
		// Preserve native expiry fallback and declare it from the SAME preimage.
		if err = transition.declare(ctx, tx, "expired", nil); err != nil {
			return nil, err
		}
		expired, expireErr := q.ExpireMDMReturnToServicePlan(ctx, plan.ID)
		if errors.Is(expireErr, pgx.ErrNoRows) {
			return nil, ErrUnsupported
		}
		if expireErr != nil {
			return nil, expireErr
		}
		if err = transition.bind(ctx, tx, expired); err != nil {
			return nil, err
		}
		if err = q.DeleteMDMReturnToServiceWiFi(ctx, plan.ID); err != nil {
			return nil, err
		}
		return answerFalse(plan.ID, "expired")
	}
	if err = transition.bind(ctx, tx, stamp); err != nil {
		return nil, err
	}
	if err = q.DeleteMDMReturnToServiceWiFi(ctx, plan.ID); err != nil {
		return nil, err
	}
	audit, err = rtsAudit(ctx, tx, "mdm.return-to-service.answered", signer.ID, plan.ID, true, "consumed", len(bootstrap) > 0, plan.AppPreservation && len(bootstrap) == 0)
	if err != nil {
		return nil, err
	}
	if err = finalTail(); err != nil {
		return nil, err
	}
	if err = validateSigner(); err != nil {
		return nil, err
	}
	fresh, err := q.GetMDMReturnToServiceClock(ctx)
	if err != nil || !fresh.Time.Before(plan.ExpiresAt.Time) {
		return nil, ErrUnauthenticated
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	keepBody = true
	return body, nil
}

// requireRTSApproval checks historical attribution, not current browser or
// bearer credentials. Batch A makes the session snapshot and the agent-use
// link mutually exclusive. The foreign key alone permits unrelated audit
// events, so a bearer approval must identify its actor's destructive-route use.
func requireRTSApproval(ctx context.Context, tx pgx.Tx, planID pgtype.UUID) error {
	const destructiveOperation = "POST /api/v1/mdm/enrolments/{enrolmentId}/destructive-commands"
	var approved bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
  SELECT 1 FROM mdm_return_to_service_plans p WHERE p.id=$1
  AND (p.approved_session_id IS NOT NULL OR EXISTS (
    SELECT 1 FROM api_token_audit_events u WHERE u.id=p.approved_agent_use_id
      AND u.actor_user_id=p.approved_by AND u.actor_kind='api-token' AND u.operation='use'
      AND u.scopes=ARRAY['agent:operations']::text[] AND u.request_operation=$2
      AND u.occurred_at<=p.approved_at
  ))
)`, planID, destructiveOperation).Scan(&approved)
	if err != nil {
		return err
	}
	if !approved {
		return ErrUnauthenticated
	}
	return nil
}

func rtsEligible(target mdmdb.GetMDMReturnToServiceSignerRow) bool {
	return target.Platform.Valid && target.Platform.String == "ios" && target.ModelFamily.Valid && (target.ModelFamily.String == "iPhone" || target.ModelFamily.String == "iPad") && target.OperatingSystem == "iOS" && target.SupervisionKnown && target.Supervised && target.Ade && !target.SharedIpad && target.Channel == "device" && target.Scope == "system" && target.Enrollment != "user" && rtsVersionAtLeast(target.OsVersion, 26, 0)
}
func rtsVersionAtLeast(version string, major, minor int) bool {
	parts := strings.Split(version, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return false
	}
	nums := [3]int{}
	for i, p := range parts {
		if p == "" {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return false
		}
		nums[i] = n
	}
	return nums[0] > major || nums[0] == major && nums[1] >= minor
}
func rtsWiFiRecordID(plan uuid.UUID) uuid.UUID {
	return uuid.NewHash(sha256.New(), uuid.NameSpaceURL, []byte("https://brewmdm.app/mdm/escrow/rts-wifi/"+plan.String()), 8)
}
