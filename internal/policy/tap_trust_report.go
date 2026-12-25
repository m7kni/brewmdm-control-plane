package policy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var (
	ErrTapTrustReportInvalid  = errors.New("tap trust report is invalid")
	ErrTapTrustReportConflict = errors.New("tap trust report conflicts with the current policy")
)

// TapTrustReportReceipt says whether a report was stored now or was already
// held, and when the server first received it.
type TapTrustReportReceipt struct {
	Status     string
	ReceivedAt time.Time
}

// AcceptTapTrustReport records what a Mac says it trusts under the policy it
// last fetched. The report is evidence for the console: it grants nothing and
// changes no policy. The session must belong to the confirmed pair the policy
// was issued to, and the rows must be a subset of the signed ones.
func (service *Service) AcceptTapTrustReport(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) (TapTrustReportReceipt, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return TapTrustReportReceipt{}, ErrPolicyUnavailable
	}
	claimed, err := protocol.DecodeTapTrustApplicationReportV2(raw)
	if err != nil {
		return TapTrustReportReceipt{}, ErrTapTrustReportInvalid
	}
	var receipt TapTrustReportReceipt
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		receipt, err = acceptTapTrustReport(ctx, tx, token, claimed, raw)
		return err
	})
	for _, known := range []error{ErrPolicyUnauthorized, ErrTapTrustReportInvalid, ErrTapTrustReportConflict} {
		if errors.Is(err, known) {
			return TapTrustReportReceipt{}, known
		}
	}
	if err != nil {
		return TapTrustReportReceipt{}, ErrPolicyUnavailable
	}
	return receipt, nil
}

func acceptTapTrustReport(ctx context.Context, tx pgx.Tx, token endpoint.SessionTokenDigest, claimed protocol.TapTrustApplicationReportV2, raw []byte) (TapTrustReportReceipt, error) {
	// Policy fetch takes the same two locks in the same order: shared
	// policy_state against writers, then the endpoint row to order work for one
	// device so its head cannot move between these checks and the write.
	if _, err := LockStateForShare(ctx, tx); err != nil {
		return TapTrustReportReceipt{}, ErrPolicyUnavailable
	}
	session, err := lockPolicyDeviceSession(ctx, tx, token)
	if errors.Is(err, deviceauthority.ErrUnauthorized) {
		return TapTrustReportReceipt{}, ErrPolicyUnauthorized
	}
	if err != nil || !validPolicyDeviceSession(session) {
		return TapTrustReportReceipt{}, ErrPolicyUnavailable
	}
	deviceID := uuid.UUID(session.DeviceID.Bytes)
	if claimed.DeviceID != deviceID.String() || !slices.Equal(session.ReaderCapabilities, combinedReaders) {
		return TapTrustReportReceipt{}, ErrPolicyUnauthorized
	}
	pair, err := lockGroupReaderPair(ctx, tx, session)
	if err != nil {
		return TapTrustReportReceipt{}, err
	}
	revision := int64(claimed.PolicyIdentity.EffectiveRevision) // #nosec G115 -- the protocol bounds it to a safe integer.
	var issuedToPair, current bool
	err = tx.QueryRow(ctx, `SELECT i.enrolment_id=$3 AND i.authentication_generation=$4, h.highest_effective_revision=i.effective_revision
		FROM policy_reader_issuances i JOIN policy_device_heads h USING(device_id)
		WHERE i.device_id=$1 AND i.effective_revision=$2 AND i.tier='combined'`, deviceID, revision, pair.Enrolment, pair.Generation).Scan(&issuedToPair, &current)
	if errors.Is(err, pgx.ErrNoRows) {
		return TapTrustReportReceipt{}, ErrTapTrustReportConflict
	}
	if err != nil {
		return TapTrustReportReceipt{}, ErrPolicyUnavailable
	}
	if !issuedToPair {
		return TapTrustReportReceipt{}, ErrPolicyUnauthorized
	}
	issued, err := loadStandingCombined(ctx, tx, deviceID, revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return TapTrustReportReceipt{}, ErrTapTrustReportConflict
	}
	if err != nil {
		return TapTrustReportReceipt{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil || now.Unix() < 0 {
		return TapTrustReportReceipt{}, ErrPolicyUnavailable
	}
	if !policyTimestampAfter(session.IdleExpiresAt, now) || !policyTimestampAfter(session.AbsoluteExpiresAt, now) {
		return TapTrustReportReceipt{}, ErrPolicyUnauthorized
	}
	report, err := protocol.VerifyTapTrustApplicationReportBindingV12(raw, issued.policy, uint64(now.Unix())) // #nosec G115 -- nonnegative above.
	if err != nil {
		return TapTrustReportReceipt{}, ErrTapTrustReportInvalid
	}
	return storeTapTrustReport(ctx, tx, deviceID, revision, current, report, now)
}

// storeTapTrustReport answers an exact retransmission from the row it already
// holds, even after a newer policy. Any other report must be for the current
// policy and newer than every one held for it, so a replayed or reordered
// report cannot replace later evidence.
func storeTapTrustReport(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, revision int64, current bool, report protocol.TapTrustApplicationReportV2, now time.Time) (TapTrustReportReceipt, error) {
	observed := time.Unix(int64(report.ObservedAt), 0).UTC() // #nosec G115 -- not after the receipt instant.
	var state string
	var applied []byte
	var received time.Time
	err := tx.QueryRow(ctx, `SELECT state,applied_taps,received_at FROM tap_reader_reports
		WHERE device_id=$1 AND effective_revision=$2 AND observed_at=$3`, deviceID, revision, observed).Scan(&state, &applied, &received)
	if err == nil {
		rows, err := decodeAppliedTaps(applied)
		if err != nil {
			return TapTrustReportReceipt{}, ErrPolicyUnavailable
		}
		if state != report.State || !slices.Equal(rows, report.AppliedTaps) {
			return TapTrustReportReceipt{}, ErrTapTrustReportConflict
		}
		return TapTrustReportReceipt{Status: "replayed", ReceivedAt: received.UTC()}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return TapTrustReportReceipt{}, ErrPolicyUnavailable
	}
	if !current {
		return TapTrustReportReceipt{}, ErrTapTrustReportConflict
	}
	var superseded bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tap_reader_reports WHERE device_id=$1 AND effective_revision=$2 AND observed_at>$3)`, deviceID, revision, observed).Scan(&superseded); err != nil {
		return TapTrustReportReceipt{}, ErrPolicyUnavailable
	}
	if superseded {
		return TapTrustReportReceipt{}, ErrTapTrustReportConflict
	}
	// An unavailable report has no rows, which is not the same as none applied.
	var encoded any
	if report.AppliedTaps != nil {
		body, err := json.Marshal(report.AppliedTaps)
		if err != nil {
			return TapTrustReportReceipt{}, ErrPolicyUnavailable
		}
		encoded = string(body)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO tap_reader_reports(device_id,effective_revision,observed_at,received_at,state,applied_taps)
		VALUES($1,$2,$3,$4,$5,$6::jsonb)`, deviceID, revision, observed, now, report.State, encoded); err != nil {
		return TapTrustReportReceipt{}, ErrPolicyUnavailable
	}
	return TapTrustReportReceipt{Status: "committed", ReceivedAt: now.UTC()}, nil
}

func decodeAppliedTaps(raw []byte) ([]protocol.TapTrustRepairRowV2, error) {
	if raw == nil {
		return nil, nil
	}
	var rows []protocol.TapTrustRepairRowV2
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}
