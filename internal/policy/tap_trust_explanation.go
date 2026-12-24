package policy

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// EffectivePolicyTapTrust is the tap trust the selected policy gives one device,
// and what the device said it applied of exactly that set.
type EffectivePolicyTapTrust struct {
	// Supported says that the device's pairing stands now and that its agent last
	// signed in as one that applies tap trust. Publishing does not change it. Any
	// other device gets no trusted taps.
	Supported bool `json:"supported"`
	// UnsupportedReason says why Supported is false, and is null when it is true.
	// It speaks for trusted taps only: an agent that reads nothing but group
	// version locks still gets its lock while its pairing stands.
	UnsupportedReason *TapTrustUnsupportedReason `json:"unsupportedReason"`
	// Delivered says that the newest policy the device fetched carries exactly
	// this set. A policy published since may carry the same set.
	Delivered bool                        `json:"delivered"`
	Taps      []EffectivePolicyTrustedTap `json:"taps"`
	Refused   []EffectivePolicyRefusedTap `json:"refused"`
	// Report is null until this set was delivered and the device reported on it.
	// A report on an earlier set may name the same tap at another remote.
	Report *EffectivePolicyTapTrustReport `json:"report"`
}

// TapTrustUnsupportedReason names what a device lacks before its policy can
// carry trusted taps.
type TapTrustUnsupportedReason string

const (
	// TapTrustAgentNotReady: the pairing stands, so the agent is too old or has
	// not signed in since.
	TapTrustAgentNotReady TapTrustUnsupportedReason = "agent-not-ready"
	// TapTrustMacNotProven: the agent enrolled with a token or an approval that
	// says nothing the server can check about which enrolled Mac it is on.
	TapTrustMacNotProven TapTrustUnsupportedReason = "mac-not-proven"
	// TapTrustPairingWithdrawn: an Owner withdrew the pairing.
	TapTrustPairingWithdrawn TapTrustUnsupportedReason = "pairing-withdrawn"
	// TapTrustTokenContested: two device keys presented the token that automatic
	// agent rollout sent to this Mac.
	TapTrustTokenContested TapTrustUnsupportedReason = "token-contested"
	// TapTrustEnrolmentChanged: the MDM enrolment the pairing names has ended or
	// has been replaced.
	TapTrustEnrolmentChanged TapTrustUnsupportedReason = "enrolment-changed"
	// TapTrustLinkNotVerified: what the agent reports does not match the Mac, has
	// not been compared yet, or an Owner removed the link.
	TapTrustLinkNotVerified TapTrustUnsupportedReason = "link-not-verified"
)

type EffectivePolicyTrustedTap struct {
	Identity  string                               `json:"identity"`
	Remote    string                               `json:"remote"`
	Sources   []string                             `json:"sources"`
	Brewfiles []EffectivePolicyExplanationBrewfile `json:"brewfiles"`
}

type EffectivePolicyRefusedTap struct {
	Identity string `json:"identity"`
	Reason   string `json:"reason"`
}

// EffectivePolicyTapTrustReport is the device's newest report for the newest
// policy it fetched. AppliedTaps is null when the device could not read its own
// trust, and empty when it trusts none of the taps in that policy.
type EffectivePolicyTapTrustReport struct {
	State       string    `json:"state"`
	ObservedAt  time.Time `json:"observedAt"`
	ReceivedAt  time.Time `json:"receivedAt"`
	AppliedTaps *[]string `json:"appliedTaps"`
}

func explainTapTrust(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, deviceID uuid.UUID, baselineRevision int64, payload protocol.EffectivePolicyPayloadV2) (EffectivePolicyTapTrust, error) {
	selection, err := resolveTapTrust(ctx, tx, queries, baselineRevision, payload)
	if err != nil {
		return EffectivePolicyTapTrust{}, err
	}
	result := EffectivePolicyTapTrust{Taps: []EffectivePolicyTrustedTap{}, Refused: []EffectivePolicyRefusedTap{}}
	for _, entry := range selection.entries {
		tap := EffectivePolicyTrustedTap{Identity: entry.Identity, Remote: entry.Remote, Sources: entry.Sources, Brewfiles: []EffectivePolicyExplanationBrewfile{}}
		if slices.Contains(entry.Sources, protocol.TapTrustV1SourceDeliveredBrewfile) {
			tap.Brewfiles = append(tap.Brewfiles, selection.brewfiles[entry.Identity]...)
		}
		result.Taps = append(result.Taps, tap)
	}
	for _, refusal := range selection.refusals {
		result.Refused = append(result.Refused, EffectivePolicyRefusedTap{Identity: refusal.Identity, Reason: string(refusal.Reason)})
	}
	ready, fetched, err := tapTrustAgent(ctx, tx, deviceID)
	if err != nil {
		return EffectivePolicyTapTrust{}, err
	}
	missing, err := tapTrustPairing(ctx, tx, deviceID)
	if err != nil {
		return EffectivePolicyTapTrust{}, err
	}
	// What the agent signed in as is history. A device that has lost its pairing
	// since is refused at its next fetch, so the pairing is asked first.
	if missing == nil && !ready {
		notReady := TapTrustAgentNotReady
		missing = &notReady
	}
	if missing != nil {
		result.UnsupportedReason = missing
		return result, nil
	}
	result.Supported = true
	issued, err := loadStandingCombined(ctx, tx, deviceID, fetched)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return EffectivePolicyTapTrust{}, err
	}
	result.Delivered = slices.EqualFunc(issued.taps, selection.entries, func(a, b protocol.TapTrustEntryV1) bool {
		return a.Identity == b.Identity && a.Remote == b.Remote && slices.Equal(a.Sources, b.Sources)
	})
	if !result.Delivered {
		return result, nil
	}
	if result.Report, err = newestTapTrustReport(ctx, tx, deviceID, fetched, issued); err != nil {
		return EffectivePolicyTapTrust{}, err
	}
	return result, nil
}

// tapTrustAgent reads whether the device's agent last signed in as one that
// applies tap trust, and the newest policy revision the device fetched, or zero.
// The device head cannot answer either: a fleet publication moves it before the
// device fetches. Enrolment and key rotation open sessions that say nothing
// about the agent's readers, so only a sign-in counts. Retention removes old
// sign-ins, and then the policy last fetched says what the agent could read.
func tapTrustAgent(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (supported bool, fetched int64, err error) {
	err = tx.QueryRow(ctx, `SELECT coalesce(
			(SELECT s.reader_capabilities=$2 FROM device_sessions s
				JOIN device_authentication_challenges c ON c.id=s.authentication_challenge_id AND c.purpose='device-session'
				WHERE s.device_id=$1 ORDER BY s.created_at DESC,s.id LIMIT 1),
			EXISTS(SELECT 1 FROM policy_reader_issuances i WHERE i.device_id=$1 AND i.effective_revision=newest.revision AND i.tier='combined')),
			newest.revision
		FROM (SELECT coalesce(max(effective_revision),0) AS revision FROM policy_delivery_records WHERE endpoint_id=$1) newest`,
		deviceID, combinedReaders).Scan(&supported, &fetched)
	if err != nil {
		return false, 0, ErrPolicyUnavailable
	}
	return supported, fetched, nil
}

// tapTrustPairing says what the device's pairing lacks now, or nil while it
// stands. reader_pair_matches decides that, as it does for a sign-in and a
// fetch; the rest only says which part is missing.
func tapTrustPairing(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (*TapTrustUnsupportedReason, error) {
	var missing *TapTrustUnsupportedReason
	err := tx.QueryRow(ctx, `WITH link AS (
			SELECT e.id AS enrolment,d.authentication_generation AS generation FROM mdm_agent_device_correlations c
			JOIN mdm_devices d ON d.device_channel_id=c.device_channel_id JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id
			WHERE c.agent_device_id=$1 AND c.status='verified'
		), confirmed AS (
			SELECT a.reader_withdrawn_at IS NOT NULL AS withdrawn FROM device_enrollment_claims c
			JOIN device_enrollment_approvals a ON a.claim_id=c.id WHERE c.reserved_device_id=$1 AND a.reader_occurrence_id IS NOT NULL
		), sent AS (
			SELECT r.contested_at IS NOT NULL AS contested,
				e.enabled AND NOT e.checked_out AND d.authentication_generation=r.authentication_generation
				AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments gone WHERE gone.enrolment_id=e.id
					AND NOT EXISTS (SELECT 1 FROM mdm_device_channel_reinstatements back WHERE back.retirement_id=gone.retirement_id)) AS current
			FROM mdm_agent_rollout_deliveries r JOIN mdm_enrolments e ON e.id=r.enrolment_id
			JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id WHERE r.endpoint_id=$1 AND r.state='enrolled'
		) SELECT CASE
			WHEN EXISTS (SELECT 1 FROM link WHERE reader_pair_matches($1,link.enrolment,link.generation)) THEN NULL
			WHEN EXISTS (SELECT 1 FROM confirmed WHERE withdrawn) THEN 'pairing-withdrawn'
			WHEN EXISTS (SELECT 1 FROM sent WHERE contested) THEN 'token-contested'
			WHEN NOT EXISTS (SELECT 1 FROM confirmed) AND NOT EXISTS (SELECT 1 FROM sent) THEN 'mac-not-proven'
			WHEN EXISTS (SELECT 1 FROM sent WHERE current IS NOT TRUE) OR EXISTS (SELECT 1 FROM link) THEN 'enrolment-changed'
			ELSE 'link-not-verified' END`, deviceID).Scan(&missing)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	return missing, nil
}

func newestTapTrustReport(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, revision int64, issued standingCombinedPolicy) (*EffectivePolicyTapTrustReport, error) {
	var report EffectivePolicyTapTrustReport
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT state,observed_at,received_at,applied_taps FROM tap_reader_reports
		WHERE device_id=$1 AND effective_revision=$2 ORDER BY observed_at DESC LIMIT 1`, deviceID, revision).Scan(&report.State, &report.ObservedAt, &report.ReceivedAt, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	report.ObservedAt, report.ReceivedAt = report.ObservedAt.UTC(), report.ReceivedAt.UTC()
	if raw == nil {
		return &report, nil
	}
	rows, err := decodeAppliedTaps(raw)
	signed := issued.policy.RepairRows()
	if err != nil || len(signed) != len(issued.taps) {
		return nil, ErrPolicyUnavailable
	}
	// Rows name a tap only by its repair key. The signed rows are in the order
	// of the signed taps, which gives each key its name back.
	applied := []string{}
	for index, row := range signed {
		if slices.Contains(rows, row) {
			applied = append(applied, issued.taps[index].Identity)
		}
	}
	report.AppliedTaps = &applied
	return &report, nil
}
