package command

import (
	"context"
	_ "embed"
	"encoding/json"
	"sync"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

//go:embed linux-offer-limits.v1.json
var linuxOfferLimitsJSON []byte

var linuxOfferWindow = sync.OnceValues(func() (int32, error) {
	var limits struct {
		Version    int   `json:"formatVersion"`
		Candidates int32 `json:"candidatesPerClass"`
	}
	if json.Unmarshal(linuxOfferLimitsJSON, &limits) != nil || limits.Version != 1 || limits.Candidates < 1 {
		return 0, ErrUnavailable
	}
	return limits.Candidates, nil
})

// linuxOfferCandidates reads the queue once before taking policy or endpoint
// locks. Reserve independent windows for work and for changed owner-visible
// reasons. Even a new catalogue withdrawal across the entire queue must leave
// room for the next removal. Already recorded blocks cost no locked work.
//
// This is only a hint. Recheck eligibility, authority, the executor, leases
// and both evidence sources on the locked rows. Work that becomes eligible
// after the snapshot can wait for the next poll.
func linuxOfferCandidates(ctx context.Context, tx pgx.Tx, endpointID, keyID uuid.UUID) ([]uuid.UUID, error) {
	size, err := linuxOfferWindow()
	if err != nil {
		return nil, err
	}
	limits, err := availabilityindex.LimitsV1()
	if err != nil {
		return nil, err
	}
	digest, err := deviceauthv2.ReaderCapabilitySetDigestV11(deviceauthv2.LinuxFormulaReaderCapabilitiesV11())
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `WITH bottles AS (`+linuxBottleRows+`),
	queue AS MATERIALIZED (
		SELECT target.operation_id,target.next_eligible_at,target.state IN ('offered','acknowledged') AS resume,
			target.offer_block_reason,
			CASE
				WHEN operation.expires_at <= statement_timestamp() OR target.active_key_id <> $4
					OR target.authority_version <> endpoint.authority_version
					OR (target.current_delivery_attempt_id IS NOT NULL AND
						(attempt.lease_expires_at IS NULL OR attempt.lease_expires_at <= statement_timestamp()
						 OR attempt.state NOT IN ('offered','acknowledged'))) THEN NULL
				WHEN policy.effective_revision IS NULL THEN 'policy-unavailable'
				WHEN operation.command_kind <> 'homebrew-uninstall' AND bottles.package_identity IS NULL THEN 'missing-bottle'
			END AS reason
		FROM operation_targets target
		JOIN operations operation ON operation.id=target.operation_id
		JOIN managed_endpoints endpoint ON endpoint.id=target.endpoint_id
		LEFT JOIN operation_delivery_attempts attempt ON attempt.id=target.current_delivery_attempt_id
		LEFT JOIN operation_campaign_children campaign_child ON campaign_child.operation_id=target.operation_id
		LEFT JOIN operation_campaigns campaign ON campaign.id=campaign_child.campaign_id
		LEFT JOIN policy_effective_bundles policy ON policy.device_id=target.endpoint_id
			AND policy.effective_revision=target.policy_effective_revision AND policy.reader_capability_set_digest=decode($2,'hex')
		LEFT JOIN bottles ON bottles.package_identity=operation.package_identity
		WHERE target.endpoint_id=$1 AND target.state IN ('offered','acknowledged','queued')
			AND (target.state IN ('offered','acknowledged') OR target.next_eligible_at <= statement_timestamp())
			AND (target.state IN ('offered','acknowledged') OR campaign_child.operation_id IS NULL
			     OR (campaign.state='active' AND campaign.current_stage=campaign_child.stage_number))
	)
	(SELECT operation_id FROM queue WHERE reason IS NULL
	 ORDER BY resume DESC,next_eligible_at,operation_id LIMIT $5)
	UNION ALL
	(SELECT operation_id FROM queue WHERE reason IS NOT NULL AND reason IS DISTINCT FROM offer_block_reason
	 ORDER BY resume DESC,next_eligible_at,operation_id LIMIT $5)`, endpointID, digest, limits.StaleAfter.Seconds(), keyID, size)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}
