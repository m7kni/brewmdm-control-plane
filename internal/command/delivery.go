package command

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type lockedTargetState struct {
	linux                                bool
	operationID, endpointID, activeKeyID uuid.UUID
	activeKeyFingerprint                 []byte
	authorityVersion                     int64
	policyRevision                       int64
	policyDigest                         []byte
	state                                TargetState
	currentAttemptID                     uuid.UUID
	expiresAt                            time.Time
	requestDigest                        []byte
	commandKind, packageKind, packageID  string
	caskUpgradePolicy                    *string
}

type lockedAttemptState struct {
	state                                string
	attemptNumber                        int64
	offerDigest, offerJSON               []byte
	leaseExpiresAt                       time.Time
	ackRequestDigest, ackReceiptJSON     []byte
	startRequestDigest, startReceiptJSON []byte
	journalDigest                        []byte
	preStateDigest                       []byte
	startedAt                            *time.Time
}

// NextOffer is the only offer-allocation boundary. Both transports call it;
// a concurrent caller receives the already persisted canonical offer.
func (service *Store) NextOffer(ctx context.Context, binding DeviceBinding) (protocol.OperationOfferV1, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return protocol.OperationOfferV1{}, ErrInvalid
	}
	endpointID, keyID, sessionID, err := parseBinding(binding)
	if err != nil {
		return protocol.OperationOfferV1{}, ErrUnauthorized
	}
	// A terminal campaign target can restart the transaction, but not the
	// fetch. Do not retry or recount entries already deferred by this poll.
	fetchDeadline, _ := ctx.Deadline()
	deferred := []uuid.UUID{}
	for {
		var result protocol.OperationOfferV1
		var committedError error
		var retryNextTx bool
		err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			result, committedError, retryNextTx = protocol.OperationOfferV1{}, nil, false
			// Match Start and policy activation: lock policy before the endpoint.
			// A poll with nothing waiting skips policy_state so idle polls do
			// not wait on a policy change, and then never offers: work that
			// arrives during that poll is for the next one.
			waiting, plannedLinux, err := workWaiting(ctx, tx, endpointID)
			if err != nil {
				return ErrUnavailable
			}
			var candidates []uuid.UUID
			if waiting && plannedLinux {
				candidates, err = linuxOfferCandidates(ctx, tx, endpointID, keyID)
				if err != nil {
					return ErrUnavailable
				}
				waiting = len(candidates) != 0
			}
			// A mutation must not be offered when policy selection failed.
			var selectedBaseline int64
			if waiting {
				// Activation takes its user before policy_state. Reserve the next
				// requester's share in that order so a concurrent activation cannot
				// hold the user while waiting for our policy lock. Never wait on a
				// busy lease or requester here: this is not an access decision.
				// CheckDelivery still locks and rechecks the actual selected work.
				if _, err := tx.Exec(ctx, `WITH lease AS MATERIALIZED (
					SELECT singleton FROM group_protected_target_lease WHERE singleton FOR SHARE SKIP LOCKED
				) SELECT u.id FROM users u WHERE EXISTS (SELECT FROM lease) AND u.id=(
					SELECT o.creator_user_id FROM operation_targets t JOIN operations o ON o.id=t.operation_id
					LEFT JOIN operation_campaign_children child ON child.operation_id=o.id
					LEFT JOIN operation_campaigns c ON c.id=child.campaign_id
					WHERE t.endpoint_id=$1 AND t.state='queued' AND t.next_eligible_at<=clock_timestamp()
					AND (child.operation_id IS NULL OR (c.state='active' AND c.current_stage=child.stage_number))
					ORDER BY t.next_eligible_at,t.operation_id LIMIT 1
				) FOR SHARE OF u SKIP LOCKED`, endpointID); err != nil {
					return store.QueryFailure(err, ErrUnavailable)
				}
				if selected, err := policyservice.LockSelectedCoordinates(ctx, tx, endpointID); err == nil {
					selectedBaseline = selected.BaselineRevision
				}
			}
			now, err := store.DatabaseNow(ctx, tx)
			nowUnix := now.Unix()
			if err != nil || nowUnix < 0 {
				return ErrUnavailable
			}
			var endpointStatus string
			var endpointVersion int64
			var linux bool
			if err := tx.QueryRow(ctx, `SELECT status, authority_version, COALESCE(platform='linux',false) FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpointID).Scan(&endpointStatus, &endpointVersion, &linux); errors.Is(err, pgx.ErrNoRows) {
				return ErrUnauthorized
			} else if err != nil {
				return ErrUnavailable
			}
			if endpointStatus != "active" {
				return ErrUnauthorized
			}
			if err := lockDeviceAuthority(ctx, tx, endpointID, keyID, sessionID, now); err != nil {
				return err
			}
			if !waiting || linux != plannedLinux {
				committedError = ErrNotFound
				return nil
			}
			for {
				var previousBlock string
				var personal bool
				var creatorUserID, agentUseID uuid.NullUUID
				var needsSoftware *bool
				target := lockedTargetState{linux: linux}
				var current *uuid.UUID
				var campaignID *uuid.UUID
				var campaignStage *int64
				const selectTarget = `SELECT target.operation_id, target.endpoint_id, target.active_key_id,target.active_key_fingerprint,
			target.authority_version, target.policy_effective_revision, target.policy_envelope_digest,
			target.state, target.current_delivery_attempt_id, operation.expires_at,
			operation.request_digest, operation.command_kind, operation.package_kind, operation.package_identity, operation.cask_upgrade_policy,
			campaign_child.campaign_id,campaign_child.stage_number,coalesce(target.offer_block_reason,''),target.requires_software_manage,
 operation.creator_user_id, COALESCE(target.agent_use_id, (
   SELECT e.id FROM operation_schedules s
   JOIN api_agent_resource_effects r ON r.resource_id=s.id
   JOIN api_token_audit_events e ON e.id=r.use_event_id
   WHERE (s.operation_id=operation.id OR s.campaign_id=campaign_child.campaign_id)
     AND e.operation='use' AND e.request_operation='POST /api/v1/operation-schedules'
   ORDER BY e.occurred_at DESC, e.id DESC LIMIT 1)),
 operation.creator_user_id IS NOT NULL AND NOT EXISTS (SELECT FROM remediation_automatic_actions a WHERE a.operation_id=operation.id)
		FROM operation_targets AS target
		JOIN operations AS operation ON operation.id=target.operation_id
		LEFT JOIN operation_campaign_children AS campaign_child ON campaign_child.operation_id=target.operation_id
		LEFT JOIN operation_campaigns AS campaign ON campaign.id=campaign_child.campaign_id
		WHERE target.endpoint_id=$1 AND target.state IN ('offered','acknowledged','queued')
		  AND (target.state IN ('offered','acknowledged') OR target.next_eligible_at <= $2)
		  AND (target.state IN ('offered','acknowledged')
		       OR campaign_child.operation_id IS NULL
		       OR (campaign.state='active' AND campaign.current_stage=campaign_child.stage_number))
		`
				const priority = ` ORDER BY (target.state IN ('offered','acknowledged')) DESC, target.next_eligible_at, target.operation_id
		LIMIT 1 FOR UPDATE OF target`
				var row pgx.Row
				if linux {
					row = tx.QueryRow(ctx, selectTarget+` AND target.operation_id=ANY($3::uuid[]) AND (cardinality($4::uuid[])=0 OR NOT (target.operation_id=ANY($4::uuid[])))`+priority, endpointID, now, candidates, deferred)
				} else {
					row = tx.QueryRow(ctx, selectTarget+` AND (cardinality($3::uuid[])=0 OR NOT (target.operation_id=ANY($3::uuid[])))`+priority, endpointID, now, deferred)
				}
				err = row.Scan(
					&target.operationID, &target.endpointID, &target.activeKeyID, &target.activeKeyFingerprint, &target.authorityVersion,
					&target.policyRevision, &target.policyDigest, &target.state, &current, &target.expiresAt,
					&target.requestDigest, &target.commandKind, &target.packageKind, &target.packageID, &target.caskUpgradePolicy,
					&campaignID, &campaignStage, &previousBlock, &needsSoftware, &creatorUserID, &agentUseID, &personal)
				if errors.Is(err, pgx.ErrNoRows) {
					committedError = ErrNotFound
					return nil
				}
				if err != nil {
					return ErrUnavailable
				}
				if linux {
					candidates = slices.DeleteFunc(candidates, func(id uuid.UUID) bool { return id == target.operationID })
				}
				if current != nil {
					target.currentAttemptID = *current
				}
				if endpointStatus != "active" || endpointVersion != target.authorityVersion || target.activeKeyID != keyID {
					if err := terminalizeLockedTarget(ctx, service, tx, target, now, "authority-revoked"); err != nil {
						return err
					}
					committedError = ErrUnauthorized
					return nil
				}
				if err := lockDeviceKey(ctx, tx, endpointID, keyID); err != nil {
					if !errors.Is(err, ErrUnauthorized) {
						return err
					}
					if terminalErr := terminalizeLockedTarget(ctx, service, tx, target, now, "authority-revoked"); terminalErr != nil {
						return terminalErr
					}
					committedError = ErrUnauthorized
					return nil
				}
				if err := lockDeviceSession(ctx, tx, endpointID, keyID, sessionID, now); err != nil {
					if !errors.Is(err, ErrUnauthorized) {
						return err
					}
					committedError = err
					return nil
				}
				if err := target.requireExecutor(ctx, tx, sessionID); errors.Is(err, ErrUnauthorized) {
					committedError = ErrNotFound
					return nil
				} else if err != nil {
					return err
				}
				if !target.expiresAt.After(now) {
					if err := expireLockedTarget(ctx, service, tx, target, now); err != nil {
						return err
					}
					if personal && creatorUserID.Valid {
						expiredPending := auth.Pending{
							RequestID: target.operationID,
							UserID:    creatorUserID.UUID,
							TokenUse:  agentUseID,
							Target:    devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpointID},
							ExpiresAt: target.expiresAt,
						}
						expiredDecision := auth.Delivery{
							Result:   auth.Close,
							Reason:   string(audit.AccessDeliveryExpired),
							Evidence: auth.Evidence{Target: expiredPending.Target, TokenUse: agentUseID},
						}
						if entry, err := auth.DeliveryAuditEntry(expiredPending, expiredDecision, now); err != nil || service.appender.Append(ctx, tx, entry) != nil {
							return ErrUnavailable
						}
					}
					if campaignID != nil {
						// Ending a campaign target locks its campaign row via
						// trigger; commit to release it before polling another
						// campaign (#126).
						retryNextTx = true
						return nil
					}
					continue
				}
				resume := target.state == TargetOffered || target.state == TargetAcknowledged
				var attempt lockedAttemptState
				var expiredLease bool
				if resume {
					attempt, err = lockAttempt(ctx, tx, target.operationID, endpointID, target.currentAttemptID)
					if err != nil {
						return err
					}
					expiredLease = !attempt.leaseExpiresAt.After(now) || (attempt.state != "offered" && attempt.state != "acknowledged")
				}
				if expiredLease {
					if err := reclaimLockedLease(ctx, service, tx, target, attempt, now); err != nil {
						return err
					}
					if attempt.attemptNumber >= int64(protocol.OperationTransportMaximumDeliveryAttempts) {
						if campaignID != nil {
							retryNextTx = true
							return nil
						}
						continue
					}
					target.currentAttemptID = uuid.Nil
					target.state = TargetQueued
				}
				// A live lease already belongs to the device. A new attempt,
				// including one after a lost lease, needs a current decision
				// under the shared non-blocking handoff contract.
				var allowedPending *auth.Pending
				var allowedDelivery *auth.Delivery
				if (!resume || expiredLease) && personal {
					var fleetCapability authz.Capability
					if target.commandKind == "homebrew-install" {
						addsTap := false
						if needsSoftware == nil {
							// An older writer recorded the person but not the extra right.
							// Stay in shared policy_state mode so NextOffer never upgrades
							// its FOR SHARE lock to FOR UPDATE in the same transaction (#126).
							var tapErr error
							addsTap, tapErr = InstallAddsTapShared(ctx, tx, protocol.HomebrewPolicyOperationV1Install, protocol.HomebrewPackageReferenceV1{Identity: target.packageID}, []uuid.UUID{endpointID})
							if tapErr != nil {
								return ErrUnavailable
							}
						} else {
							addsTap = *needsSoftware
						}
						if addsTap {
							fleetCapability = authz.SoftwareManage
						}
					}
					pending := auth.Pending{
						RequestID:       target.operationID,
						UserID:          creatorUserID.UUID,
						TokenUse:        agentUseID,
						Operation:       auth.OperationFor("operations.deliver", authz.OperationsCreate),
						FleetCapability: fleetCapability,
						Target:          devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpointID},
						ExpiresAt:       target.expiresAt,
					}
					decision, err := auth.CheckDelivery(ctx, tx, pending, fetchDeadline)
					if err != nil {
						return ErrUnavailable
					}
					switch decision.Result {
					case auth.Defer:
						deferred = append(deferred, target.operationID)
						continue
					case auth.Close:
						if decision.Reason == string(audit.AccessDeliveryExpired) {
							if err := expireLockedTarget(ctx, service, tx, target, now); err != nil {
								return err
							}
						} else {
							if err := terminalizeLockedTarget(ctx, service, tx, target, now, "requester-ended"); err != nil {
								return err
							}
						}
						if entry, err := auth.DeliveryAuditEntry(pending, decision, now); err != nil || service.appender.Append(ctx, tx, entry) != nil {
							return ErrUnavailable
						}
						if campaignID != nil {
							retryNextTx = true
							return nil
						}
						continue
					case auth.Allow:
						allowedPending = &pending
						allowedDelivery = &decision
					}
				}
				if expiredLease {
					continue
				}
				if linux {
					wait, err := target.linuxOfferBlocked(ctx, tx, previousBlock)
					if err != nil {
						return err
					}
					if wait {
						continue
					}
				}
				if resume {
					admitted, err := service.admitOfferVersionCeilings(ctx, tx, target, selectedBaseline, now)
					if err != nil {
						return err
					}
					if !admitted {
						if campaignID != nil {
							retryNextTx = true
							return nil
						}
						continue
					}
					offer, err := protocol.DecodeOperationOfferV1(attempt.offerJSON)
					if err != nil {
						return ErrUnavailable
					}
					result = offer
					return nil
				}
				var attempts int64
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM operation_delivery_attempts WHERE operation_id=$1 AND endpoint_id=$2`, target.operationID, endpointID).Scan(&attempts); err != nil {
					return ErrUnavailable
				}
				if attempts < 0 {
					return ErrUnavailable
				}
				if uint64(attempts) >= protocol.OperationTransportMaximumDeliveryAttempts {
					if err := deadLetterLockedTarget(ctx, service, tx, target, now); err != nil {
						return err
					}
					if campaignID != nil {
						retryNextTx = true
						return nil
					}
					continue
				}
				if campaignID != nil {
					if campaignStage == nil || *campaignStage <= 0 {
						return ErrUnavailable
					}
					var campaignState string
					var currentStage int64
					if err := tx.QueryRow(ctx, `SELECT state,current_stage FROM operation_campaigns
					WHERE id=$1 FOR UPDATE`, *campaignID).Scan(&campaignState, &currentStage); err != nil {
						return ErrUnavailable
					}
					if campaignState != "active" || currentStage != *campaignStage {
						committedError = ErrNotFound
						return nil
					}
				}
				if target.authorityVersion <= 0 || target.policyRevision <= 0 {
					return ErrUnavailable
				}
				admitted, err := service.admitOfferVersionCeilings(ctx, tx, target, selectedBaseline, now)
				if err != nil {
					return err
				}
				if !admitted {
					if campaignID != nil {
						retryNextTx = true
						return nil
					}
					continue
				}
				attemptID := uuid.New()
				leaseExpires := now.Add(time.Duration(protocol.OperationTransportOfferLeaseSeconds) * time.Second)
				leaseExpiresUnix := leaseExpires.Unix()
				if leaseExpiresUnix < 0 {
					return ErrUnavailable
				}
				operation, targetRef, caskUpgradePolicy, ok := protocolOperation(target.commandKind, target.packageKind, target.packageID, target.caskUpgradePolicy)
				if !ok {
					return ErrUnavailable
				}
				draft := protocol.OperationOfferDraftV1{
					OperationID: target.operationID.String(), DeliveryAttemptID: attemptID.String(),
					RequestDigest: encodeDigest(target.requestDigest),
					TargetBinding: protocol.TargetBindingV1{EndpointID: endpointID.String(), DeviceKeyID: keyID.String(), DeviceKeyFingerprint: encodeDigest(target.activeKeyFingerprint), AuthorityVersion: uint64(target.authorityVersion)},
					Operation:     operation, Target: targetRef, CaskUpgradePolicy: caskUpgradePolicy,
					PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: uint64(target.policyRevision), AuthenticatedEnvelopeDigest: encodeDigest(target.policyDigest)},
					OfferedAt:      uint64(nowUnix), LeaseExpiresAt: uint64(leaseExpiresUnix),
				}
				if draft.TargetBinding.DeviceKeyFingerprint == "" {
					return ErrUnavailable
				}
				offer, err := protocol.BuildOperationOfferV1(draft)
				if err != nil {
					return ErrUnavailable
				}
				digest, err := decodeDigest(offer.OfferDigest)
				if err != nil {
					return ErrUnavailable
				}
				offerJSON, err := json.Marshal(offer)
				if err != nil || !protocol.VerifyOperationOfferDigestV1(offer) {
					return ErrUnavailable
				}
				if _, err := tx.Exec(ctx, `INSERT INTO operation_delivery_attempts
			(id,operation_id,endpoint_id,attempt_number,offer_digest,offer_json,state,offered_at,lease_expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,'offered',$7,$8)`, attemptID, target.operationID, endpointID,
					attempts+1, digest, offerJSON, now, leaseExpires); err != nil {
					return storeFault(err)
				}
				command, err := tx.Exec(ctx, `UPDATE operation_targets SET state='offered',current_delivery_attempt_id=$3
			WHERE operation_id=$1 AND endpoint_id=$2 AND state='queued' AND current_delivery_attempt_id IS NULL`, target.operationID, endpointID, attemptID)
				if err != nil {
					return storeFault(err)
				}
				if command.RowsAffected() != 1 {
					return ErrConflict
				}
				if allowedPending != nil && allowedDelivery != nil {
					if entry, err := auth.DeliveryAuditEntry(*allowedPending, *allowedDelivery, now); err != nil || service.appender.Append(ctx, tx, entry) != nil {
						return ErrUnavailable
					}
				}
				result = offer
				return nil
			}
		})
		if err != nil {
			return protocol.OperationOfferV1{}, err
		}
		if retryNextTx {
			continue
		}
		if committedError != nil {
			return protocol.OperationOfferV1{}, committedError
		}
		return result, nil
	}
}

// workWaiting reports, without a lock, whether NextOffer has a target to act on.
// Its conditions are those of the select there: a target that only the select
// finds would never be offered.
func workWaiting(ctx context.Context, tx pgx.Tx, endpointID uuid.UUID) (bool, bool, error) {
	var waiting, linux bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM operation_targets AS target
		LEFT JOIN operation_campaign_children AS campaign_child ON campaign_child.operation_id=target.operation_id
		LEFT JOIN operation_campaigns AS campaign ON campaign.id=campaign_child.campaign_id
		WHERE target.endpoint_id=$1 AND target.state IN ('offered','acknowledged','queued')
		  AND (target.state IN ('offered','acknowledged') OR target.next_eligible_at <= clock_timestamp())
		  AND (target.state IN ('offered','acknowledged')
		       OR campaign_child.operation_id IS NULL
		       OR (campaign.state='active' AND campaign.current_stage=campaign_child.stage_number))),
		coalesce((SELECT platform='linux' FROM managed_endpoints WHERE id=$1),false)`, endpointID).Scan(&waiting, &linux)
	return waiting, linux, err
}

// admitOfferVersionCeilings ends a held target before allocating or replaying
// its offer, using the same terminal disposition as Start.
func (service *Store) admitOfferVersionCeilings(ctx context.Context, tx pgx.Tx, target lockedTargetState, selectedBaseline int64, now time.Time) (bool, error) {
	err := admitTargetVersionCeilings(ctx, tx, target, selectedBaseline)
	if errors.Is(err, ErrVersionCeiling) {
		return false, failLockedTarget(ctx, service, tx, target, now, "policy-changed")
	}
	return err == nil, err
}

func (service *Store) Acknowledge(ctx context.Context, binding DeviceBinding, input protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return protocol.OperationAcknowledgementReceiptV1{}, ErrInvalid
	}
	requestDigest, requestJSON, err := validatedProtocol(input)
	if err != nil {
		return protocol.OperationAcknowledgementReceiptV1{}, ErrInvalid
	}
	endpointID, keyID, sessionID, operationID, attemptID, offerDigest, err := parseIngress(binding, input.OperationID, input.DeliveryAttemptID, input.OfferDigest)
	if err != nil {
		return protocol.OperationAcknowledgementReceiptV1{}, ErrUnauthorized
	}
	journalDigest, err := decodeDigest(input.JournalDigest)
	if err != nil {
		return protocol.OperationAcknowledgementReceiptV1{}, ErrInvalid
	}
	var receipt protocol.OperationAcknowledgementReceiptV1
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		nowUnix := now.Unix()
		if err != nil || nowUnix < 0 {
			return ErrUnavailable
		}
		target, err := lockTarget(ctx, tx, endpointID, operationID)
		if err != nil {
			return err
		}
		if target.activeKeyID != keyID {
			return ErrUnauthorized
		}
		if err := lockDeviceAuthority(ctx, tx, endpointID, keyID, sessionID, now); err != nil {
			return err
		}
		if err := target.requireExecutor(ctx, tx, sessionID); err != nil {
			return err
		}
		attempt, err := lockAttempt(ctx, tx, operationID, endpointID, attemptID)
		if err != nil {
			return err
		}
		if target.currentAttemptID != attemptID || !bytes.Equal(attempt.offerDigest, offerDigest) {
			return ErrUnauthorized
		}
		if len(attempt.ackRequestDigest) != 0 {
			if !bytes.Equal(attempt.ackRequestDigest, requestDigest) {
				return ErrConflict
			}
			decoded, err := protocol.DecodeOperationAcknowledgementReceiptV1(attempt.ackReceiptJSON)
			if err != nil {
				return ErrUnavailable
			}
			receipt = decoded
			return nil
		}
		if target.state != TargetOffered || attempt.state != "offered" || !attempt.leaseExpiresAt.After(now) {
			return ErrConflict
		}
		receipt = protocol.OperationAcknowledgementReceiptV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			OperationID:     input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest,
			JournalDigest: input.JournalDigest, State: "acknowledged", AcceptedAt: uint64(nowUnix),
		}
		receiptJSON, err := json.Marshal(receipt)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := protocol.BuildOperationBytesV1(receipt); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_acknowledgements
			(delivery_attempt_id,operation_id,endpoint_id,offer_digest,request_digest,request_json,receipt_json,journal_digest,acknowledged_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, attemptID, operationID, endpointID, offerDigest,
			requestDigest, requestJSON, receiptJSON, journalDigest, now); err != nil {
			return storeFault(err)
		}
		if command, err := tx.Exec(ctx, `UPDATE operation_delivery_attempts SET state='acknowledged'
			WHERE id=$1 AND state='offered'`, attemptID); err != nil {
			return storeFault(err)
		} else if command.RowsAffected() != 1 {
			return ErrConflict
		}
		command, err := tx.Exec(ctx, `UPDATE operation_targets SET state='acknowledged'
			WHERE operation_id=$1 AND endpoint_id=$2 AND current_delivery_attempt_id=$3 AND state='offered'`, operationID, endpointID, attemptID)
		if err != nil {
			return storeFault(err)
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return protocol.OperationAcknowledgementReceiptV1{}, err
	}
	return receipt, nil
}

func validatedProtocol(value any) ([]byte, []byte, error) {
	digest, err := protocol.HashOperationV1(value)
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, nil, err
	}
	return digest[:], raw, nil
}

func parseBinding(binding DeviceBinding) (uuid.UUID, uuid.UUID, uuid.UUID, error) {
	endpointID, err := canonicalUUID(binding.EndpointID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, err
	}
	keyID, err := canonicalUUID(binding.KeyID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, err
	}
	sessionID, err := canonicalUUID(binding.SessionID)
	return endpointID, keyID, sessionID, err
}

func parseIngress(binding DeviceBinding, operationText, attemptText, offerText string) (uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, []byte, error) {
	endpointID, keyID, sessionID, err := parseBinding(binding)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, nil, err
	}
	operationID, err := canonicalUUID(operationText)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, nil, err
	}
	attemptID, err := canonicalUUID(attemptText)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, nil, err
	}
	offerDigest, err := decodeDigest(offerText)
	return endpointID, keyID, sessionID, operationID, attemptID, offerDigest, err
}

func lockDeviceAuthority(ctx context.Context, tx pgx.Tx, endpointID, keyID, sessionID uuid.UUID, now time.Time) error {
	if err := lockDeviceKey(ctx, tx, endpointID, keyID); err != nil {
		return err
	}
	if err := lockDeviceSession(ctx, tx, endpointID, keyID, sessionID, now); err != nil {
		return err
	}
	if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, endpointID.String()); err != nil {
		return ErrUnavailable
	}
	return nil
}

func lockDeviceKey(ctx context.Context, tx pgx.Tx, endpointID, keyID uuid.UUID) error {
	var keyStatus string
	err := tx.QueryRow(ctx, `SELECT status FROM device_keys WHERE device_id=$1 AND id=$2 FOR UPDATE`, endpointID, keyID).Scan(&keyStatus)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && keyStatus != "active") {
		return ErrUnauthorized
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func lockDeviceSession(ctx context.Context, tx pgx.Tx, endpointID, keyID, sessionID uuid.UUID, now time.Time) error {
	var status string
	var idle, absolute time.Time
	err := tx.QueryRow(ctx, `SELECT status,idle_expires_at,absolute_expires_at FROM device_sessions
		WHERE id=$1 AND device_id=$2 AND key_id=$3 FOR UPDATE`, sessionID, endpointID, keyID).Scan(&status, &idle, &absolute)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (status != "active" || !idle.After(now) || !absolute.After(now))) {
		return ErrUnauthorized
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// validateLockedDeviceSession rechecks the decision-time predicates without
// acquiring another lock. The caller must already hold the session row lock.
func validateLockedDeviceSession(ctx context.Context, tx pgx.Tx, endpointID, keyID, sessionID uuid.UUID, now time.Time) error {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT status='active' AND idle_expires_at>$4 AND absolute_expires_at>$4
		FROM device_sessions WHERE id=$1 AND device_id=$2 AND key_id=$3`, sessionID, endpointID, keyID, now).Scan(&valid)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !valid) {
		return ErrUnauthorized
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func protocolOperation(command, kind, identity string, caskUpgradePolicy *string) (protocol.HomebrewPolicyOperationV1, protocol.HomebrewPackageReferenceV1, *protocol.HomebrewCaskUpgradePolicyV1, bool) {
	operation := protocol.HomebrewPolicyOperationV1(bytes.TrimPrefix([]byte(command), []byte("homebrew-")))
	target := protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1(kind), Identity: identity}
	var policy *protocol.HomebrewCaskUpgradePolicyV1
	if caskUpgradePolicy != nil {
		value := protocol.HomebrewCaskUpgradePolicyV1(*caskUpgradePolicy)
		policy = &value
	}
	return operation, target, policy, validOperationTargetWithCaskUpgradePolicy(operation, target, policy)
}

func lockTarget(ctx context.Context, tx pgx.Tx, endpointID, operationID uuid.UUID) (lockedTargetState, error) {
	var endpointStatus string
	var endpointVersion int64
	var linux bool
	err := tx.QueryRow(ctx, `SELECT status,authority_version,COALESCE(platform='linux',false) FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpointID).Scan(&endpointStatus, &endpointVersion, &linux)
	if errors.Is(err, pgx.ErrNoRows) {
		return lockedTargetState{}, ErrUnauthorized
	}
	if err != nil {
		return lockedTargetState{}, ErrUnavailable
	}
	target := lockedTargetState{linux: linux}
	var current *uuid.UUID
	err = tx.QueryRow(ctx, `SELECT target.operation_id,target.endpoint_id,target.active_key_id,target.active_key_fingerprint,target.authority_version,
		target.policy_effective_revision,target.policy_envelope_digest,target.state,target.current_delivery_attempt_id,
		operation.expires_at,operation.request_digest,operation.command_kind,operation.package_kind,operation.package_identity,operation.cask_upgrade_policy
		FROM operation_targets target JOIN operations operation ON operation.id=target.operation_id
		WHERE target.operation_id=$1 AND target.endpoint_id=$2 FOR UPDATE OF target`, operationID, endpointID).Scan(
		&target.operationID, &target.endpointID, &target.activeKeyID, &target.activeKeyFingerprint, &target.authorityVersion,
		&target.policyRevision, &target.policyDigest, &target.state, &current, &target.expiresAt,
		&target.requestDigest, &target.commandKind, &target.packageKind, &target.packageID, &target.caskUpgradePolicy)
	if errors.Is(err, pgx.ErrNoRows) {
		return lockedTargetState{}, ErrUnauthorized
	}
	if err != nil {
		return lockedTargetState{}, ErrUnavailable
	}
	if current != nil {
		target.currentAttemptID = *current
	}
	if endpointStatus != "active" || endpointVersion != target.authorityVersion {
		return target, ErrUnauthorized
	}
	return target, nil
}

func lockAttempt(ctx context.Context, tx pgx.Tx, operationID, endpointID, attemptID uuid.UUID) (lockedAttemptState, error) {
	var result lockedAttemptState
	err := tx.QueryRow(ctx, `SELECT attempt.state,attempt.attempt_number,attempt.offer_digest,attempt.offer_json,attempt.lease_expires_at,
		ack.request_digest,ack.receipt_json,start_record.request_digest,start_record.receipt_json,
		ack.journal_digest,start_record.pre_state_digest,start_record.started_at
		FROM operation_delivery_attempts AS attempt
		LEFT JOIN operation_acknowledgements AS ack ON ack.delivery_attempt_id=attempt.id
		LEFT JOIN operation_starts AS start_record ON start_record.delivery_attempt_id=attempt.id
		WHERE attempt.id=$1 AND attempt.operation_id=$2 AND attempt.endpoint_id=$3 FOR UPDATE OF attempt`, attemptID, operationID, endpointID).Scan(
		&result.state, &result.attemptNumber, &result.offerDigest, &result.offerJSON, &result.leaseExpiresAt,
		&result.ackRequestDigest, &result.ackReceiptJSON, &result.startRequestDigest, &result.startReceiptJSON,
		&result.journalDigest, &result.preStateDigest, &result.startedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return lockedAttemptState{}, ErrUnauthorized
	}
	if err != nil {
		return lockedAttemptState{}, ErrUnavailable
	}
	return result, nil
}

func terminalizeLockedTarget(ctx context.Context, service *Store, tx pgx.Tx, target lockedTargetState, now time.Time, disposition string) error {
	if terminalTargetState(target.state) {
		return nil
	}
	if target.currentAttemptID != uuid.Nil {
		if _, err := tx.Exec(ctx, `UPDATE operation_delivery_attempts SET state='target-authority-revoked',terminal_at=$2,terminal_disposition=$3
			WHERE id=$1 AND state IN ('offered','acknowledged','running')`, target.currentAttemptID, now, disposition); err != nil {
			return storeFault(err)
		}
	}
	command, err := tx.Exec(ctx, `UPDATE operation_targets SET state='target-authority-revoked',terminal_at=$3,terminal_disposition=$4
		WHERE operation_id=$1 AND endpoint_id=$2 AND state IN ('queued','offered','acknowledged','running')`, target.operationID, target.endpointID, now, disposition)
	if err != nil {
		return storeFault(err)
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	auditReason := audit.OperationTerminalDisposition(disposition)
	if disposition == "requester-ended" {
		auditReason = audit.OperationTerminalAuthorityRevoked
	}
	entry, err := audit.NewOperationTargetTerminal(audit.Server(), target.operationID.String(), target.endpointID.String(), audit.OperationTargetAuthorityRevoked, auditReason, now)
	if err != nil || service.appender.Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

func deadLetterLockedTarget(ctx context.Context, service *Store, tx pgx.Tx, target lockedTargetState, now time.Time) error {
	var attemptID uuid.UUID
	var offerDigest []byte
	if err := tx.QueryRow(ctx, `SELECT id,offer_digest FROM operation_delivery_attempts WHERE operation_id=$1 AND endpoint_id=$2 ORDER BY attempt_number DESC LIMIT 1 FOR UPDATE`, target.operationID, target.endpointID).Scan(&attemptID, &offerDigest); err != nil {
		return ErrUnavailable
	}
	failure := sha256.Sum256(append([]byte("brewmdm.operation.dead-letter.v1\x00"), offerDigest...))
	command, err := tx.Exec(ctx, `UPDATE operation_delivery_attempts SET state='dead-lettered',terminal_at=$2,terminal_disposition='attempts-exhausted' WHERE id=$1 AND state='lease-lost'`, attemptID, now)
	if err != nil {
		return storeFault(err)
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	if _, err := tx.Exec(ctx, `INSERT INTO operation_dead_letters(operation_id,endpoint_id,delivery_attempt_id,disposition,failure_digest,created_at) VALUES($1,$2,$3,'attempts-exhausted',$4,$5)`, target.operationID, target.endpointID, attemptID, failure[:], now); err != nil {
		return storeFault(err)
	}
	command, err = tx.Exec(ctx, `UPDATE operation_targets SET state='failed',terminal_at=$3,terminal_disposition='attempts-exhausted' WHERE operation_id=$1 AND endpoint_id=$2 AND state='queued'`, target.operationID, target.endpointID, now)
	if err != nil {
		return storeFault(err)
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	dead, err := audit.NewOperationTargetDeadLettered(audit.Server(), target.operationID.String(), target.endpointID.String(), attemptID.String(), audit.OperationTerminalAttemptsExhausted, now)
	if err != nil || service.appender.Append(ctx, tx, dead) != nil {
		return ErrUnavailable
	}
	terminal, err := audit.NewOperationTargetTerminal(audit.Server(), target.operationID.String(), target.endpointID.String(), audit.OperationTargetFailed, audit.OperationTerminalAttemptsExhausted, now)
	if err != nil || service.appender.Append(ctx, tx, terminal) != nil {
		return ErrUnavailable
	}
	return nil
}
