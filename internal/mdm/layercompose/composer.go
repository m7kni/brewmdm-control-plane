package layercompose

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type layerHead struct {
	dirty, evaluated, accepted, sequence int64
	revision                             []byte
	acceptedEvaluation                   *uuid.UUID
	correlationAgent                     *uuid.UUID
	targeting                            string
}
type layerClaim struct {
	id                         uuid.UUID
	revision                   int64
	selector, authoring, state string
	selectorID                 uuid.UUID
	selectorRevision           *int64
	priority                   *int
	priorityRevision           *int64
	profileID                  *uuid.UUID
	identifier, profileUUID    string
	raw, rawDigest             []byte
	profileSource              string // Set by the cohort read ahead only.
	payloadTypes               []string
	absent                     []string
	documentID                 *uuid.UUID
	escrowKeyID                uuid.UUID
	filevaultInvalid           bool
	mdmMembership, carried     bool
}
type claimInput struct {
	AssignmentID     uuid.UUID `json:"assignmentId"`
	Revision         int64     `json:"revision"`
	SelectorKind     string    `json:"selectorKind"`
	SelectorID       uuid.UUID `json:"selectorId"`
	SelectorRevision *int64    `json:"selectorRevision,omitempty"`
	PriorityRevision *int64    `json:"priorityRevision,omitempty"`
	Targeting        string    `json:"targeting"`
	MDMMembership    bool      `json:"mdmMembership,omitempty"`
}

var ErrChannelChanged = errors.New("MDM layer channel changed during composition")

type compositionMetrics struct {
	status           string
	withheld         int64
	rejectionReasons []string
}

func (w *Worker) EvaluateEnrolment(ctx context.Context, enrolment uuid.UUID) error {
	if w == nil || w.pool == nil || enrolment == uuid.Nil {
		return errors.New("layer composer unavailable")
	}
	paused, err := w.paused(ctx)
	if err != nil || paused {
		return err
	}
	for attempt := 0; attempt < 3; attempt++ {
		collected := compositionMetrics{}
		err = store.WithTx(ctx, w.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error { return w.evaluateTx(ctx, tx, enrolment, &collected) })
		if err == nil {
			w.metrics.RecordCommitted(ctx, collected.status, collected.withheld, collected.rejectionReasons)
			return nil
		}
		if errors.Is(err, ErrChannelChanged) || errors.Is(err, ErrStaleLayerClaims) {
			continue
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || (pgErr.Code != "40001" && pgErr.Code != "40P01") {
			return err
		}
	}
	return err
}

func (w *Worker) evaluateTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, metrics *compositionMetrics) error {
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='2s'`); err != nil {
		return err
	}
	var paused bool
	if err := tx.QueryRow(ctx, `SELECT composer_paused FROM mdm_layer_control WHERE singleton=true`).Scan(&paused); err != nil {
		return err
	}
	if paused {
		return nil
	}
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		return err
	}
	scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if err != nil {
		return err
	}
	if err := mdm.RequireActiveDeviceChannel(ctx, tx, channel); err != nil {
		return err
	}
	var head layerHead
	var acceptedID *uuid.UUID
	var retryAfter *time.Time
	err = tx.QueryRow(ctx, `SELECT dirty_seq,evaluated_seq,accepted_generation,latest_sequence,accepted_revision_digest,accepted_evaluation_id,targeting,retry_after,correlation_agent_device_id FROM mdm_layer_device_state WHERE enrolment_id=$1 FOR UPDATE`, enrolment).Scan(&head.dirty, &head.evaluated, &head.accepted, &head.sequence, &head.revision, &acceptedID, &head.targeting, &retryAfter, &head.correlationAgent)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	head.acceptedEvaluation = acceptedID
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if head.dirty == head.evaluated && (retryAfter == nil || retryAfter.After(now)) {
		return nil
	}
	// C3: lock enrolment and target before correlation. If the binding changes
	// between the unlocked channel read and this lock, the attempt is retried.
	// Canonical order: enrolment rows (scope, then here) before device_groups
	// FOR SHARE in lockAndVerifyClaims. FOR NO KEY UPDATE suffices: it still
	// excludes every enrolment update, including a binding change, and admits
	// only the foreign-key share lock of a group writer's agentless membership
	// insert, so that writer never waits on us while we wait on its group row
	// (BMC-0424).
	var currentChannel, kind string
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT device_channel_id,enrolment_type,enabled FROM mdm_enrolments WHERE id=$1 FOR NO KEY UPDATE`, enrolment).Scan(&currentChannel, &kind, &enabled); err != nil {
		return err
	}
	if currentChannel != channel {
		return ErrChannelChanged
	}
	var routeInput profiles.RouteInputs
	var routeDecision profiles.RouteDecision
	routeFound := true
	if w.profiles != nil {
		var err error
		routeInput, routeFound, err = w.profiles.LayerRouteInputsTx(ctx, tx, scope, enrolment)
		if err != nil {
			return err
		}
		if routeFound {
			routeDecision, err = profiles.SelectRoute(routeInput)
			if err != nil {
				return err
			}
		}
	}
	var agent *uuid.UUID
	var correlationStatus *string
	err = tx.QueryRow(ctx, `SELECT agent_device_id,status FROM mdm_agent_device_correlations WHERE device_channel_id=$1 FOR SHARE`, channel).Scan(&agent, &correlationStatus)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	targeting := "none"
	if correlationStatus != nil && *correlationStatus == "verified" && agent != nil {
		targeting = "live"
	}
	evaluationID := uuid.New()
	status := "selected"
	var digest, revision []byte
	var chosen []layering.Selected
	var conflicts []layering.Conflict
	var claimInputs []claimInput
	var causes []map[string]any
	var withheld []WithheldChange
	var route string
	var routeReason *string
	var rejected *rejectedClaim
	var selectedGeneration *int64
	var candidate layering.Result
	var entries []layering.Entry
	var sourceProfiles map[string]layerClaim
	var uncertainKeys map[string]bool
	var uncertainPPPC, reapply bool
	var replayUnits, transportRepairs map[string]bool
	var carriedAssignments map[string]bool
	if !enabled || !routeFound {
		status = "target-unavailable"
	} else if kind != "device" {
		status = "unsupported-channel"
	}
	var offers profiles.InteractiveLayerClaims
	if status == "selected" {
		offers, err = profiles.ReadInteractiveLayerClaimsTx(ctx, tx, scope, enrolment)
		if err != nil {
			return err
		}
		if offers.LegacyDirect {
			status = "legacy-direct-present"
		}
	}
	if status == "selected" {
		var standingPlatform string
		if w.profiles != nil {
			standingPlatform, err = profiles.StandingProfilePlatformTx(ctx, tx, enrolment, routeInput, routeDecision)
			if err != nil {
				return fmt.Errorf("read standing profile audience: %w", err)
			}
		}
		claims, err := w.loadProfileClaims(ctx, tx, enrolment, agent, targeting, standingPlatform)
		if err != nil {
			return fmt.Errorf("load layer claims: %w", err)
		}
		if err := retainStandingLibraryRevision(ctx, tx, enrolment, claims); err != nil {
			return fmt.Errorf("retain standing library revision: %w", err)
		}
		claims = filterStandingProfilePlatform(claims, routeInput.Target)
		if targeting != "live" {
			liveGroups := make(map[uuid.UUID]bool)
			for _, claim := range claims {
				if claim.mdmMembership {
					liveGroups[claim.selectorID] = true
					targeting = "live"
				}
			}
			// A suggestion changes neither the existing claim nor its pinned revision.
			if head.acceptedEvaluation != nil {
				carried, err := w.loadCarriedClaims(ctx, tx, *head.acceptedEvaluation, liveGroups)
				if err != nil {
					return err
				}
				if len(carried) > 0 {
					targeting = "carried-forward"
					claims = append(claims, carried...)
					carriedAssignments = make(map[string]bool, len(carried))
					for _, claim := range carried {
						carriedAssignments[claim.id.String()] = true
					}
				}
			}
		}
		// Even rejected and conflicting claims are cited in the epilogue.
		for _, claim := range claims {
			claimTargeting := targeting
			if claim.mdmMembership || claim.selector == "all-devices" {
				claimTargeting = "live"
			}
			claimInputs = append(claimInputs, claimInput{AssignmentID: claim.id, Revision: claim.revision, SelectorKind: claim.selector, SelectorID: claim.selectorID, SelectorRevision: claim.selectorRevision, PriorityRevision: claim.priorityRevision, Targeting: claimTargeting, MDMMembership: claim.mdmMembership})
		}
		entries, sourceProfiles, status = mapClaims(claims)
		if status != "selected" {
			// A malformed claimant cannot authorize delivery, but other keys
			// still have determinable withheld grant/revocation evidence.
			entries, uncertainKeys, uncertainPPPC = diagnosticEntries(claims)
		}
		if status == "selected" {
			if err := lockLayerUnitsC5(ctx, tx, enrolment); err != nil {
				return err
			}
			if err := w.lockAndVerifyClaims(ctx, tx, claims); err != nil {
				return err
			}
		}
		if status == "selected" {
			target := layering.Target{Device: enrolment.String(), RetainedGeneration: head.accepted, ProfileRoute: "imperative"}
			if w.profiles != nil {
				reason := string(routeDecision.Reason)
				routeReason = &reason
				if routeDecision.Persistable {
					target.ProfileRoute = string(routeDecision.Route)
				} else {
					target.ProfileRoute = ""
				}
			}
			if status == "selected" {
				route = target.ProfileRoute
				candidate = layering.EvaluateC1(entries, target)
				status = candidate.Status
				chosen = candidate.Entries
				conflicts = candidate.Conflicts
				candidateSum, err := layering.CandidateDigest(entries, target, w.adapterVersion())
				if err != nil {
					return err
				}
				digest = candidateSum[:]
				if status == "selected" {
					for _, winner := range chosen {
						if winner.Desired == "present" && target.ProfileRoute == "" {
							status = "rejected-invalid-route"
							break
						}
					}
				}
				if status == "selected" {
					compiled, err := compileFileVaultCandidates(enrolment, chosen, sourceProfiles)
					if err != nil {
						if compileInvalid(err) {
							status = "rejected-compile-invalid"
						} else {
							return err
						}
					} else {
						sourceProfiles = compiled
					}
				}
				if status == "selected" && w.profiles != nil {
					if err := validateCandidateUnits(ctx, tx, enrolment, routeInput, chosen, sourceProfiles, offers); err != nil {
						if compileInvalid(err) {
							status = "rejected-compile-invalid"
							errors.As(err, &rejected)
						} else {
							return err
						}
					}
				}
				if status == "selected" && w.profiles != nil {
					reset, err := w.profiles.LayerQueueResetsTx(ctx, tx, scope, enrolment)
					if err != nil {
						return err
					}
					replayUnits = layerReplayWinners(reset, chosen, sourceProfiles)
					for _, live := range replayUnits {
						reapply = reapply || live
					}
				}
				if status == "selected" {
					sum, err := layering.Revision(candidate, w.adapterVersion())
					if err != nil {
						return err
					}
					revision = sum[:]
					if string(revision) == string(head.revision) && !reapply {
						status = "unchanged"
						// A missing C1 profile-route activation counts as changed,
						// for projection only, so it can be repaired although the
						// inputs are unchanged. It needs a fresh selected
						// evaluation/generation and receipt, never a receipt
						// copied by legacy reconciliation.
						if w.profiles != nil && routeDecision.Persistable {
							var missing bool
							if routeDecision.Route == profiles.RouteDeclarative {
								missing, err = w.profiles.LayerProfileRouteRecoveryNeededTx(ctx, tx, scope, enrolment, nil)
								if err != nil {
									return err
								}
							}
							if missing {
								status = "selected"
							} else {
								// Per-unit ownership is not in the winner digest. Only the
								// affected live units need another apply, and they must
								// not inherit the missing-activation exception.
								repairs, err := w.profiles.LayerTransportRepairsTx(ctx, tx, scope, enrolment, routeInput, liveTransportUnits(chosen, sourceProfiles))
								if err != nil {
									return err
								}
								if len(repairs) > 0 {
									status, transportRepairs = "selected", repairs
								}
							}
						}
					}
				}
			}
		}
	}
	acceptedEntries, err := readAcceptedEntries(ctx, tx, enrolment, head.accepted)
	if err != nil {
		return err
	}
	var previous []WithheldChange
	var previousJSON []byte
	err = tx.QueryRow(ctx, `SELECT withheld_changes FROM mdm_layer_evaluations WHERE id=(SELECT latest_evaluation_id FROM mdm_layer_device_state WHERE enrolment_id=$1)`, enrolment).Scan(&previousJSON)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if len(previousJSON) > 0 {
		if err := json.Unmarshal(previousJSON, &previous); err != nil {
			return err
		}
	}
	// Rejection retains the accepted generation. Compare only determinable
	// candidate keys: never infer an absent key from a malformed claimant.
	if status == "conflict" || strings.HasPrefix(status, "rejected-") || status == "legacy-direct-present" {
		potential := chosen
		if status == "conflict" {
			potential = candidate.CandidateEntries
		} else if len(potential) == 0 && len(entries) > 0 {
			projection := layering.EvaluateC1(entries, layering.Target{Device: enrolment.String(), RetainedGeneration: head.accepted, ProfileRoute: "imperative"})
			potential = projection.Entries
			if projection.Status == "conflict" {
				potential = projection.CandidateEntries
				for _, conflict := range projection.Conflicts {
					if uncertainKeys == nil {
						uncertainKeys = map[string]bool{}
					}
					uncertainKeys[conflict.Key] = true
				}
			}
		}
		if status == "conflict" {
			if uncertainKeys == nil {
				uncertainKeys = map[string]bool{}
			}
			for _, conflict := range conflicts {
				uncertainKeys[conflict.Key] = true
			}
		}
		blocked := layering.Result{Status: "conflict", CandidateEntries: potential, Conflicts: conflicts}
		withheld = filterUncertainChanges(WithheldConflictChanges(acceptedEntries, blocked, previous, now), uncertainKeys, uncertainPPPC)
		chosen = potential
	}
	if targeting == "carried-forward" {
		// Accepted group grants retain a membership-revocation risk even
		// when a malformed/priority-unset claimant has no safe winner.
		carriedEntries := chosen
		if status == "conflict" {
			carriedEntries = candidate.CandidateEntries
		}
		if strings.HasPrefix(status, "rejected-") {
			carriedEntries = append(carriedEntries, acceptedEntries...)
		}
		withheld = append(withheld, withheldCarriedChanges(carriedEntries, previous, now, carriedAssignments)...)
	}
	if status == "selected" || status == "unchanged" || status == "conflict" || strings.HasPrefix(status, "rejected-") || status == "legacy-direct-present" {
		if status == "selected" {
			generation := head.accepted + 1
			selectedGeneration = &generation
		}
		var priorInputs []claimInput
		priorTarget, priorAdapter := "", ""
		var priorEvaluated time.Time
		if head.acceptedEvaluation != nil {
			var raw []byte
			if err := tx.QueryRow(ctx, `SELECT claim_inputs,targeting,adapter_version,evaluated_at FROM mdm_layer_evaluations WHERE id=$1`, *head.acceptedEvaluation).Scan(&raw, &priorTarget, &priorAdapter, &priorEvaluated); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &priorInputs); err != nil {
				return err
			}
		}
		currentStates, err := loadClaimStates(ctx, tx, append(append([]claimInput{}, priorInputs...), claimInputs...), priorEvaluated)
		if err != nil {
			return err
		}
		causes = attributeChanges(acceptedEntries, chosen, priorInputs, claimInputs, currentStates, priorTarget, targeting, priorAdapter, w.adapterVersion(), optionalUUID(head.correlationAgent), optionalUUID(agent))
		// A resolved conflict's suppressed claimant was never part of the
		// accepted generation. Its disappearance can nevertheless be the
		// membership change that permits this selected generation.
		if status == "selected" && head.targeting == "live" && targeting == "live" && optionalUUID(head.correlationAgent) == optionalUUID(agent) {
			resolved, err := resolvedConflictMembershipCauses(ctx, tx, enrolment, claimInputs, chosen)
			if err != nil {
				return err
			}
			causes = append(causes, resolved...)
			sortCauses(causes)
		}
		causes = filterUncertainCauses(causes, uncertainKeys, uncertainPPPC)
		if status == "rejected-priority-unset" {
			for _, input := range claimInputs {
				if input.SelectorKind == "group" && input.PriorityRevision == nil {
					for _, accepted := range acceptedEntries {
						matches := accepted.Source.AssignmentID == input.AssignmentID.String()
						for _, source := range accepted.SuppressedSources {
							matches = matches || source.AssignmentID == input.AssignmentID.String()
						}
						if matches {
							causes = append(causes, map[string]any{"key": accepted.Key, "kind": "priority", "assignmentId": input.AssignmentID.String(), "revision": input.Revision, "groupId": input.SelectorID.String(), "priorityRevision": nil})
						}
					}
				}
			}
		}
		sortCauses(causes)
	}
	inputsJSON, _ := json.Marshal(claimInputs)
	causesJSON, _ := json.Marshal(causes)
	withheldJSON, _ := json.Marshal(withheld)
	if claimInputs == nil {
		inputsJSON = []byte("[]")
	}
	if causes == nil {
		causesJSON = []byte("[]")
	}
	if withheld == nil {
		withheldJSON = []byte("[]")
	}
	retryRejected := false
	if status == "unchanged" && head.acceptedEvaluation != nil {
		retryRejected, err = w.hasRejectedUnits(ctx, tx, *head.acceptedEvaluation)
		if err != nil {
			return err
		}
		if retryRejected && head.dirty == head.evaluated && targeting == head.targeting {
			var latest uuid.UUID
			if err := tx.QueryRow(ctx, `SELECT latest_evaluation_id FROM mdm_layer_device_state WHERE enrolment_id=$1`, enrolment).Scan(&latest); err != nil {
				return err
			}
			identical, err := w.unchangedRetryStillRejected(ctx, tx, scope, enrolment, *head.acceptedEvaluation, latest, head.accepted, chosen, sourceProfiles, routeInput, routeDecision, replayUnits)
			if err != nil {
				return err
			}
			if identical {
				_, err = tx.Exec(ctx, `UPDATE mdm_layer_device_state SET retry_after=$2,updated_at=$3 WHERE enrolment_id=$1`, enrolment, now.Add(30*time.Second), now)
				return err
			}
		}
	}
	var rejection any
	if strings.HasPrefix(status, "rejected-") {
		rejection = []byte("[]")
		if rejected != nil {
			rejection, err = json.Marshal([]*rejectedClaim{rejected})
			if err != nil {
				return err
			}
		}
	}
	overlaps, err := standingOverlapEvidence(status, entries, candidate)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,candidate_digest,adapter_version,generation,retained_generation,desired_route,route_reason,claim_inputs,causing_revisions,withheld_changes,rejection_claimants,trigger_kinds,evaluated_at,standing_identity_overlaps) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'{}',$16,$17)`, evaluationID, enrolment, head.sequence+1, status, targeting, digest, w.adapterVersion(), selectedGeneration, head.accepted, nullableRoute(route), routeReason, inputsJSON, causesJSON, withheldJSON, rejection, now, overlaps)
	if err != nil {
		return fmt.Errorf("record MDM layer evaluation: %w", err)
	}
	for _, conflict := range conflicts {
		raw, _ := json.Marshal(conflict.Claimants)
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_conflicts(evaluation_id,canonical_key,claimants) VALUES($1,$2,$3)`, evaluationID, conflict.Key, raw); err != nil {
			return err
		}
	}
	if status == "selected" || retryRejected {
		unitEvaluation, unitGeneration := evaluationID, head.accepted
		if status == "selected" {
			unitGeneration = *selectedGeneration
		} else {
			unitEvaluation = *head.acceptedEvaluation
		}
		if err := w.prepareUnits(ctx, tx, scope, enrolment, unitEvaluation, evaluationID, unitGeneration, chosen, sourceProfiles, routeInput, routeDecision, replayUnits, transportRepairs, metrics); err != nil {
			return err
		}
	}
	if status == "selected" {
		for _, winner := range chosen {
			raw, _ := json.Marshal(winner.SuppressedSources)
			if winner.SuppressedSources == nil {
				raw = []byte("[]")
			}
			var selector uuid.UUID
			selector, err = canonicalid.Read(winner.Source.SelectorID)
			if err != nil {
				return err
			}
			assignment, err := canonicalid.Read(winner.Source.AssignmentID)
			if err != nil {
				return err
			}
			var unit any
			if winner.Desired == "present" {
				if strings.HasPrefix(winner.Key, "pppc/") {
					unit = "pppc"
				} else {
					unit = "opaque:" + sourceProfiles[winner.Source.AssignmentID].identifier
				}
			}
			entryTargeting := targeting
			if entryTargeting == "none" || winner.Source.SelectorKind == "all-devices" || sourceProfiles[winner.Source.AssignmentID].mdmMembership {
				entryTargeting = "live"
			} // device and MDM enrolment selectors need no agent correlation
			_, err = tx.Exec(ctx, `INSERT INTO mdm_layer_generation_entries(enrolment_id,generation,canonical_key,desired,value,source_assignment_id,source_revision,authoring_kind,selector_kind,selector_id,selector_revision,group_priority,group_priority_revision,targeting,suppressed,compile_unit) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`, enrolment, *selectedGeneration, winner.Key, winner.Desired, nullableValue(winner), assignment, winner.Source.Revision, winner.Source.AuthoringKind, winner.Source.SelectorKind, selector.String(), winner.Source.SelectorRevision, winner.Source.GroupPriority, winner.Source.GroupPriorityRevision, entryTargeting, raw, unit)
			if err != nil {
				return fmt.Errorf("insert layer winner: %w", err)
			}
		}
		_, err = tx.Exec(ctx, `UPDATE mdm_layer_device_state SET accepted_generation=$2,accepted_revision_digest=$3,accepted_evaluation_id=$4 WHERE enrolment_id=$1`, enrolment, *selectedGeneration, revision, evaluationID)
		if err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_layer_device_state SET evaluated_seq=$2,latest_sequence=latest_sequence+1,latest_evaluation_id=$3,status=$4,targeting=$5,correlation_agent_device_id=$6,correlation_status=$7,adapter_version=$8,retry_after=NULL,updated_at=$9 WHERE enrolment_id=$1`, enrolment, head.dirty, evaluationID, status, targeting, agent, correlationStatus, w.adapterVersion(), now)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_layer_device_state SET retry_after=$2 WHERE enrolment_id=$1 AND (SELECT jsonb_array_length(unit_rejections)>0 FROM mdm_layer_evaluations WHERE id=$3)`, enrolment, now.Add(30*time.Second), evaluationID); err != nil {
		return err
	}
	if status == "selected" {
		auditRoute := route
		if auditRoute == "" && head.acceptedEvaluation != nil {
			var previousRoute *string
			if err := tx.QueryRow(ctx, `SELECT desired_route FROM mdm_layer_evaluations WHERE id=$1`, *head.acceptedEvaluation).Scan(&previousRoute); err != nil {
				return err
			}
			if previousRoute != nil {
				auditRoute = *previousRoute
			}
		}
		if auditRoute == "" {
			auditRoute = string(profiles.RouteImperative)
		} // no present unit had a selectable route
		entry, err := audit.NewMDMProfileLayerComposed(enrolment, evaluationID, *selectedGeneration, auditRoute, causes, now)
		if err != nil {
			return err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
	}
	if targeting == "carried-forward" && head.targeting != "carried-forward" {
		entry, err := audit.NewMDMLayerSystemEvent(audit.MDMLayerTargetingCarried, enrolment, map[string]any{"generation": head.accepted}, now)
		if err != nil {
			return err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
	}
	metrics.status = status
	for _, item := range withheld {
		if item.Kind == "revocation" || item.Kind == "membership-unverified" {
			metrics.withheld++
		}
	}
	acceptedForCitation := head.acceptedEvaluation
	if status == "selected" {
		acceptedForCitation = &evaluationID
	}
	return replaceCitations(ctx, tx, enrolment, acceptedForCitation, evaluationID, claimInputs)
}

func nullableRoute(route string) any {
	if route == "" {
		return nil
	}
	return route
}
func nullableValue(w layering.Selected) any {
	if w.Desired != "present" {
		return nil
	}
	return []byte(w.Value)
}

func (w *Worker) loadClaims(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, agent *uuid.UUID, targeting string, cohortGroups ...[]uuid.UUID) ([]layerClaim, error) {
	return w.loadProfileClaims(ctx, tx, enrolment, agent, targeting, "", cohortGroups...)
}

func (w *Worker) loadProfileClaims(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, agent *uuid.UUID, targeting, standingPlatform string, cohortGroups ...[]uuid.UUID) ([]layerClaim, error) {
	// One READ COMMITTED statement supplies the current assignment, group
	// membership and priority revisions. No volatile function takes a second
	// snapshot inside the statement.
	var endpoint any
	if agent != nil {
		endpoint = *agent
	}
	var fresh []uuid.UUID
	useFresh := len(cohortGroups) > 0
	if useFresh {
		fresh = cohortGroups[0]
	}
	rows, err := tx.Query(ctx, `SELECT a.id,r.revision,a.selector_kind,a.authoring_kind,r.state,
 CASE a.selector_kind WHEN 'device' THEN a.enrolment_id WHEN 'group' THEN a.group_id ELSE a.id END,g.current_revision,p.priority,p.priority_revision,r.profile_id,
 coalesce(profile.profile_identifier,''),coalesce(profile.profile_uuid::text,''),profile.raw_profile,profile.raw_sha256,
 coalesce(profile.payload_types,ARRAY[]::text[]),r.absent_keys,mdmMember.enrolment_id IS NOT NULL
FROM mdm_layer_assignments a
JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
LEFT JOIN device_groups g ON g.id=a.group_id
LEFT JOIN mdm_layer_group_priorities p ON p.group_id=a.group_id
LEFT JOIN mdm_profiles profile ON profile.id=r.profile_id
CROSS JOIN (SELECT CASE WHEN NOT $4 THEN $1::uuid END AS enrolment_id,
 CASE WHEN NOT $4 AND $2='live' THEN $3::uuid END AS agent_device_id) profile_target
`+mdm.ProfileGroupMembershipSQL+`
WHERE r.state='claim' AND (a.selector_kind='device' AND a.enrolment_id=$1
 OR (a.selector_kind='all-devices' AND a.authoring_kind='profile' AND $6::text<>''
     AND (a.selector_platform IS NULL OR a.selector_platform=$6)
     AND (a.selector_platform IS DISTINCT FROM 'ios' OR NOT mdm_profile_matches_excluded_group($1,
       ARRAY(SELECT x.group_id FROM mdm_standing_profile_exclusions x WHERE x.assignment_id=a.id))))
 OR a.selector_kind='group' AND
 (CASE WHEN $4 THEN $2='live' AND a.group_id=ANY($5::uuid[])
 ELSE `+mdm.CurrentProfileGroupMemberSQL+` END))
ORDER BY a.id`, enrolment, targeting, endpoint, useFresh, fresh, standingPlatform)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []layerClaim
	for rows.Next() {
		var c layerClaim
		if err := rows.Scan(&c.id, &c.revision, &c.selector, &c.authoring, &c.state, &c.selectorID, &c.selectorRevision, &c.priority, &c.priorityRevision, &c.profileID, &c.identifier, &c.profileUUID, &c.raw, &c.rawDigest, &c.payloadTypes, &c.absent, &c.mdmMembership); err != nil {
			return nil, err
		}
		result = append(result, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if err := bindFileVaultClaims(ctx, tx, enrolment, result); err != nil {
		return nil, err
	}
	return result, nil
}

// A payload type Apple does not offer on this platform is not a claimant.
// Applicable payloads still go through full validation after selection; in
// particular key, version, supervision and UUID refusals are not fallbacks.
func filterStandingProfilePlatform(claims []layerClaim, target schema.Target) []layerClaim {
	filtered := claims[:0]
	for _, c := range claims {
		if c.selector == "all-devices" && slices.ContainsFunc(c.payloadTypes, func(payload string) bool {
			return schema.ProfilePayloadUnavailableOnOS(payload, target.OS)
		}) {
			continue
		}
		filtered = append(filtered, c)
	}
	return filtered
}

func mapClaims(claims []layerClaim) ([]layering.Entry, map[string]layerClaim, string) {
	mapped := map[string][]layering.Candidate{}
	source := map[string]layerClaim{}
	for _, c := range claims {
		if c.filevaultInvalid {
			return nil, nil, "rejected-ambiguous-mapping"
		}
		if c.selector == "group" && (c.priority == nil || c.priorityRevision == nil) {
			return nil, nil, "rejected-priority-unset"
		}
		if c.authoring != "profile" {
			return nil, nil, "rejected-handoff-unsupported"
		}
		source[c.id.String()] = c
		var settings []layering.Claim
		if c.profileID != nil {
			if c.identifier == "" || len(c.raw) == 0 {
				return nil, nil, "rejected-ambiguous-mapping"
			}
			if c.documentID != nil {
				value, _ := json.Marshal(map[string]string{"profileId": c.profileID.String(), "sha256": fmt.Sprintf("%x", c.rawDigest)})
				settings = append(settings, layering.Claim{Key: "filevault", Desired: "present", Value: value})
			} else if len(c.payloadTypes) == 1 && c.payloadTypes[0] == "com.apple.TCC.configuration-profile-policy" {
				items, err := profiles.DecodeLayerPPPC(c.raw)
				if err != nil {
					return nil, nil, "rejected-ambiguous-mapping"
				}
				for _, item := range items {
					value, err := json.Marshal(item)
					if err != nil {
						return nil, nil, "rejected-ambiguous-mapping"
					}
					settings = append(settings, layering.Claim{Key: item.Key, Desired: "present", Value: value})
				}
			} else {
				key, err := layering.CanonicalKey(layering.Setting{Kind: "opaque", Name: c.identifier, OpaquePayload: c.raw, AuthoringKind: "profile"})
				if err != nil {
					return nil, nil, "rejected-reserved-identity"
				}
				value, _ := json.Marshal(map[string]string{"profileId": c.profileID.String(), "sha256": fmt.Sprintf("%x", c.rawDigest)})
				settings = append(settings, layering.Claim{Key: key, Desired: "present", Value: value})
			}
		}
		for _, key := range c.absent {
			if key == "" {
				return nil, nil, "rejected-ambiguous-mapping"
			}
			settings = append(settings, layering.Claim{Key: key, Desired: "absent"})
		}
		seen := map[string]bool{}
		for _, item := range settings {
			if seen[item.Key] {
				return nil, nil, "rejected-ambiguous-mapping"
			}
			seen[item.Key] = true
			candidate := layering.Candidate{ID: c.id.String(), Revision: c.revision, Selector: c.selector, SelectorID: c.selectorID.String(), SelectorRevision: c.selectorRevision, Authoring: c.authoring, Desired: item.Desired, Priority: c.priority, PriorityRevision: c.priorityRevision, Value: item.Value, Identifier: c.identifier, PayloadTypes: c.payloadTypes}
			mapped[item.Key] = append(mapped[item.Key], candidate)
		}
	}
	keys := make([]string, 0, len(mapped))
	for k := range mapped {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	entries := make([]layering.Entry, 0, len(keys))
	for _, k := range keys {
		entries = append(entries, layering.Entry{Key: k, Candidates: mapped[k]})
	}
	return entries, source, "selected"
}

func readAcceptedEntries(ctx context.Context, tx pgx.Tx, e uuid.UUID, g int64) ([]layering.Selected, error) {
	if g == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT canonical_key,desired,value,source_assignment_id,source_revision,authoring_kind,selector_kind,selector_id,selector_revision,group_priority,group_priority_revision,suppressed FROM mdm_layer_generation_entries WHERE enrolment_id=$1 AND generation=$2`, e, g)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []layering.Selected
	for rows.Next() {
		var v layering.Selected
		var id uuid.UUID
		var value []byte
		var suppressed []byte
		if err := rows.Scan(&v.Key, &v.Desired, &value, &id, &v.Source.Revision, &v.Source.AuthoringKind, &v.Source.SelectorKind, &v.Source.SelectorID, &v.Source.SelectorRevision, &v.Source.GroupPriority, &v.Source.GroupPriorityRevision, &suppressed); err != nil {
			return nil, err
		}
		v.Source.AssignmentID = id.String()
		v.Value = value
		if err := json.Unmarshal(suppressed, &v.SuppressedSources); err != nil {
			return nil, err
		}
		result = append(result, v)
	}
	return result, rows.Err()
}

func replaceCitations(ctx context.Context, tx pgx.Tx, e uuid.UUID, accepted *uuid.UUID, latest uuid.UUID, inputs []claimInput) error {
	citations := map[string]map[uuid.UUID]bool{"group": {}, "assignment": {}}
	for _, item := range inputs {
		citations["assignment"][item.AssignmentID] = true
		if item.SelectorKind == "group" {
			citations["group"][item.SelectorID] = true
		}
	}
	if accepted != nil && *accepted != latest {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT claim_inputs FROM mdm_layer_evaluations WHERE id=$1`, *accepted).Scan(&raw)
		if err != nil {
			return err
		}
		var old []claimInput
		if err := json.Unmarshal(raw, &old); err != nil {
			return err
		}
		for _, item := range old {
			citations["assignment"][item.AssignmentID] = true
			if item.SelectorKind == "group" {
				citations["group"][item.SelectorID] = true
			}
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_layer_enrolment_citations WHERE enrolment_id=$1`, e); err != nil {
		return err
	}
	for kind, ids := range citations {
		for id := range ids {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_enrolment_citations(enrolment_id,cited_kind,cited_id) VALUES($1,$2,$3)`, e, kind, id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *Worker) hasRejectedUnits(ctx context.Context, tx pgx.Tx, accepted uuid.UUID) (bool, error) {
	var rejected bool
	err := tx.QueryRow(ctx, `SELECT jsonb_array_length(unit_rejections)>0 FROM mdm_layer_evaluations WHERE id=$1`, accepted).Scan(&rejected)
	return rejected, err
}

// Re-enrolment can re-install a unit only from current targeting. A carried
// group claim can retain a previous decision but cannot authorise replay.
// A compiled PPPC unit needs every winning entry to be current.
func layerReplayWinners(reset map[string]bool, winners []layering.Selected, sources map[string]layerClaim) map[string]bool {
	replay := make(map[string]bool)
	for _, winner := range winners {
		if winner.Desired != "present" {
			continue
		}
		claim, found := sources[winner.Source.AssignmentID]
		unit := layerReplayUnit(winner.Key, claim)
		if reset[unit] {
			live, seen := replay[unit]
			replay[unit] = (!seen || live) && found && !claim.carried
		}
	}
	return replay
}

func layerReplayUnit(key string, claim layerClaim) string {
	if strings.HasPrefix(key, "pppc/") {
		return "pppc"
	}
	return "opaque:" + claim.identifier
}

// A transport repair needs current targeting for every contributor, just as
// a replay does. A carried winner may retain its existing projection only.
func liveTransportUnits(winners []layering.Selected, sources map[string]layerClaim) []string {
	var units []string
	live := make(map[string]bool)
	for _, winner := range winners {
		if winner.Desired != "present" {
			continue
		}
		claim, found := sources[winner.Source.AssignmentID]
		unit := layerReplayUnit(winner.Key, claim)
		prior, seen := live[unit]
		live[unit] = (!seen || prior) && found && !claim.carried
	}
	for unit, current := range live {
		if current {
			units = append(units, unit)
		}
	}
	return units
}

func (w *Worker) prepareUnits(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, e, accepted, latest uuid.UUID, g int64, winners []layering.Selected, profilesBySource map[string]layerClaim, input profiles.RouteInputs, decision profiles.RouteDecision, replayUnits, transportRepairs map[string]bool, metrics *compositionMetrics) error {
	if err := scope.Require(tx, []uuid.UUID{e}); err != nil {
		return err
	}
	present := []profiles.LayerUnit{}
	selected := map[string]bool{}
	var pppcEntries []profiles.LayerPPPCEntry
	pppcSources := map[uuid.UUID]int64{}
	var pppcStanding bool
	for _, winner := range winners {
		if winner.Desired != "present" {
			continue
		}
		claim, exists := profilesBySource[winner.Source.AssignmentID]
		if !exists || claim.profileID == nil {
			return errors.New("selected layer profile unavailable")
		}
		unit := layerReplayUnit(winner.Key, claim)
		if transportRepairs != nil && !transportRepairs[unit] {
			continue
		}
		if replay, reset := replayUnits[unit]; reset && !replay {
			selected[unit] = true // Retain the unit, without delivering under carried proof.
			continue
		}
		if unit == "pppc" {
			var entry profiles.LayerPPPCEntry
			if err := json.Unmarshal(winner.Value, &entry); err != nil || entry.Key != winner.Key {
				return errors.New("invalid selected PPPC entry")
			}
			pppcEntries = append(pppcEntries, entry)
			pppcSources[claim.id] = claim.revision
			pppcStanding = pppcStanding || claim.selector == "all-devices"
			selected["pppc"] = true
			continue
		}
		if selected[unit] {
			return errors.New("ambiguous layer compile unit")
		}
		selected[unit] = true
		source := profiles.LayerSourceRef{AssignmentID: claim.id, Revision: claim.revision}
		profileID := *claim.profileID
		if winner.Key == "filevault" {
			var err error
			profileID, err = profiles.MaterializeFileVaultTx(ctx, tx, claim.raw)
			if err != nil {
				return err
			}
		}
		present = append(present, profiles.LayerUnit{CompileUnit: unit, Identifier: claim.identifier, ProfileID: profileID, Raw: claim.raw, Contributors: []profiles.LayerSourceRef{source}, StandingContributor: claim.selector == "all-devices", Reapply: replayUnits[unit]})
	}
	if len(pppcEntries) > 0 {
		raw, profileUUID, _, err := profiles.CompilePPPC(e, pppcEntries)
		if err != nil {
			return err
		}
		profileID := uuid.New()
		digest := sha256.Sum256(raw)
		var current uuid.UUID
		err = tx.QueryRow(ctx, `SELECT id FROM mdm_profiles WHERE profile_identifier=$1 AND raw_sha256=$2 AND raw_profile=$3 LIMIT 1`, profiles.LayerPPPCProfileIdentifier, digest[:], raw).Scan(&current)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			profileID = current
		} else {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$3,'BrewMDM privacy settings',$4,$5,ARRAY['com.apple.TCC.configuration-profile-policy'],'layer_compiled')`, profileID, profiles.LayerPPPCProfileIdentifier, profileUUID, raw, digest[:]); err != nil {
				return err
			}
		}
		var contributors []profiles.LayerSourceRef
		for source, revision := range pppcSources {
			contributors = append(contributors, profiles.LayerSourceRef{AssignmentID: source, Revision: revision})
		}
		present = append(present, profiles.LayerUnit{CompileUnit: "pppc", Identifier: profiles.LayerPPPCProfileIdentifier, ProfileID: profileID, Raw: raw, Contributors: contributors, StandingContributor: pppcStanding, Reapply: replayUnits["pppc"]})
	}
	rows, err := tx.Query(ctx, `SELECT compile_unit FROM mdm_layer_units WHERE enrolment_id=$1 ORDER BY compile_unit FOR UPDATE`, e)
	if err != nil {
		return err
	}
	var withdraw []string
	for rows.Next() {
		var unit string
		if err := rows.Scan(&unit); err != nil {
			rows.Close()
			return err
		}
		if transportRepairs == nil && !selected[unit] {
			withdraw = append(withdraw, unit)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	sort.Slice(present, func(i, j int) bool {
		left, right := sha256.Sum256(present[i].Raw), sha256.Sum256(present[j].Raw)
		if left != right {
			return string(left[:]) < string(right[:])
		}
		return present[i].CompileUnit < present[j].CompileUnit
	})
	if len(present) == 0 && len(withdraw) == 0 {
		return nil
	}
	if w.profiles == nil {
		return errors.New("MDM layer unit delivery unavailable")
	}
	if !decision.Persistable && len(present) > 0 {
		return errors.New("layer route not persistable")
	}
	// Rejected-unit retries append an unchanged evaluation for evidence, but
	// receipts must bind the accepted selected evaluation that owns generation g.
	results, err := w.profiles.ApplyLayerUnitsTx(ctx, tx, scope, e, input, decision, profiles.LayerAuthority{EvaluationID: accepted, Generation: g}, present, withdraw)
	if err != nil {
		return err
	}
	var rejected []map[string]string
	var previous []byte
	priorErr := tx.QueryRow(ctx, `SELECT evaluation.unit_rejections FROM mdm_layer_device_state head JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id WHERE head.enrolment_id=$1`, e).Scan(&previous)
	if priorErr != nil && !errors.Is(priorErr, pgx.ErrNoRows) {
		return priorErr
	}
	var prior []map[string]string
	if len(previous) > 0 {
		if err := json.Unmarshal(previous, &prior); err != nil {
			return err
		}
	}
	if transportRepairs != nil {
		// Unrelated rejected units keep their existing retry evidence.
		for _, item := range prior {
			if !transportRepairs[item["compileUnit"]] {
				rejected = append(rejected, item)
			}
		}
	}
	for _, result := range results {
		if result.Rejected == "" {
			continue
		}
		item := map[string]string{"compileUnit": result.CompileUnit, "reason": result.Rejected, "detail": result.Detail, "identifier": strings.TrimPrefix(result.CompileUnit, "opaque:")}
		rejected = append(rejected, item)
		already := false
		for _, old := range prior {
			if old["compileUnit"] == item["compileUnit"] && old["reason"] == item["reason"] {
				already = true
				break
			}
		}
		if !already {
			metrics.rejectionReasons = append(metrics.rejectionReasons, result.Rejected)
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			entry, err := audit.NewMDMLayerSystemEvent(audit.MDMLayerUnitRejected, e, map[string]any{"compileUnit": result.CompileUnit, "reason": result.Rejected, "detail": result.Detail}, now)
			if err != nil {
				return err
			}
			if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
				return err
			}
		}
	}
	raw, err := json.Marshal(rejected)
	if err != nil {
		return err
	}
	if len(rejected) == 0 {
		raw = []byte("[]")
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_layer_evaluations SET unit_rejections=$2 WHERE id=$1`, latest, raw); err != nil {
		return err
	}
	return nil
}
