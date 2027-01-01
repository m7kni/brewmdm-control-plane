package cohort

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type RolloutStart struct {
	PilotPreviewID        string `json:"pilotPreviewId"`
	FinalPreviewID        string `json:"finalPreviewId"`
	WaitMinutes           int    `json:"waitMinutes"`
	MaximumFailurePercent int    `json:"maximumFailurePercent"`
	Progression           string `json:"progression"`
}

type Rollout struct {
	ID                 string    `json:"id"`
	ConfigurationID    string    `json:"configurationId"`
	ConfigurationName  string    `json:"configurationName"`
	Kind               Kind      `json:"kind"`
	Status             string    `json:"status"`
	Progression        string    `json:"progression"`
	AdvanceAfter       time.Time `json:"advanceAfter"`
	PilotPublicationID string    `json:"pilotPublicationId"`
	FinalPublicationID string    `json:"finalPublicationId,omitempty"`
	HaltReason         string    `json:"haltReason,omitempty"`
}

type RolloutTarget struct {
	DeviceID    string `json:"deviceId"`
	EnrolmentID string `json:"enrolmentId"`
	Name        string `json:"name"`
	Stage       string `json:"stage"`
	Status      string `json:"status"`
}

type RolloutView struct {
	Rollout
	Targets []RolloutTarget `json:"targets"`
}

type rolloutTargetKey struct {
	DeviceID    string `json:"deviceId"`
	EnrolmentID string `json:"enrolmentId"`
	Generation  string `json:"generation"`
}

type rolloutApproval struct {
	id        string
	actor     uuid.UUID
	scheduled bool
}
type rolloutPublication struct {
	start   *RolloutStart
	advance *rolloutApproval
}

const rolloutColumns = `
	r.id::text, p.request->'workloads'->0->>'sourceId',
	p.request->'workloads'->0->>'kind', r.status, r.progression, r.advance_after,
	r.pilot_publication_id::text, COALESCE(r.final_publication_id::text,''), COALESCE(r.halt_reason,''),
	r.actor_user_id, r.maximum_failure_percent, r.final_request, r.final_targets, r.configuration_digest`
const rolloutJoin = ` FROM mdm_configuration_rollouts r JOIN mdm_cohort_previews p ON p.id=r.pilot_preview_id `

type rolloutState struct {
	Rollout
	actor        uuid.UUID
	rate         int
	finalRequest Request
	approved     map[string]rolloutTargetKey
	digest       []byte
}

func scanRollout(row pgx.Row) (rolloutState, error) {
	var r rolloutState
	var raw, targets []byte
	err := row.Scan(&r.ID, &r.ConfigurationID, &r.Kind, &r.Status, &r.Progression, &r.AdvanceAfter,
		&r.PilotPublicationID, &r.FinalPublicationID, &r.HaltReason,
		&r.actor, &r.rate, &raw, &targets, &r.digest)
	if err != nil {
		return rolloutState{}, err
	}
	if json.Unmarshal(raw, &r.finalRequest) != nil || json.Unmarshal(targets, &r.approved) != nil || len(r.finalRequest.Workloads) != 1 {
		return rolloutState{}, ErrUnavailable
	}
	return r, nil
}

func (s *Service) StartRollout(ctx context.Context, session auth.Session, input RolloutStart) (Rollout, error) {
	if !canonicalid.Valid(input.PilotPreviewID) || !canonicalid.Valid(input.FinalPreviewID) ||
		input.PilotPreviewID == input.FinalPreviewID ||
		input.WaitMinutes < int(s.limits.RolloutWaitMinutesMinimum) || input.WaitMinutes > int(s.limits.RolloutWaitMinutesMaximum) ||
		input.MaximumFailurePercent < int(s.limits.RolloutFailurePercentMinimum) || input.MaximumFailurePercent > int(s.limits.RolloutFailurePercentMaximum) ||
		(input.Progression != "approval" && input.Progression != "scheduled") {
		return Rollout{}, ErrInvalid
	}
	publication, err := s.publish(ctx, session, input.PilotPreviewID, "", nil, rolloutPublication{start: &input})
	if err != nil {
		return Rollout{}, err
	}
	view, err := s.readRollout(ctx, session, "r.pilot_publication_id", publication.ID)
	return view.Rollout, err
}

func (s *Service) ApproveRollout(ctx context.Context, session auth.Session, id string) (Rollout, error) {
	view, err := s.readRollout(ctx, session, "r.id", id)
	if err != nil {
		return Rollout{}, err
	}
	if view.Status != "approval-needed" || view.Progression != "approval" {
		return Rollout{}, ErrConflict
	}
	if err := s.advanceRollout(ctx, session, rolloutApproval{id: id}); err != nil {
		if !errors.Is(err, errRolloutScopeChanged) {
			return Rollout{}, err
		}
		if err := haltRollout(ctx, s.pool, id, "scope-changed"); err != nil {
			return Rollout{}, err
		}
	}
	view, err = s.readRollout(ctx, session, "r.id", id)
	return view.Rollout, err
}

func (s *Service) Rollout(ctx context.Context, session auth.Session, id string) (RolloutView, error) {
	return s.readRollout(ctx, session, "r.id", id)
}

func (s *Service) readRollout(ctx context.Context, session auth.Session, field, id string) (RolloutView, error) {
	if !canonicalid.Valid(id) {
		return RolloutView{}, ErrInvalid
	}
	var result RolloutView
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := s.rolloutReadAuthority(ctx, tx, session); err != nil {
			return err
		}
		var row pgx.Row
		if field == "r.pilot_publication_id" {
			row = tx.QueryRow(ctx, "SELECT "+rolloutColumns+rolloutJoin+" WHERE r.pilot_publication_id=$1", id)
		} else {
			row = tx.QueryRow(ctx, "SELECT "+rolloutColumns+rolloutJoin+" WHERE r.id=$1", id)
		}
		r, err := scanRollout(row)
		if err != nil {
			return err
		}
		if err := r.readName(ctx, tx); err != nil {
			return err
		}
		pilot, err := s.rolloutTargets(ctx, tx, r.PilotPublicationID, "canary")
		if err != nil {
			return err
		}
		result = RolloutView{Rollout: r.Rollout, Targets: pilot}
		if r.FinalPublicationID != "" {
			expanded, err := s.rolloutTargets(ctx, tx, r.FinalPublicationID, "expansion")
			if err != nil {
				return err
			}
			result.Targets = append(result.Targets, expanded...)
		} else {
			deviceIDs := make([]string, 0, len(r.approved))
			for id := range r.approved {
				deviceIDs = append(deviceIDs, id)
			}
			slices.Sort(deviceIDs)
			for _, id := range deviceIDs {
				target := r.approved[id]
				result.Targets = append(result.Targets, RolloutTarget{DeviceID: id, EnrolmentID: target.EnrolmentID, Stage: "expansion", Status: "waiting"})
			}
		}
		return nameRolloutTargets(ctx, tx, result.Targets)
	})
	return result, err
}

func (s *Service) rolloutReadAuthority(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
	if err != nil {
		return ErrForbidden
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("configuration-rollout.read", authz.FleetRead, authz.OperationsRead))
	if err != nil {
		return err
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}

type RolloutPage struct {
	Items       []Rollout `json:"items"`
	HaltedCount int       `json:"haltedCount"`
	Truncated   bool      `json:"truncated"`
}

func (s *Service) ListRollouts(ctx context.Context, session auth.Session, status string) (RolloutPage, error) {
	page := RolloutPage{Items: []Rollout{}}
	if status != "" && status != "halted" {
		return page, ErrInvalid
	}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := s.rolloutReadAuthority(ctx, tx, session); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM mdm_configuration_rollouts WHERE status='halted'`).Scan(&page.HaltedCount); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT "+rolloutColumns+rolloutJoin+" WHERE ($1='' OR r.status=$1) ORDER BY r.approved_at DESC, r.id LIMIT $2", status, signedBound(s.limits.PageItems)+1)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (rolloutState, error) {
			return scanRollout(row)
		})
		if err != nil {
			return err
		}
		if uint64(len(items)) > s.limits.PageItems {
			page.Truncated, items = true, items[:len(items)-1]
		}
		for _, item := range items {
			if err := item.readName(ctx, tx); err != nil {
				return err
			}
			page.Items = append(page.Items, item.Rollout)
		}
		return nil
	})
	return page, err
}

func (r *rolloutState) readName(ctx context.Context, tx pgx.Tx) error {
	return tx.QueryRow(ctx, `
		SELECT COALESCE((
			SELECT COALESCE(NULLIF(display_name,''),identifier) FROM mdm_declarations WHERE id=$1 AND $2='declaration'
			UNION ALL
			SELECT COALESCE(NULLIF(display_name,''),profile_identifier) FROM mdm_profiles WHERE id=$1 AND $2='profile'
		),$1::text)`, r.ConfigurationID, r.Kind).Scan(&r.ConfigurationName)
}

func (s *Service) advanceRollout(ctx context.Context, session auth.Session, approval rolloutApproval) error {
	r, err := scanRollout(s.pool.QueryRow(ctx, "SELECT "+rolloutColumns+rolloutJoin+" WHERE r.id=$1", approval.id))
	if err != nil {
		return err
	}
	approval.actor = r.actor
	preview, err := s.preview(ctx, session, r.finalRequest, &approval)
	if err != nil {
		return err
	}
	_, err = s.publish(ctx, session, preview.ID, "", nil, rolloutPublication{advance: &approval})
	return err
}

func (s *Service) lockRolloutPublisher(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sid uuid.UUID, approval *rolloutApproval) (time.Time, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, err
	}
	var principal auth.Principal
	if approval != nil && approval.scheduled {
		if actor == uuid.Nil || actor != approval.actor {
			return time.Time{}, ErrForbidden
		}
		var identity uuid.UUID
		err := tx.QueryRow(ctx, `SELECT p.oidc_identity_id FROM mdm_configuration_rollouts r
			JOIN mdm_cohort_publications p ON p.id=r.pilot_publication_id AND p.actor_user_id=r.actor_user_id
			WHERE r.id=$1 AND r.actor_user_id=$2 AND r.progression='scheduled' AND r.status='monitoring'`,
			approval.id, actor).Scan(&identity)
		if errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, ErrConflict
		}
		if err != nil {
			return time.Time{}, err
		}
		if err = auth.LockOIDCIdentityConnection(ctx, tx, identity); err != nil {
			return time.Time{}, err
		}
		principal, err = auth.ResolveActiveUserPrincipal(ctx, tx, actor, auth.LockShare)
		if err != nil {
			return time.Time{}, ErrForbidden
		}
		active, err := auth.OIDCIdentityActive(ctx, tx, identity, actor)
		if err != nil {
			return time.Time{}, err
		}
		if !active {
			return time.Time{}, ErrForbidden
		}
	} else {
		if session.AgentGrant != nil {
			return time.Time{}, ErrForbidden
		}
		if err := auth.LockSessionOIDCIdentity(ctx, tx, actor, sid); err != nil {
			return time.Time{}, err
		}
		if err := auth.RequireFreshNativeAdministrativeSession(ctx, tx, actor, sid, now); err != nil {
			return time.Time{}, ErrForbidden
		}
		principal, err = auth.ResolveSessionPrincipal(ctx, tx, actor, sid, now, auth.LockNone)
	}
	if err != nil {
		return time.Time{}, ErrForbidden
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.Operation{
		Key:   "configuration-rollout.approve",
		AnyOf: []auth.Requirement{{All: []authz.Capability{authz.FleetRead, authz.OperationsRead, authz.OperationsCreate}, Presets: authz.AdministrativePresets(), PersonOnly: true}},
	})
	if err != nil {
		return time.Time{}, err
	}
	if decision.Result != auth.Permit {
		return time.Time{}, ErrForbidden
	}
	return now, nil
}

func targetsForRollout(snapshot captured, workload string) (map[string]rolloutTargetKey, error) {
	result := make(map[string]rolloutTargetKey)
	for _, d := range snapshot.Decisions {
		if d.WorkloadID != workload || d.Class == Unknown || d.Class == Conflicting || d.PreviousRevision != "" {
			return nil, ErrBlocked
		}
		if d.Class == Included {
			if !canonicalid.Valid(d.EnrolmentID) || !canonicalid.Valid(d.AuthenticationGeneration) || !canonicalid.Valid(d.DeviceID) || d.Delta != Add {
				return nil, ErrBlocked
			}
			if _, duplicate := result[d.DeviceID]; duplicate {
				return nil, ErrBlocked
			}
			result[d.DeviceID] = rolloutTargetKey{d.DeviceID, d.EnrolmentID, d.AuthenticationGeneration}
		}
	}
	if len(result) == 0 {
		return nil, ErrBlocked
	}
	return result, nil
}

func rolloutConfigurationDigest(body Body) [sha256.Size]byte {
	body.Proposal = Proposal{SourceID: body.Proposal.SourceID, Workload: Workload{Kind: body.Proposal.Kind}}
	return sha256.Sum256(mustJSON(body))
}

type approvedRollout struct {
	final   Request
	targets map[string]rolloutTargetKey
	digest  [sha256.Size]byte
}

func validateRolloutPlan(pilot Request, canary captured, final Request, expansion captured) (approvedRollout, error) {
	if len(pilot.Workloads) != 1 || len(canary.Bodies) != 1 || len(final.Workloads) != 1 || len(expansion.Bodies) != 1 {
		return approvedRollout{}, ErrInvalid
	}
	first, last := pilot.Workloads[0], final.Workloads[0]
	if (first.Kind != DeclarationWorkload && first.Kind != ProfileWorkload) || last.Kind != first.Kind || first.SourceID != last.SourceID ||
		first.ID == last.ID || len(first.IncludeGroups) != 1 || !canonicalid.Valid(first.IncludeGroups[0]) ||
		len(first.ExcludeGroups) != 0 || !slices.Equal(last.IncludeGroups, []string{groups.AllMacOSDevices}) || len(last.ExcludeGroups) != 1 ||
		last.ExcludeGroups[0] != first.IncludeGroups[0] || len(first.Roles)+len(last.Roles)+len(first.Exceptions)+len(last.Exceptions) != 0 {
		return approvedRollout{}, ErrInvalid
	}
	digest := rolloutConfigurationDigest(canary.Bodies[0])
	if digest != rolloutConfigurationDigest(expansion.Bodies[0]) {
		return approvedRollout{}, ErrConflict
	}
	pilotTargets, err := targetsForRollout(canary, first.ID)
	if err != nil {
		return approvedRollout{}, err
	}
	finalTargets, err := targetsForRollout(expansion, last.ID)
	if err != nil {
		return approvedRollout{}, err
	}
	for id := range pilotTargets {
		if _, overlap := finalTargets[id]; overlap {
			return approvedRollout{}, ErrConflict
		}
	}
	return approvedRollout{final: final, targets: finalTargets, digest: digest}, nil
}

func (s *Service) createRolloutTx(ctx context.Context, tx pgx.Tx, input RolloutStart, actor, sid uuid.UUID, now time.Time, pilot Request, prospective captured, publication string) error {
	var raw, decisions []byte
	err := tx.QueryRow(ctx, `
		SELECT request,decisions FROM mdm_cohort_previews
		WHERE id=$1 AND actor_user_id=$2 AND session_id=$3 AND expires_at>$4`, input.FinalPreviewID, actor, sid, now).
		Scan(&raw, &decisions)
	if err != nil {
		return ErrConflict
	}
	var request Request
	var snapshot captured
	if json.Unmarshal(raw, &request) != nil || json.Unmarshal(decisions, &snapshot) != nil {
		return ErrUnavailable
	}
	prepared, err := validateRolloutPlan(pilot, prospective, request, snapshot)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.cohort-workload/"+request.Workloads[0].ID); err != nil {
		return err
	}
	if err := verifyNewRolloutWorkloads(ctx, tx, []uuid.UUID{uuid.MustParse(pilot.Workloads[0].ID), uuid.MustParse(request.Workloads[0].ID)}); err != nil {
		return err
	}
	if err := verifyNewRolloutSource(ctx, tx, pilot.Workloads[0]); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO mdm_configuration_rollouts(
			id,actor_user_id,approved_session_id,pilot_workload_id,final_workload_id,pilot_preview_id,final_preview_id,
			final_request,final_targets,configuration_digest,pilot_publication_id,approved_at,advance_after,maximum_failure_percent,progression,status)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'monitoring')`,
		uuid.New(), actor, sid, pilot.Workloads[0].ID, request.Workloads[0].ID, input.PilotPreviewID, input.FinalPreviewID,
		mustJSON(prepared.final), mustJSON(prepared.targets), prepared.digest[:], publication,
		now, now.Add(time.Duration(input.WaitMinutes)*time.Minute), input.MaximumFailurePercent, input.Progression)
	return err
}

func verifyNewRolloutWorkloads(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) error {
	var present bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_cohort_desired_heads WHERE workload_id=ANY($1::uuid[]))`, ids).Scan(&present); err != nil {
		return err
	}
	if present {
		return ErrConflict
	}
	return nil
}

func verifyNewRolloutSource(ctx context.Context, tx pgx.Tx, proposal Proposal) error {
	var present bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM mdm_cohort_desired_heads h JOIN mdm_cohort_desired_revisions r ON r.id=h.revision_id
		              WHERE r.kind=$2 AND r.body->'proposal'->>'sourceId'=$1::uuid::text)
		    OR ($2='declaration' AND EXISTS(SELECT 1 FROM mdm_declaration_assignments a WHERE a.declaration_id=$1))
		    OR ($2='profile' AND EXISTS(
		        SELECT 1 FROM mdm_profiles source
		        JOIN mdm_profile_assignments a ON a.profile_identifier=source.profile_identifier
		        WHERE source.id=$1 AND a.desired_present
		        UNION ALL
		        SELECT 1 FROM mdm_profiles source
		        JOIN mdm_profiles used ON used.profile_identifier=source.profile_identifier
		        JOIN mdm_layer_assignment_revisions r ON r.profile_id=used.id
		        JOIN mdm_layer_assignments a ON a.id=r.assignment_id AND a.current_revision=r.revision
		        WHERE source.id=$1 AND r.state='claim'
		    ))`, proposal.SourceID, proposal.Kind).Scan(&present)
	if err != nil {
		return err
	}
	if present {
		return ErrConflict
	}
	return nil
}

var errRolloutScopeChanged = fmt.Errorf("%w: rollout scope changed", ErrConflict)

func (s *Service) approveExpansionTx(ctx context.Context, tx pgx.Tx, approval rolloutApproval, request Request, now time.Time, original captured) (rolloutState, error) {
	r, err := scanRollout(tx.QueryRow(ctx, "SELECT "+rolloutColumns+rolloutJoin+" WHERE r.id=$1 FOR UPDATE OF r", approval.id))
	if err != nil {
		return rolloutState{}, err
	}
	mayAdvance := (!approval.scheduled && r.Progression == "approval" && r.Status == "approval-needed") ||
		(approval.scheduled && r.actor == approval.actor && r.Progression == "scheduled" && r.Status == "monitoring")
	if !mayAdvance || now.Before(r.AdvanceAfter) ||
		!bytes.Equal(mustJSON(request), mustJSON(r.finalRequest)) || len(original.Bodies) != 1 {
		return rolloutState{}, ErrConflict
	}
	digest := rolloutConfigurationDigest(original.Bodies[0])
	if !bytes.Equal(digest[:], r.digest) {
		return rolloutState{}, errRolloutScopeChanged
	}
	actual, err := targetsForRollout(original, request.Workloads[0].ID)
	if err != nil || !bytes.Equal(mustJSON(actual), mustJSON(r.approved)) {
		return rolloutState{}, errRolloutScopeChanged
	}
	if err := verifyNewRolloutWorkloads(ctx, tx, []uuid.UUID{uuid.MustParse(request.Workloads[0].ID)}); err != nil {
		return rolloutState{}, err
	}
	return r, nil
}

func (s *Service) rolloutEvidenceReady(ctx context.Context, tx pgx.Tx, rollout rolloutState) (bool, bool, error) {
	targets, err := s.rolloutTargets(ctx, tx, rollout.PilotPublicationID, "canary")
	if err != nil {
		return false, false, err
	}
	if len(targets) == 0 {
		return false, false, ErrUnavailable
	}
	failed, terminal := 0, 0
	for _, target := range targets {
		switch target.Status {
		case "failed":
			failed++
			terminal++
		case "applied":
			terminal++
		}
	}
	return failed*100 > len(targets)*rollout.rate, terminal == len(targets) && terminal > failed, nil
}

func (s *Service) rolloutTargets(ctx context.Context, tx pgx.Tx, publication, stage string) ([]RolloutTarget, error) {
	rows, err := tx.Query(ctx, `
		SELECT d.device_id,d.enrolment_id::text,
			CASE
			    WHEN e.id IS NULL OR device.authentication_generation IS DISTINCT FROM d.authentication_generation THEN 'waiting'
			    WHEN head.authority_outbox_id IS DISTINCT FROM o.id THEN 'waiting'
			    WHEN o.state='blocked' THEN 'failed'
			    WHEN o.state='materialised' AND receipt.kind='profile' THEN COALESCE(profile.outcome,'waiting')
			    WHEN o.state='materialised' AND (o.observation_state='present' OR o.delivery_state='failed')
			        AND o.observation_at BETWEEN clock_timestamp()-($2::bigint*interval '1 second') AND clock_timestamp()
			        AND EXISTS(SELECT 1 FROM mdm_enrolment_device_facts p
			                   WHERE p.enrolment_id=d.enrolment_id AND p.authentication_generation=d.authentication_generation
			                     AND p.last_applied_report_id=o.observation_projection_id)
			    THEN CASE WHEN o.delivery_state='failed' THEN 'failed' ELSE 'applied' END
			    ELSE 'waiting'
			END
		FROM mdm_cohort_publication_decisions d
		LEFT JOIN mdm_cohort_outbox o ON o.id=d.authority_outbox_id
		LEFT JOIN mdm_cohort_target_heads head ON head.workload_id=d.workload_id AND head.enrolment_id=d.enrolment_id
		LEFT JOIN mdm_cohort_native_receipts receipt ON receipt.id=head.native_receipt_id AND receipt.outbox_id=o.id
		    AND receipt.authentication_generation=d.authentication_generation
		LEFT JOIN LATERAL (
		    SELECT CASE
		        WHEN bool_or(a.transition_state='failed') THEN 'failed'
		        WHEN bool_and(a.transition_state='effective' AND a.effective_profile_id=a.desired_profile_id
		            AND EXISTS(SELECT 1 FROM mdm_profile_route_actions action
		                WHERE action.assignment_id=a.id AND action.generation=a.generation AND action.profile_id=a.desired_profile_id
		                  AND action.action IN ('install_observation','declarative_observation')
		                  AND action.state='acknowledged' AND action.profile_list_ownership IN ('present_without_source','declarative_managed')
		                  AND action.updated_at BETWEEN clock_timestamp()-($2::bigint*interval '1 second') AND clock_timestamp()))
		        THEN 'applied'
		        ELSE 'waiting'
		    END AS outcome
		    FROM mdm_layer_assignments source
		    JOIN mdm_layer_device_state layer ON layer.enrolment_id=d.enrolment_id AND layer.targeting='live'
		        AND layer.status IN ('selected','unchanged')
		    JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=layer.enrolment_id AND entry.generation=layer.accepted_generation
		        AND entry.source_assignment_id=source.id AND entry.source_revision=source.current_revision AND entry.desired='present'
		    JOIN mdm_layer_units unit ON unit.enrolment_id=entry.enrolment_id AND unit.compile_unit=entry.compile_unit
		        AND unit.authority_generation=entry.generation
		    JOIN mdm_profile_assignments a ON a.id=unit.profile_assignment_id AND a.enrolment_id=d.enrolment_id
		        AND a.owner='layer' AND a.desired_present AND a.desired_profile_id=unit.profile_id
		    WHERE source.id=receipt.assignment_id AND source.enrolment_id=d.enrolment_id
		        AND source.current_revision=receipt.assignment_revision
		    HAVING count(*)>0
		) profile ON receipt.kind='profile'
		LEFT JOIN mdm_enrolments e ON e.id=d.enrolment_id AND e.enabled AND NOT e.checked_out
		LEFT JOIN mdm_devices device ON device.device_channel_id=e.device_channel_id
		WHERE d.publication_id=$1 AND d.target_class='included'
		ORDER BY d.device_id`, publication, signedBound(s.limits.FactsMaxAgeSeconds))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []RolloutTarget{}
	for rows.Next() {
		target := RolloutTarget{Stage: stage}
		if err := rows.Scan(&target.DeviceID, &target.EnrolmentID, &target.Status); err != nil {
			return nil, err
		}
		result = append(result, target)
	}
	return result, rows.Err()
}

func (s *Service) reconcileRollouts(ctx context.Context) error {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text FROM mdm_configuration_rollouts
		WHERE status IN ('monitoring','approval-needed')
		ORDER BY last_checked_at NULLS FIRST, id LIMIT $1`, signedBound(s.limits.PageItems))
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		var scheduled bool
		err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			r, err := scanRollout(tx.QueryRow(ctx, "SELECT "+rolloutColumns+rolloutJoin+" WHERE r.id=$1 FOR UPDATE OF r", id))
			if err != nil {
				return err
			}
			if r.Status != "monitoring" && r.Status != "approval-needed" {
				return nil
			}
			failed, ready, err := s.rolloutEvidenceReady(ctx, tx, r)
			if err != nil {
				return err
			}
			if failed {
				return haltRollout(ctx, tx, id, "failure-rate")
			}
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE mdm_configuration_rollouts SET last_checked_at=$2 WHERE id=$1`, id, now); err != nil {
				return err
			}
			if !ready || now.Before(r.AdvanceAfter) {
				return nil
			}
			if r.Progression == "approval" {
				_, err := tx.Exec(ctx, `UPDATE mdm_configuration_rollouts SET status='approval-needed' WHERE id=$1 AND status='monitoring'`, id)
				return err
			}
			scheduled = true
			return nil
		})
		if err != nil {
			return err
		}
		if !scheduled {
			continue
		}
		err = s.advanceRollout(ctx, auth.Session{}, rolloutApproval{id: id, scheduled: true})
		switch {
		case errors.Is(err, ErrForbidden):
			err = haltRollout(ctx, s.pool, id, "authority-lost")
		case errors.Is(err, ErrBlocked):
			// A pilot outcome can become unknown again while expansion is checked.
			err = nil
		case errors.Is(err, ErrConflict):
			err = haltRollout(ctx, s.pool, id, "scope-changed")
		}
		if err != nil {
			return fmt.Errorf("configuration rollout maintenance: %w", err)
		}
	}
	return nil
}

type rolloutExecutor interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func haltRollout(ctx context.Context, db rolloutExecutor, id, reason string) error {
	_, err := db.Exec(ctx, `UPDATE mdm_configuration_rollouts SET status='halted',halt_reason=$2 WHERE id=$1 AND status IN ('monitoring','approval-needed')`, id, reason)
	return err
}

func lockRolloutEvidence(ctx context.Context, tx pgx.Tx, r rolloutState, selected []uuid.UUID) error {
	rows, err := tx.Query(ctx, `SELECT enrolment_id FROM mdm_cohort_publication_decisions WHERE publication_id=$1 AND target_class='included'`, r.PilotPublicationID)
	if err != nil {
		return err
	}
	pilot, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	_, err = mdm.LockTargetMutationSet(ctx, tx, append(append([]uuid.UUID{}, selected...), pilot...))
	return err
}

func stagedWorkload(ctx context.Context, tx pgx.Tx, id string) (bool, error) {
	var staged bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_configuration_rollouts
		WHERE pilot_workload_id=$1 OR final_workload_id=$1)`, id).Scan(&staged)
	return staged, err
}

func nameRolloutTargets(ctx context.Context, tx pgx.Tx, targets []RolloutTarget) error {
	ids := make([]uuid.UUID, len(targets))
	for i, target := range targets {
		ids[i] = uuid.MustParse(target.EnrolmentID)
	}
	rows, err := tx.Query(ctx, `
		SELECT COALESCE(NULLIF(endpoint.name,''),NULLIF(device.serial_number,''),wanted.id::text)
		FROM unnest($1::uuid[]) WITH ORDINALITY wanted(id,position)
		LEFT JOIN mdm_enrolments enrolment ON enrolment.id=wanted.id
		LEFT JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
		LEFT JOIN mdm_agent_device_correlations correlation ON correlation.device_channel_id=enrolment.device_channel_id AND correlation.status='verified'
		LEFT JOIN managed_endpoints endpoint ON endpoint.id=correlation.agent_device_id
		ORDER BY wanted.position`, ids)
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(names) != len(targets) {
		return ErrUnavailable
	}
	for i, name := range names {
		targets[i].Name = name
	}
	return nil
}
