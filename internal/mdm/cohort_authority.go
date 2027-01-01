package mdm

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// AcceptedCohortAuthority is a transaction-bound durable publication grant.
// Its constructor revalidates the exact desired head, enrolment and
// authentication generation. App assignments retain publication authority.
// Other kinds recheck the actor's current capability and credential.
// Browser session freshness was required for acceptance; an asynchronous
// worker never reuses that session as if it were still fresh. Browser overrides
// outside app assignments still require administrative proof. Delegated work retains the exact accepted use.
type AcceptedCohortAuthority struct {
	tx        pgx.Tx
	enrolment uuid.UUID
	actor     uuid.UUID
	session   uuid.UUID
	agent     auth.AgentGrant
	kind      string
	workload  uuid.UUID
	body      json.RawMessage
	present   bool
}

// LockAcceptedCohortAgentTx holds the accepted token and issuer before target
// locks, in the same order as the publication writer and token lifecycle.
func LockAcceptedCohortAgentTx(ctx context.Context, tx pgx.Tx, item uuid.UUID) error {
	if tx == nil || item == uuid.Nil {
		return ErrTargetMutationSetChanged
	}
	_, err := requireAcceptedCohortAgent(ctx, tx, item, true)
	return err
}

func requireAcceptedCohortAgent(ctx context.Context, tx pgx.Tx, item uuid.UUID, lock bool) (auth.Session, error) {
	var actor uuid.UUID
	var publishedApp bool
	grant := auth.AgentGrant{Capability: authz.OperationsCreate}
	// Ordinary publication links the use to the publication itself. An
	// all-target withdrawal links it to its receipt, not a second resource.
	err := tx.QueryRow(ctx, `SELECT p.actor_user_id,p.agent_use_id,u.actor_token_id,r.kind='app'
FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id
JOIN mdm_cohort_publications p ON p.id=r.publication_id
JOIN api_token_audit_events u ON u.id=p.agent_use_id AND u.actor_user_id=p.actor_user_id AND u.operation='use'
JOIN api_agent_resource_effects f ON f.use_event_id=u.id
LEFT JOIN mdm_configuration_withdrawal_receipts w ON w.preview_id=p.preview_id
WHERE o.id=$1 AND (
 (w.id IS NULL AND f.resource_id=p.id) OR
 (w.id=f.resource_id AND w.publication_id=p.id AND w.agent_use_id=u.id AND w.actor_user_id=p.actor_user_id)
)`, item).Scan(&actor, &grant.UseID, &grant.TokenID, &publishedApp)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	if err != nil {
		return auth.Session{}, err
	}
	// Only the committed publication identifies the grant. Never use a
	// request's session or an agent attempting to reconcile this item.
	session := auth.Session{UserID: actor.String(), AgentGrant: &grant}
	if publishedApp {
		// Keep attribution to the exact publication use. The assignment
		// owns all later installs, including after credential retirement.
		return session, nil
	}
	if err = auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, lock); err != nil {
		return auth.Session{}, err
	}
	return session, nil
}

// RequireAcceptedCohortAuthorityTx rechecks actor authority after target or
// adapter waits. The materialiser has already locked the actor's proof before
// acquiring scope, so the agent recheck must not take new authority locks.
func RequireAcceptedCohortAuthorityTx(ctx context.Context, tx pgx.Tx, scope *TargetMutationScope, item uuid.UUID) (*AcceptedCohortAuthority, error) {
	if tx == nil || item == uuid.Nil {
		return nil, ErrTargetMutationSetChanged
	}
	a := &AcceptedCohortAuthority{tx: tx}
	var valid bool
	var overridden, mobileUpdate bool
	var session, credential, identity, agentUse, stagedRollout uuid.NullUUID
	err := tx.QueryRow(ctx, `SELECT o.enrolment_id,p.actor_user_id,COALESCE(p.session_id,pilot.session_id),r.kind,r.body,o.desired_present,r.workload_id,
 (r.kind='app' OR u.state='active')
 AND e.enabled AND NOT e.checked_out AND d.authentication_generation IS NOT NULL AND d.authentication_generation=o.authentication_generation
 AND head.effective_revision_id=r.id AND head.authority_outbox_id=o.id AND head.authentication_generation=o.authentication_generation AND head.desired_present=o.desired_present AND o.state='pending'
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
 AND (mobile.eligible OR (SELECT count(DISTINCT receipt.id) FROM mdm_certificate_auth_associations association
 JOIN mdm_scep_identities identity ON identity.certificate_sha256=association.certificate_sha256 AND identity.device_channel_id=e.device_channel_id AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()
 JOIN mdm_issued_profile_identities issued ON issued.certificate_sha256=identity.certificate_sha256
 JOIN mdm_issued_profile_rights profile_rights ON profile_rights.challenge_sha256=issued.challenge_sha256
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id AND rights.rights_mask=profile_rights.rights_mask
 JOIN mdm_profile_issuance_receipts receipt ON receipt.challenge_sha256=issued.challenge_sha256
 JOIN mdm_cohort_profile_roles role ON role.issuance_id=receipt.id
 WHERE association.device_channel_id=e.device_channel_id
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=issued.challenge_sha256))=1),p.credential_id,COALESCE(p.oidc_identity_id,pilot.oidc_identity_id),p.override_reason IS NOT NULL,p.agent_use_id,mobile.eligible,p.staged_rollout_id

 FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id
 JOIN mdm_cohort_publications p ON p.id=r.publication_id
 LEFT JOIN mdm_configuration_rollouts rollout ON rollout.id=p.staged_rollout_id AND rollout.final_publication_id=p.id
 LEFT JOIN mdm_cohort_publications pilot ON pilot.id=rollout.pilot_publication_id AND pilot.actor_user_id=p.actor_user_id
 JOIN mdm_cohort_target_heads head ON head.workload_id=r.workload_id AND head.enrolment_id=o.enrolment_id
 JOIN users u ON u.id=p.actor_user_id
 JOIN mdm_enrolments e ON e.id=o.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 CROSS JOIN LATERAL (SELECT COALESCE(r.kind='update-policy' AND starts_with(r.body->>'declarationIdentifier',$2),false) AS eligible) mobile
 WHERE o.id=$1`, item, updateenforcement.LatestIOSSourcePrefix).Scan(&a.enrolment, &a.actor, &session, &a.kind, &a.body, &a.present, &a.workload, &valid, &credential, &identity, &overridden, &agentUse, &mobileUpdate, &stagedRollout)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if err != nil || !valid {
		return nil, errors.New("accepted cohort authority is no longer current")
	}
	if agentUse.Valid {
		agent, err := requireAcceptedCohortAgent(ctx, tx, item, false)
		if err != nil {
			return nil, err
		}
		a.agent = *agent.AgentGrant
	} else {
		if !session.Valid || session.UUID == uuid.Nil {
			return nil, auth.ErrSessionUnavailable
		}
		a.session = session.UUID
	}
	if !agentUse.Valid && a.kind != "app" {
		// The publication's exact browser proof must still be live: the OIDC
		// identity of its session (#1668). A publication an old passkey proved
		// is refused: that proof is gone.
		valid = false
		if !credential.Valid {
			valid, err = auth.OIDCIdentityActive(ctx, tx, identity.UUID, a.actor)
		}
		if err != nil {
			return nil, err
		}
		if !valid {
			return nil, errors.New("accepted cohort authority is no longer current")
		}
		// The sessionless resolver takes a shared custom-role lock before
		// reading capabilities, with the user already locked by the prefix.
		principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, a.actor, auth.LockShare)
		if err != nil {
			return nil, err
		}
		op := auth.OperationFor("cohort.materialise", authz.OperationsCreate)
		target := []devicescope.Target{{Kind: devicescope.TargetEnrolment, ID: a.enrolment}}
		if stagedRollout.Valid {
			op = auth.OperationFor("configuration-rollout.materialise", authz.OperationsCreate, authz.OperationsRead, authz.FleetRead)
			target = nil
		}
		if overridden || stagedRollout.Valid {
			op.AnyOf[0].Presets = authz.AdministrativePresets()
		}
		decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, op, target...)
		if err != nil {
			return nil, err
		}
		if decision.Result != auth.Permit {
			return nil, errors.New("accepted cohort authority is no longer current")
		}
	}
	var generation, expectedGeneration string
	if mobileUpdate {
		var refusal string
		generation, refusal, err = ReadIOSCohortUpdateTargetTx(ctx, tx, a.enrolment)
		if err != nil {
			return nil, err
		}
		if generation == "" || (a.present && refusal != "") {
			return nil, errors.New("current iPhone or iPad update target unavailable")
		}
	} else {
		lineage, currentGeneration, lineageErr := ReadCohortLineageTx(ctx, tx, a.enrolment)
		if lineageErr != nil {
			return nil, lineageErr
		}
		if !lineage.Current {
			return nil, errors.New("current classified issuance unavailable")
		}
		generation = currentGeneration
	}
	err = tx.QueryRow(ctx, `SELECT authentication_generation::text FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&expectedGeneration)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if err != nil || generation != expectedGeneration {
		return nil, ErrTargetMutationSetChanged
	}
	if err = scope.Require(tx, []uuid.UUID{a.enrolment}); err != nil {
		return nil, err
	}
	return a, nil
}
func (a *AcceptedCohortAuthority) Require(tx pgx.Tx, scope *TargetMutationScope, kind string) error {
	if a == nil || a.tx != tx || a.kind != kind {
		return ErrTargetMutationSetChanged
	}
	return scope.Require(tx, []uuid.UUID{a.enrolment})
}
func (a *AcceptedCohortAuthority) EnrolmentID() uuid.UUID { return a.enrolment }
func (a *AcceptedCohortAuthority) Session() auth.Session {
	if a.agent.UseID != uuid.Nil {
		agent := a.agent
		return auth.Session{UserID: a.actor.String(), AgentGrant: &agent}
	}
	return auth.Session{ID: a.session.String(), UserID: a.actor.String(), Scope: authz.GeneralSession}
}
func (a *AcceptedCohortAuthority) Body() json.RawMessage {
	return append(json.RawMessage(nil), a.body...)
}
func (a *AcceptedCohortAuthority) Present() bool { return a.present }

func (a *AcceptedCohortAuthority) WorkloadID() uuid.UUID { return a.workload }
