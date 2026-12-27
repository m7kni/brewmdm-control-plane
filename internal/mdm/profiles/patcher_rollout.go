package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Why a Mac cannot be given a publication's ignore-all preferences now. They
// are durable, operator-visible codes.
const (
	PatcherProfileConflict  = "profile-conflict"
	PatcherProfileInvalid   = "profile-unsupported"
	PatcherProfileExhausted = "profile-attempts-exhausted"
	// PatcherProfileRemovalRefused: the Mac keeps refusing to remove them.
	PatcherProfileRemovalRefused = "profile-removal-refused"
)

// patcherRemovalRestart is how long one removal may go without the Mac showing
// that the profile has gone before a new one is requested.
const patcherRemovalRestart = 24 * time.Hour

// PatcherProfile asks for one publication's preferences on one Mac: the
// ignore-all ones, or with Titles those that let its reviewed title be updated.
// Attempts bounds the installs sent for either in a row in one enrolment
// generation, and RetryAfter spaces them.
type PatcherProfile struct {
	Enrolment, Assignment uuid.UUID
	Publication           int64
	Titles                bool
	Attempts              int
	RetryAfter            time.Duration
}

// ApplyPatcherProfileTx queues the publication's preferences as a profile the
// rollout owns, and does nothing while an install for it is queued, sent or in
// effect. Its authority is the recorded consent, and for the title preferences
// also a live claim on the title. Both are checked here and again when the Mac
// collects the command: no person is named as the requester. It returns a
// refusal code when the profile cannot be delivered. A nil error is never
// evidence that the Mac holds the profile.
func (store *PostgresStore) ApplyPatcherProfileTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, want PatcherProfile) (string, error) {
	if store == nil || store.pool == nil || want.Assignment == uuid.Nil || want.Publication < 1 || want.Attempts < 1 {
		return "", ErrInvalidDelivery
	}
	if err := scope.Require(tx, []uuid.UUID{want.Enrolment}); err != nil {
		return "", err
	}
	if allowed, err := observation.PatcherConsentTx(ctx, tx, want.Assignment, want.Enrolment, want.Publication); err != nil {
		return "", err
	} else if !allowed {
		return "", ErrForbidden
	}
	if live, stopping, err := patcherTitleClaimsTx(ctx, tx, want.Enrolment, want.Publication); err != nil {
		return "", err
	} else if want.Titles != live || stopping {
		return "", ErrForbidden
	}
	return store.applyPatcherProfileTx(ctx, tx, scope, want)
}

// RestorePatcherProfileTx queues the publication's ignore-all preferences for a
// Mac whose title is being stopped. It needs no consent, because it only takes
// away what consent once gave, and it is never out of attempts: until the Mac
// holds them again, the patcher may still update the title.
func (store *PostgresStore) RestorePatcherProfileTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, want PatcherProfile) (string, error) {
	if store == nil || store.pool == nil || want.Publication < 1 || want.Titles {
		return "", ErrInvalidDelivery
	}
	if err := scope.Require(tx, []uuid.UUID{want.Enrolment}); err != nil {
		return "", err
	}
	if _, stopping, err := patcherTitleClaimsTx(ctx, tx, want.Enrolment, want.Publication); err != nil {
		return "", err
	} else if !stopping {
		return "", ErrForbidden
	}
	want.Attempts = math.MaxInt
	return store.applyPatcherProfileTx(ctx, tx, scope, want)
}

// patcherTitleClaimsTx reads whether the Mac's current enrolment has a claim on
// a title of the publication that is reserved or active, and one that is ending.
func patcherTitleClaimsTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, publication int64) (live, stopping bool, err error) {
	err = tx.QueryRow(ctx, `SELECT COALESCE(bool_or(c.state IN ('reserved','active')),false),COALESCE(bool_or(c.state='stopping'),false)
 FROM third_party_patcher_enrolment_title_claims c JOIN mdm_enrolments e ON e.id=c.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=c.authentication_generation
 WHERE c.enrolment_id=$1 AND c.publication=$2 AND c.installer_delivery_id IS NOT NULL`, enrolment, publication).Scan(&live, &stopping)
	return live, stopping, err
}

func (store *PostgresStore) applyPatcherProfileTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, want PatcherProfile) (string, error) {
	input, found, err := store.lockRouteInputsTx(ctx, tx, scope, want.Enrolment)
	if err != nil || !found {
		return "", err
	}
	input.ImperativeOnly = true
	var raw []byte
	err = tx.QueryRow(ctx, `SELECT CASE WHEN $2 THEN title_preferences_profile ELSE preferences_profile END FROM third_party_patcher_profile_publications
 WHERE publication=$1 AND definition_revision_id IS NOT NULL AND ignore_all_sha256=sha256(preferences_profile)`, want.Publication, want.Titles).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && raw == nil {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	validator, err := NewValidator(16 << 20)
	if err != nil {
		return "", err
	}
	profile, err := validator.Validate(raw, input.Target)
	if err != nil {
		return PatcherProfileInvalid, nil
	}
	decision, err := SelectRoute(input)
	if err != nil || !decision.Persistable || decision.Route != RouteImperative {
		return "", ErrInvalidDelivery
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return "", err
	}
	current, exists, err := loadPatcherAssignment(ctx, tx, want, profile)
	if err != nil {
		return "", err
	}
	if exists && current.owner != "patcher" {
		return PatcherProfileConflict, nil
	}
	if exists && current.matches {
		switch {
		case current.open || current.transition == "effective" && current.sent:
			return "", nil
		case !current.planned:
			// Nothing was queued for this generation yet: a predecessor may
			// still be unresolved, or a right may be missing.
			return "", store.scheduleAssignmentTx(ctx, tx, scope, want.Enrolment, current.id)
		case current.attempts >= want.Attempts:
			return PatcherProfileExhausted, nil
		case !current.superseded && current.settled.After(now.Add(-want.RetryAfter)):
			return "", nil
		}
	}
	profileID, err := store.patcherProfileRowTx(ctx, tx, profile)
	if err != nil {
		return "", err
	}
	routeDigest := RouteInputDigest(input, decision)
	generation, assignment := int64(1), uuid.New()
	var predecessor pgtype.UUID
	if exists {
		assignment, generation = current.id, current.generation+1
		if predecessor, err = retireProfileGenerationTx(ctx, tx, assignment, generation, now); err != nil {
			return "", err
		}
	} else if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,owner)
VALUES($1,$2,$3,$4,true,'imperative',$5,$6,1,'imperative_install_pending','patcher')`, assignment, want.Enrolment, profile.ProfileIdentifier, profileID, string(decision.Reason), routeDigest[:]); err != nil {
		return "", fmt.Errorf("record patcher profile assignment: %w", err)
	}
	receipt := uuid.New()
	key := sha256.Sum256([]byte("brewmdm.patcher-profile-generation.v1\x00" + receipt.String()))
	fingerprint := profileRequestFingerprint(want.Enrolment, profile.RawSHA256, "patcher_rollout")
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,authority,desired_profile_id,desired_present,authorised_profile_set_digest,created_at,patcher_publication)
VALUES($1,$2,$3,$4,$5,'patcher_rollout',$6,true,$7,$8,$9)`, receipt, key[:], fingerprint[:], assignment, generation, profileID, profile.RawSHA256[:], now, want.Publication); err != nil {
		return "", fmt.Errorf("record patcher profile receipt: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET generation=$2,desired_profile_id=$3,desired_present=true,desired_route='imperative',route_reason=$4,route_input_digest=$5,
authority_receipt_id=$6,blocking_predecessor_queue_id=$7,transition_state='imperative_install_pending',retry_after=NULL,updated_at=$8 WHERE id=$1 AND owner='patcher'`,
		assignment, generation, profileID, string(decision.Reason), routeDigest[:], receipt, predecessor, now); err != nil {
		return "", fmt.Errorf("record patcher profile intent: %w", err)
	}
	if err := recordProfileRouteAuditTx(ctx, tx, "mdm.profile.route-reselected", uuid.Nil, assignment, generation, RouteImperative); err != nil {
		return "", err
	}
	return "", store.scheduleAssignmentTx(ctx, tx, scope, want.Enrolment, assignment)
}

// RemovePatcherProfileTx asks the Mac to remove the ignore-all preferences the
// rollout gave it. It reports done only when no such profile can be on the Mac:
// the Mac's own profile list no longer shows it, or it was never sent. Until
// then it returns a refusal code only when the Mac keeps refusing. The caller
// decides when consent has ended and when removal is safe.
func (store *PostgresStore) RemovePatcherProfileTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID) (bool, string, error) {
	if store == nil || store.pool == nil {
		return false, "", ErrInvalidDelivery
	}
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return false, "", err
	}
	rows, err := tx.Query(ctx, `SELECT id FROM mdm_profile_assignments WHERE enrolment_id=$1 AND owner='patcher'
 AND (desired_present OR transition_state<>'absent') ORDER BY id FOR UPDATE`, enrolment)
	if err != nil {
		return false, "", err
	}
	held, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return false, "", err
	}
	done, refusal := true, ""
	for _, assignment := range held {
		gone, refused, err := store.removePatcherAssignmentTx(ctx, tx, scope, enrolment, assignment)
		if err != nil {
			return false, "", err
		}
		done = done && gone
		if refused {
			refusal = PatcherProfileRemovalRefused
		}
	}
	return done, refusal, nil
}

func (store *PostgresStore) removePatcherAssignmentTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment uuid.UUID) (bool, bool, error) {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return false, false, err
	}
	var present, sent, open, parked, observing bool
	var generation int64
	var requested time.Time
	var publication *int64
	var owned ownedProfileResult
	var action, profile *uuid.UUID
	err = tx.QueryRow(ctx, `SELECT a.desired_present,a.generation,receipt.created_at,receipt.patcher_publication,
 EXISTS(SELECT 1 FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id
  WHERE o.assignment_id=a.id AND c.request_type='InstallProfile' AND q.sent_at IS NOT NULL),
 EXISTS(SELECT 1 FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id
  WHERE o.assignment_id=a.id AND o.generation=a.generation AND q.state IN ('queued','in_flight')),
 COALESCE(removal.state='parked',false),
 EXISTS(SELECT 1 FROM mdm_profile_route_actions x WHERE x.assignment_id=a.id AND x.generation=a.generation AND x.action='remove_observation'),
 removal.id,removal.profile_id
FROM mdm_profile_assignments a
JOIN mdm_profile_intent_receipts receipt ON receipt.id=a.authority_receipt_id AND receipt.assignment_id=a.id AND receipt.generation=a.generation
LEFT JOIN mdm_profile_route_actions removal ON removal.assignment_id=a.id AND removal.generation=a.generation AND removal.action='remove'
WHERE a.id=$1 AND a.enrolment_id=$2 AND a.owner='patcher'`, assignment, enrolment).
		Scan(&present, &generation, &requested, &publication, &sent, &open, &parked, &observing, &action, &profile)
	if err != nil {
		return false, false, fmt.Errorf("read patcher profile removal: %w", err)
	}
	if !present && (open || requested.After(now.Add(-patcherRemovalRestart))) {
		if !parked || observing || open || action == nil || profile == nil {
			return false, parked, nil
		}
		// A Mac also refuses to remove a profile that it does not have, so ask
		// what it holds. The profile list decides.
		owned.assignmentID, owned.actionID, owned.profileID, owned.generation = assignment, *action, *profile, generation
		return false, true, store.enqueueEffectObservation(ctx, tx, scope, enrolment, owned, "remove_observation")
	}
	generation++
	predecessor, err := retireProfileGenerationTx(ctx, tx, assignment, generation, now)
	if err != nil {
		return false, false, err
	}
	receipt := uuid.New()
	key := sha256.Sum256([]byte("brewmdm.patcher-profile-removal.v1\x00" + receipt.String()))
	fingerprint := removalRequestFingerprint(enrolment, assignment.String(), "patcher_rollout")
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,authority,desired_profile_id,desired_present,authorised_profile_set_digest,created_at,patcher_publication)
SELECT $1,$2,$3,$4,$5,'patcher_rollout',NULL,false,prior.authorised_profile_set_digest,$6,$7 FROM mdm_profile_assignments a
JOIN mdm_profile_intent_receipts prior ON prior.id=a.authority_receipt_id WHERE a.id=$4`, receipt, key[:], fingerprint[:], assignment, generation, now, publication); err != nil {
		return false, false, fmt.Errorf("record patcher profile removal receipt: %w", err)
	}
	// Nothing was sent, so there is nothing on the Mac to remove.
	state := "absent"
	if sent {
		state = "imperative_remove_pending"
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET generation=$2,desired_profile_id=NULL,desired_present=false,
authority_receipt_id=$3,blocking_predecessor_queue_id=$4,transition_state=$5,retry_after=NULL,updated_at=$6 WHERE id=$1 AND owner='patcher'`,
		assignment, generation, receipt, predecessor, state, now); err != nil {
		return false, false, fmt.Errorf("record patcher profile removal: %w", err)
	}
	if err := recordProfileRouteAuditTx(ctx, tx, "mdm.profile.route-reselected", uuid.Nil, assignment, generation, RouteImperative); err != nil {
		return false, false, err
	}
	if !sent {
		return true, false, nil
	}
	return false, false, store.scheduleAssignmentTx(ctx, tx, scope, enrolment, assignment)
}

type patcherAssignment struct {
	id                uuid.UUID
	generation        int64
	owner, transition string
	// matches: the current generation is for this publication and these bytes.
	// planned, open and sent describe its install; superseded means that the
	// Mac has authenticated again since it was sent.
	matches, planned, open, sent, superseded bool
	attempts                                 int
	settled                                  time.Time
}

// loadPatcherAssignment locks the assignment that holds the profile's
// identifier. Installs from before the Mac's latest authentication do not
// count as applied: enrolling again removes managed profiles. An install that
// never left spends no attempt: a Mac that is often away would otherwise run out
// without being sent one.
func loadPatcherAssignment(ctx context.Context, tx pgx.Tx, want PatcherProfile, profile Profile) (patcherAssignment, bool, error) {
	var out patcherAssignment
	var settled *time.Time
	err := tx.QueryRow(ctx, `SELECT id,generation,owner,transition_state FROM mdm_profile_assignments
WHERE enrolment_id=$1 AND profile_identifier=$2 FOR UPDATE`, want.Enrolment, profile.ProfileIdentifier).Scan(&out.id, &out.generation, &out.owner, &out.transition)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, false, nil
	}
	if err != nil {
		return out, false, err
	}
	err = tx.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM mdm_profile_intent_receipts r JOIN mdm_profiles p ON p.id=a.desired_profile_id
  WHERE r.id=a.authority_receipt_id AND r.generation=a.generation AND r.authority='patcher_rollout' AND r.patcher_publication=$2 AND p.raw_sha256=$3),
 EXISTS(SELECT 1 FROM mdm_profile_route_actions x WHERE x.assignment_id=a.id AND x.generation=a.generation AND x.action='install'),
 COALESCE(work.open,false),COALESCE(work.sent,false),COALESCE(work.superseded,false),work.settled,
 (SELECT count(*) FROM mdm_profile_intent_receipts r WHERE r.assignment_id=a.id AND r.authority='patcher_rollout' AND r.patcher_publication=$2
  AND r.desired_present AND r.created_at>=COALESCE(auth.authenticated_at,'-infinity'::timestamptz)
  AND r.generation>COALESCE((SELECT max(other.generation) FROM mdm_profile_intent_receipts other LEFT JOIN mdm_profiles p ON p.id=other.desired_profile_id
   WHERE other.assignment_id=a.id AND p.raw_sha256 IS DISTINCT FROM $3),0)
  AND NOT COALESCE((SELECT bool_and(q.sent_at IS NULL) FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id
   JOIN mdm_profile_route_actions x ON x.id=o.action_id AND x.action='install' WHERE o.assignment_id=a.id AND o.generation=r.generation),false))
FROM mdm_profile_assignments a
JOIN mdm_enrolments e ON e.id=a.enrolment_id
JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
LEFT JOIN mdm_activation_lock_authentications auth ON auth.device_channel_id=d.device_channel_id AND auth.authentication_generation=d.authentication_generation
LEFT JOIN LATERAL (
 SELECT bool_or(q.state IN ('queued','in_flight')) AS open,bool_or(x.action='install' AND q.sent_at>=auth.authenticated_at) AS sent,
  bool_or(q.sent_at<auth.authenticated_at) AS superseded,max(GREATEST(q.updated_at,q.parked_at)) AS settled
 FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id
 JOIN mdm_profile_route_actions x ON x.id=o.action_id
 WHERE o.assignment_id=a.id AND o.generation=a.generation
) work ON true WHERE a.id=$1`, out.id, want.Publication, profile.RawSHA256[:]).
		Scan(&out.matches, &out.planned, &out.open, &out.sent, &out.superseded, &settled, &out.attempts)
	if settled != nil {
		out.settled = *settled
	}
	return out, true, err
}

// patcherProfileRowTx stores the reviewed bytes once. The same bytes uploaded by
// a person stay theirs: the rollout never adopts or relabels them.
func (store *PostgresStore) patcherProfileRowTx(ctx context.Context, tx pgx.Tx, profile Profile) (uuid.UUID, error) {
	if err := lockProfileDigest(ctx, tx, profile.RawSHA256); err != nil {
		return uuid.Nil, err
	}
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM mdm_profiles WHERE raw_sha256=$1 AND source='patcher_publication' ORDER BY id LIMIT 1`, profile.RawSHA256[:]).Scan(&id)
	if !errors.Is(err, pgx.ErrNoRows) {
		return id, err
	}
	id = uuid.New()
	return id, mdmdb.New(store.pool).WithTx(tx).CreateMDMProfile(ctx, mdmdb.CreateMDMProfileParams{
		ID: pgconv.UUID(id), ProfileIdentifier: profile.ProfileIdentifier, ProfileUuid: pgconv.UUID(mustUUID(profile.ProfileUUID)), DisplayName: profile.DisplayName,
		RawProfile: append([]byte(nil), profile.Raw...), RawSha256: profile.RawSHA256[:], PayloadTypes: append([]string(nil), profile.PayloadTypes...), Source: "patcher_publication",
	})
}

// patcherDelayedAuthorityTx is the rollout's counterpart of the direct and layer
// checks on delayed work. The receipt names a publication, not a person, so what
// must still hold is that publication's uncontested consent on this Mac and the
// exact reviewed bytes, and for the title preferences a live claim. A recorded
// removal and the return to ignore-all need none of it: they only take away what
// the rollout gave.
func (store *PostgresStore) patcherDelayedAuthorityTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment uuid.UUID) (bool, error) {
	input, found, err := store.lockRouteInputsTx(ctx, tx, scope, enrolment)
	if err != nil || !found {
		return false, err
	}
	var removing bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments assignment
JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id AND receipt.assignment_id=assignment.id AND receipt.generation=assignment.generation
 AND receipt.authority='patcher_rollout' AND NOT receipt.desired_present
WHERE assignment.id=$1 AND assignment.enrolment_id=$2 AND assignment.owner='patcher' AND NOT assignment.desired_present)`, assignment, enrolment).Scan(&removing); err != nil || removing {
		return removing, err
	}
	var publication int64
	var raw, digest []byte
	var titles bool
	err = tx.QueryRow(ctx, `SELECT receipt.patcher_publication,profile.raw_profile,profile.raw_sha256,publication.ignore_all_sha256<>profile.raw_sha256 FROM mdm_profile_assignments assignment
JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id AND receipt.assignment_id=assignment.id AND receipt.generation=assignment.generation
 AND receipt.authority='patcher_rollout' AND receipt.desired_present AND receipt.desired_profile_id=assignment.desired_profile_id
JOIN mdm_profiles profile ON profile.id=assignment.desired_profile_id AND profile.source='patcher_publication'
JOIN third_party_patcher_profile_publications publication ON publication.publication=receipt.patcher_publication
 AND (publication.ignore_all_sha256=profile.raw_sha256 OR sha256(publication.title_preferences_profile)=profile.raw_sha256)
WHERE assignment.id=$1 AND assignment.enrolment_id=$2 AND assignment.owner='patcher' AND assignment.desired_present AND assignment.desired_route='imperative'
FOR UPDATE OF assignment`, assignment, enrolment).Scan(&publication, &raw, &digest, &titles)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	validator, err := NewValidator(16 << 20)
	if err != nil {
		return false, err
	}
	profile, err := validator.Validate(raw, input.Target)
	if err != nil || !bytes.Equal(profile.RawSHA256[:], digest) {
		return false, nil
	}
	live, stopping, err := patcherTitleClaimsTx(ctx, tx, enrolment, publication)
	if err != nil {
		return false, err
	}
	if stopping || titles && !live {
		return stopping && !titles, nil
	}
	return observation.PatcherConsentTx(ctx, tx, uuid.Nil, enrolment, publication)
}

// patcherSendHeldTx reports whether queued preferences must not leave now: the
// Mac is held, or its assignment needs a new review.
func (store *PostgresStore) patcherSendHeldTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
	if held, err := observation.PatcherHeldTx(ctx, tx, enrolment); err != nil || held || store.patcherNeedsReview == nil {
		return true, err
	}
	return store.patcherNeedsReview(ctx, tx, enrolment)
}

// patcherMaySendTx decides what patcherDelayedAuthorityTx cannot: the rollout
// schedules before it saves its decision. Nothing goes to a Mac that is held or
// whose title another route delivers, and the title preferences also need the
// reviewed definition files. The return to ignore-all while a title is being
// stopped waits for none of this: a hold is often the reason for it.
func (store *PostgresStore) patcherMaySendTx(ctx context.Context, tx pgx.Tx, enrolment, assignment uuid.UUID) (bool, error) {
	var publication int64
	var titles bool
	err := tx.QueryRow(ctx, `SELECT publication.publication,publication.ignore_all_sha256<>profile.raw_sha256 FROM mdm_profile_assignments assignment
JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id AND receipt.generation=assignment.generation
JOIN mdm_profiles profile ON profile.id=assignment.desired_profile_id
JOIN third_party_patcher_profile_publications publication ON publication.publication=receipt.patcher_publication
WHERE assignment.id=$1 AND assignment.enrolment_id=$2 AND assignment.owner='patcher'`, assignment, enrolment).Scan(&publication, &titles)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !titles {
		if _, stopping, err := patcherTitleClaimsTx(ctx, tx, enrolment, publication); err != nil || stopping {
			return stopping, err
		}
	}
	if held, err := store.patcherSendHeldTx(ctx, tx, enrolment); err != nil || held {
		return false, err
	}
	if store.routing.PatcherSendAllowed == nil {
		return false, nil
	}
	return store.routing.PatcherSendAllowed(ctx, tx, enrolment, publication, titles)
}
