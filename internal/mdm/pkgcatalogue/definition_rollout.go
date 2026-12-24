package pkgcatalogue

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Why a Mac in scope is held, or what its withdrawal still waits for. An
// eligibility reason or a profile refusal code is stored as it is.
const (
	RolloutIndependentInstallation = "independent-installation"
	RolloutScriptInstallation      = "script-installation"
	RolloutInventoryRequired       = "inventory-required"
	RolloutConsentNotCurrent       = "consent-not-current"
	RolloutReviewRequired          = "review-required" // what the Mac has stays as it is
	RolloutPackageNotApproved      = "package-not-approved"
	RolloutTitleManagedElsewhere   = "title-managed-elsewhere"
	RolloutDeliveryExhausted       = "definitions-attempts-exhausted"
	RolloutDeliveryFailed          = "definitions-install-failed" // the Mac answered Error; kept until it answers a later attempt
	RolloutFilesUnconfirmed        = "definitions-unconfirmed"
	RolloutInstallerPending        = "installer-pending"
	RolloutInstallerFailed         = "installer-install-failed" // as RolloutDeliveryFailed
	RolloutInstallerNotSeen        = "installer-not-seen"       // the Mac accepted it, but no app list showed the app
	RolloutInstallerNotStored      = "installer-not-stored"
	RolloutInstallerExhausted      = "installer-attempts-exhausted"
	RolloutDeliveryOpen            = "delivery-open"
	RolloutPatcherInstalled        = "patcher-installed"
	RolloutRestrictionsRemain      = "restrictions-remain"
)

// withdrawalInventoryAge bounds how old the app inventory may be while a
// withdrawal waits for the patcher to be removed from the Mac.
const withdrawalInventoryAge = time.Hour

// patcherProfiles is the profile store as the rollout uses it.
type patcherProfiles interface {
	ApplyPatcherProfileTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, want profiles.PatcherProfile) (string, error)
	RestorePatcherProfileTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, want profiles.PatcherProfile) (string, error)
	RemovePatcherProfileTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID) (bool, string, error)
}

// DefinitionRollout carries recorded patcher consent to each Mac in scope: it
// takes custody, applies the ignore-all preferences, and only once the Mac
// holds them queues the reviewed definition files. An acknowledged command is
// not an installed file: the Mac stays unconfirmed until its own recent reading
// matches the review, and only then is the patcher itself queued. The reviewed
// title starts last (title_activation.go). When consent ends the order is
// reversed: the Mac goes back to ignoring every title, those preferences stay
// until it no longer reports a patcher that this server sent, and are then
// removed. It never installs a title's app. Membership, publication, exclusions
// and withdrawal are read again on every visit, so a lost or repeated visit
// changes nothing.
type DefinitionRollout struct {
	sweep    *AssignmentSweep
	profiles patcherProfiles
	mu       sync.Mutex
	after    uuid.UUID // A work bookmark. A restart begins the round again.
}

// NewDefinitionRollout shares the standing sweep's budgets, inventory cooldown
// and package producer. A deployment without MDM or profiles leaves it idle.
func NewDefinitionRollout(catalogue *Service, applier patcherProfiles) (*DefinitionRollout, error) {
	sweep, err := NewAssignmentSweep(catalogue)
	if err != nil {
		return nil, err
	}
	return &DefinitionRollout{sweep: sweep, profiles: applier}, nil
}

// Run is supervised with the other maintenance workers.
func (w *DefinitionRollout) Run(ctx context.Context) error {
	if !w.enabled() {
		<-ctx.Done()
		return nil
	}
	ticker := time.NewTicker(w.sweep.limits.SweepCadence)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := w.Tick(ctx); err != nil && ctx.Err() == nil {
			// Errors can contain SQL details. Keep identifiers and payloads out.
			obs.Logger(ctx).WarnContext(ctx, "patcher definition rollout did not finish its tick")
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return nil
}

func (w *DefinitionRollout) enabled() bool {
	return w != nil && w.profiles != nil && w.sweep.catalogue != nil && w.sweep.producer.Hosted()
}

// Tick visits at most one configured page of Macs, each in its own transaction.
func (w *DefinitionRollout) Tick(ctx context.Context) error {
	if !w.enabled() {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, w.sweep.limits.SweepTickBudget)
	defer cancel()
	if err := w.sweep.sweepTx(ctx, releaseResetTitles); err != nil {
		if ctx.Err() != nil || !deferrableSweepTarget(err) {
			return err
		}
		obs.Logger(ctx).WarnContext(ctx, "patcher definition rollout deferred ending claims of past enrolments")
	}
	for range w.sweep.limits.ReconcileEnrolments {
		var next uuid.UUID
		err := w.sweep.sweepTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
			err := tx.QueryRow(ctx, nextRolloutTargetSQL, w.after).Scan(&next)
			if errors.Is(err, pgx.ErrNoRows) {
				// The end of every round, not a failure.
				return storepkg.ExpectedRollback(pgx.ErrNoRows)
			}
			return err
		})
		if errors.Is(err, pgx.ErrNoRows) {
			w.after = uuid.Nil
			return nil
		}
		if err != nil {
			return err
		}
		err = w.sweep.sweepTx(ctx, func(ctx context.Context, tx pgx.Tx) error { return w.reconcile(ctx, tx, next) })
		if err != nil && (ctx.Err() != nil || !deferrableSweepTarget(err)) {
			// One Mac's lasting fault must not hold back the Macs after it.
			w.after = next
			return err
		}
		if err != nil {
			obs.Logger(ctx).WarnContext(ctx, "patcher definition rollout deferred a target")
		}
		w.after = next
	}
	return nil
}

// A Mac is visited while a definition-bound include covers it, and afterwards
// until its recorded decision has settled.
var nextRolloutTargetSQL = `SELECT target.id FROM mdm_enrolments target
 JOIN mdm_devices device ON device.device_channel_id=target.device_channel_id AND device.platform='macos'
 WHERE target.id>$1 AND target.enabled AND NOT target.checked_out AND target.enrolment_type='device' AND target.user_channel_id IS NULL
 AND (EXISTS (SELECT 1 FROM third_party_patcher_enrolment_states s WHERE s.enrolment_id=target.id AND s.decision_state NOT IN ('unassigned','withdrawn'))
  OR EXISTS (SELECT 1 FROM third_party_patcher_rollout_assignments a WHERE a.withdrawn_at IS NULL AND a.effect='include'
   AND a.definition_revision_id IS NOT NULL AND ` + strings.ReplaceAll(observation.StandingCatalogueEnrolmentCoverage, "$2", "target.id") + `))
 ORDER BY target.id LIMIT 1`

type rolloutConsent struct {
	assignment, revision   uuid.UUID
	installerRevision      uuid.UUID
	publication            int64
	release                string
	installer, preferences []byte
	size                   int64  // the installer's
	target                 string // the patcher version that the publication installs
	needsReview            bool   // an assignment that covers the Mac needs a new review
}

// rolloutConsentSQL prefers the assignment this Mac's files were last sent
// under, so an equivalent second scope does not send them again. It only
// proposes: PatcherConsentTx decides.
const rolloutConsentSQL = `SELECT a.id,p.publication,p.catalogue_release,r.package_sha256,sha256(p.preferences_profile),p.definition_revision_id,
 COALESCE(r.target_version,''),r.package_size,r.id
 FROM third_party_patcher_rollout_assignments a
 JOIN third_party_patcher_profile_publications p ON p.definition_revision_id=a.definition_revision_id AND p.ignore_all_sha256=a.ignore_all_sha256
  AND p.reviewed_content_sha256=a.reviewed_content_sha256 AND p.labels_sha256=a.reviewed_labels_sha256
 JOIN mdm_package_catalogue_revisions r ON r.id=p.installer_revision_id
 WHERE a.withdrawn_at IS NULL AND a.effect='include' AND ` + observation.StandingCatalogueEnrolmentCoverage + `
 ORDER BY (a.id,p.publication)=(SELECT d.patcher_assignment_id,d.patcher_publication FROM mdm_enterprise_application_deliveries d
  WHERE d.enrolment_id=$2 AND d.patcher_generation=$1 AND d.definition_delivery_id IS NOT NULL ORDER BY d.requested_at DESC,d.id DESC LIMIT 1) DESC,a.created_at,a.id,p.publication DESC LIMIT 1`

func proposedConsent(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID) (out rolloutConsent, proposed bool, err error) {
	err = tx.QueryRow(ctx, rolloutConsentSQL, generation, enrolment).Scan(&out.assignment, &out.publication, &out.release,
		&out.installer, &out.preferences, &out.revision, &out.target, &out.size, &out.installerRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return rolloutConsent{}, false, nil
	}
	return out, err == nil, err
}

// awaitingPackageSQL finds a Mac that still has this server's preferences and is
// covered by an assignment that was recorded before both reviewed packages were
// approved, so that it names nothing to deliver. Someone means the Mac to stay
// managed. A package that was approved and then retired is not such a case, and
// an exclusion or turning rollout off decides against it.
var awaitingPackageSQL = `SELECT EXISTS (SELECT 1 FROM runtime_settings WHERE key='mdm.appAutoPatch.rolloutOptIn' AND value='true'::jsonb)
 AND EXISTS (SELECT 1 FROM mdm_profile_assignments held WHERE held.enrolment_id=$1 AND held.owner='patcher' AND held.desired_present)
 AND COALESCE((SELECT bool_and(a.effect='include') AND bool_or(NOT EXISTS (SELECT 1 FROM third_party_patcher_profile_publications p
   WHERE p.definition_revision_id=a.definition_revision_id AND p.ignore_all_sha256=a.ignore_all_sha256
    AND p.reviewed_content_sha256=a.reviewed_content_sha256 AND p.labels_sha256=a.reviewed_labels_sha256))
  FROM third_party_patcher_rollout_assignments a WHERE a.withdrawn_at IS NULL AND ` + strings.ReplaceAll(observation.StandingCatalogueEnrolmentCoverage, "$2", "$1") + `),false)`

// awaitPackage keeps the ignore-all preferences and the patcher on the Mac, and
// sends nothing new. A title goes back to ignore-all, because the assignment that
// covered it has ended.
func (w *DefinitionRollout) awaitPackage(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, state rolloutState, reason string, now time.Time) error {
	refusal, err := w.admit(ctx, tx, scope, &state, reason, now)
	if err != nil {
		return err
	}
	if refusal == "" || refusal == RolloutInventoryRequired {
		refusal = RolloutPackageNotApproved
	}
	waiting, err := w.stopTitles(ctx, tx, scope, state.enrolment, state.generation, now)
	if err != nil {
		return err
	}
	if waiting != "" {
		refusal = waiting
	}
	state.custody, state.decision, state.refusal = "managed", "held", &refusal
	state.stopRequested, state.withdrawn = nil, nil
	return state.save(ctx, tx, now)
}

func (w *DefinitionRollout) reconcile(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) error {
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	reason, generation, err := eligibility(ctx, tx, enrolment)
	if err != nil || generation == uuid.Nil {
		return err
	}
	state, err := loadRolloutState(ctx, tx, enrolment, generation)
	if err != nil {
		return err
	}
	consent, proposed, err := proposedConsent(ctx, tx, enrolment, generation)
	if err != nil {
		return err
	}
	allowed := false
	if proposed {
		if allowed, err = observation.PatcherConsentTx(ctx, tx, consent.assignment, enrolment, consent.publication); err != nil {
			return err
		}
	}
	if !allowed {
		var undecided bool
		if state.custody != "none" {
			if err := tx.QueryRow(ctx, awaitingPackageSQL, enrolment).Scan(&undecided); err != nil {
				return err
			}
		}
		if undecided {
			return w.awaitPackage(ctx, tx, scope, state, reason, now)
		}
		return w.release(ctx, tx, scope, state, proposed, now)
	}
	refusal, err := w.admit(ctx, tx, scope, &state, reason, now)
	if err != nil {
		return err
	}
	if refusal == "" {
		// Hold the Mac rather than choose between two owners of one app.
		contested, err := patcherTitleContested(ctx, tx, consent.assignment, enrolment)
		if err != nil {
			return err
		}
		if contested {
			refusal = RolloutTitleManagedElsewhere
		}
	}
	if consent.needsReview, err = w.sweep.catalogue.patcherNeedsReview(ctx, tx, enrolment); err != nil {
		return err
	}
	state.publication, state.release, state.installer, state.preferences = &consent.publication, &consent.release, consent.installer, consent.preferences
	state.stopRequested, state.withdrawn = nil, nil
	titles, err := loadTitleClaims(ctx, tx, enrolment, generation)
	if err != nil {
		return err
	}
	if titles.mustEnd(state, consent, refusal, w.sweep.limits) {
		waiting, err := w.stopTitles(ctx, tx, scope, enrolment, generation, now)
		if err != nil {
			return err
		}
		if waiting != "" {
			state.custody, state.decision = "managed", "held"
			if refusal == "" {
				state.decision, refusal = "eligible", waiting
			}
			state.refusal = &refusal
			return state.save(ctx, tx, now)
		}
		titles = titleClaims{}
	}
	if refusal == "" && titles.held() {
		state.custody, state.decision, state.refusal = "managed", "eligible", nil
		return w.keepTitles(ctx, tx, scope, state, consent, titles, now)
	}
	if refusal == "" && consent.needsReview {
		// A Mac that was given something stays eligible, so that it can go on
		// reporting what it has.
		required := RolloutReviewRequired
		state.decision, state.refusal = "held", &required
		if state.custody != "none" {
			state.custody, state.decision = "managed", "eligible"
		}
		return state.save(ctx, tx, now)
	}
	if refusal == "" {
		state.custody = "managed"
		refusal, err = w.profiles.ApplyPatcherProfileTx(ctx, tx, scope, profiles.PatcherProfile{Enrolment: enrolment, Assignment: consent.assignment,
			Publication: consent.publication, Attempts: w.sweep.limits.AssignmentAttempts, RetryAfter: w.sweep.limits.SweepInventoryRetry})
		if err != nil {
			return err
		}
	} else if state.custody == "stopping" {
		// Fresh consent replaced the withdrawal before anything was released.
		state.custody = "managed"
	}
	if refusal != "" {
		state.decision, state.refusal = "held", &refusal
		return state.save(ctx, tx, now)
	}
	state.decision, state.refusal = "eligible", nil
	return w.deliver(ctx, tx, scope, state, consent, now)
}

// admit decides whether the rollout may take or keep this Mac. A copy of the
// patcher that this server did not install belongs to someone else, and app
// inventory that is missing, old or unclear cannot show that there is none.
func (w *DefinitionRollout) admit(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, state *rolloutState, reason string, now time.Time) (string, error) {
	if reason != "" {
		return reason, nil
	}
	current, err := w.observePatcher(ctx, tx, scope, state, now)
	if err != nil {
		return "", err
	}
	script, err := observation.ScriptPatcherReportedTx(ctx, tx, state.enrolment)
	if err != nil {
		return "", err
	}
	switch {
	case state.observed == "independent":
		return RolloutIndependentInstallation, nil
	case script:
		// A 3.x script holds the Mac whatever its app list shows.
		if state.observed == "absent" {
			state.observed = "independent"
		}
		return RolloutScriptInstallation, nil
	case state.observed == "unknown" || !current:
		return RolloutInventoryRequired, nil
	}
	return "", nil
}

// observePatcher records what the Mac's latest complete app inventory shows for
// the patcher, asks for a new one before it grows old, and reports whether the
// inventory is recent enough to act on.
func (w *DefinitionRollout) observePatcher(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, state *rolloutState, now time.Time) (bool, error) {
	limits := w.sweep.limits
	seen, err := observeAssignment(ctx, tx, state.enrolment, catalogueItem{bundle: aaprelease.Pinned().BundleIdentifier, versionField: flatpkg.BundleVersionField}, limits, true)
	if err != nil {
		return false, err
	}
	current := seen.complete && seen.ObservedAt != nil && !seen.ObservedAt.After(now) && !seen.ObservedAt.Before(now.Add(-limits.InventoryFreshness))
	if !current || seen.ObservedAt.Before(now.Add(-limits.InventoryFreshness+limits.SweepInventoryRetry)) {
		if err := w.sweep.requestInventory(ctx, tx, scope, state.enrolment, state.generation, now); err != nil {
			return false, err
		}
	}
	if !current {
		return false, nil
	}
	state.seenAt, state.unreadable = *seen.ObservedAt, false
	switch seen.State {
	case "absent":
		state.observed, state.version, state.verified = "absent", nil, nil
	case "reported":
		// The Mac's own patcher can appear while the installer is still queued.
		state.observed = "independent"
		if state.claim == observation.PatcherOurs {
			state.observed = "managed"
		}
		if state.version == nil || *state.version != *seen.Version {
			state.version, state.verified = seen.Version, seen.ObservedAt
		}
	default:
		// The app is there but cannot be read: it is installing or has no
		// version. That is never an inventory without it. This server's installer
		// explains it; otherwise it is not known whose patcher it is.
		state.unreadable, state.observed = true, "unknown"
		if state.claim != observation.PatcherUnclaimed {
			state.observed = "managed"
		}
	}
	return true, nil
}

// deliver records the definition delivery and queues one command for it, once
// the Mac has acknowledged and reported the ignore-all profile.
func (w *DefinitionRollout) deliver(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, state rolloutState, consent rolloutConsent, now time.Time) error {
	var applied bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_enrolments e
 JOIN third_party_patcher_profile_publications p ON p.publication=$2
 CROSS JOIN LATERAL (SELECT $3::uuid AS patcher_generation) b
 WHERE e.id=$1 AND EXISTS (`+appliedDefinitionProfileSQL+`))`, state.enrolment, consent.publication, state.generation).Scan(&applied); err != nil {
		return err
	}
	if !applied {
		return state.save(ctx, tx, now)
	}
	binding, attempts, latest, err := loadDefinitionAttempts(ctx, tx, state, consent)
	if err != nil {
		return err
	}
	// A refusal stays on show while the next attempt waits and is on its way.
	if latest.refused {
		failed := RolloutDeliveryFailed
		state.refusal = &failed
	}
	switch latest.queue {
	case "queued", "in_flight":
		return state.save(ctx, tx, now)
	case "acknowledged":
		evidence, err := w.sweep.catalogue.ReadDefinitionFileEvidence(ctx, tx, state.enrolment, latest.id)
		if err != nil {
			return err
		}
		if evidence.AdmitsInstaller(now) {
			return w.install(ctx, tx, scope, state, consent, now)
		}
		// Send the package again only when a reading, taken after the install
		// had time to finish, shows that its files are missing or changed.
		wrong := evidence.ObservedAt != nil && !evidence.Packaged && !evidence.ObservedAt.Before(latest.settled.Add(w.sweep.limits.SweepInventoryRetry))
		if !wrong {
			unconfirmed := RolloutFilesUnconfirmed
			state.refusal = &unconfirmed
			return state.save(ctx, tx, now)
		}
	}
	if latest.id != uuid.Nil {
		if attempts >= w.sweep.limits.AssignmentAttempts {
			exhausted := RolloutDeliveryExhausted
			state.refusal = &exhausted
			return state.save(ctx, tx, now)
		}
		if latest.settled.After(now.Add(-w.sweep.limits.SweepInventoryRetry)) {
			return state.save(ctx, tx, now)
		}
	}
	// The insert guards read the saved custody and decision.
	if err := state.save(ctx, tx, now); err != nil {
		return err
	}
	if binding == uuid.Nil {
		binding = uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO third_party_patcher_definition_deliveries(id,enrolment_id,patcher_generation,patcher_assignment_id,patcher_publication,definition_revision_id,created_at)
 VALUES($1,$2,$3,$4,$5,$6,$7)`, binding, state.enrolment, state.generation, consent.assignment, consent.publication, consent.revision, now); err != nil {
			return err
		}
	}
	_, err = w.sweep.producer.CreateDefinitionTx(ctx, tx, scope, state.enrolment, binding)
	return err
}

// install queues the reviewed patcher once for a Mac that is ready for it. The
// Mac's app inventory, not the acknowledged command, shows that it is installed.
func (w *DefinitionRollout) install(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, state rolloutState, consent rolloutConsent, now time.Time) error {
	limits := w.sweep.limits
	hold := func(reason string) error {
		state.refusal = &reason
		return state.save(ctx, tx, now)
	}
	var attempts int
	var queue, verification, outcome string
	var settled time.Time
	// A command that expired or was refused before it left spends no attempt: a
	// Mac that is often away would otherwise run out without being sent one.
	err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE q.id IS NULL OR q.sent_at IS NOT NULL) OVER (),COALESCE(q.state,'lost'),d.verification_state,GREATEST(d.requested_at,d.acknowledged_at,d.verified_at,q.updated_at,q.parked_at),
 COALESCE((array_agg(CASE WHEN q.state='failed' THEN 'refused' ELSE d.verification_state END) FILTER (WHERE q.state='failed' OR d.verification_state<>'pending') OVER answers)[1],'')
 FROM mdm_enterprise_application_deliveries d
 LEFT JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 LEFT JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 WHERE d.enrolment_id=$1 AND d.patcher_generation=$2 AND d.patcher_assignment_id=$3 AND d.patcher_publication=$4 AND d.definition_delivery_id IS NULL
 WINDOW answers AS (ORDER BY d.requested_at DESC,d.id DESC ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)
 ORDER BY d.requested_at DESC,d.id DESC LIMIT 1`, state.enrolment, state.generation, consent.assignment, consent.publication).Scan(&attempts, &queue, &verification, &settled, &outcome)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	// What came of the last attempt that the Mac answered stays on show while the
	// next one waits and is on its way.
	waiting := RolloutInstallerPending
	switch outcome {
	case "refused":
		waiting = RolloutInstallerFailed
	case "not-installed":
		waiting = RolloutInstallerNotSeen
	}
	// Never send the installer over an app that is still installing.
	if state.unreadable {
		return hold(RolloutInstallerPending)
	}
	if queue == "queued" || queue == "in_flight" || verification == "acknowledged" {
		return hold(waiting)
	}
	if attempts >= limits.AssignmentAttempts && waiting != RolloutInstallerPending {
		waiting = RolloutInstallerExhausted
	}
	if state.claim == observation.PatcherAwaited {
		// The last installer ended without the app being seen. The Mac's next
		// inventory says what came of it, and only then may another be sent.
		if err := w.sweep.requestInventory(ctx, tx, scope, state.enrolment, state.generation, now); err != nil {
			return err
		}
		return hold(waiting)
	}
	if state.observed == "managed" && state.version != nil {
		if order := observation.CompareVersions(*state.version, consent.target, limits); order == 0 || order == 1 {
			return w.startTitles(ctx, tx, scope, state, consent, now)
		}
	}
	if verification == "installed" && !state.seenAt.After(settled) {
		// The delivery's own check saw it. Read the whole inventory again
		// before deciding that it has gone.
		if err := w.sweep.requestInventory(ctx, tx, scope, state.enrolment, state.generation, now); err != nil {
			return err
		}
		return state.save(ctx, tx, now)
	}
	if wait, err := packageMinimumWait(ctx, tx, consent.installerRevision, state.enrolment, now, limits); err != nil {
		return err
	} else if wait != nil {
		return hold(wait.Reason)
	}
	if attempts >= limits.AssignmentAttempts {
		return hold(RolloutInstallerExhausted)
	}
	if settled.After(now.Add(-limits.SweepInventoryRetry)) {
		return hold(waiting)
	}
	// Reads the whole package, so it comes last. Where the package was first
	// admitted from does not matter: every admission stores its bytes.
	if stored, err := w.sweep.catalogue.store.holds(ctx, consent.installer, consent.size); err != nil {
		return err
	} else if !stored {
		return hold(RolloutInstallerNotStored)
	}
	// The insert guard reads the saved custody and decision.
	state.refusal = &waiting
	if err := state.save(ctx, tx, now); err != nil {
		return err
	}
	delivery, err := w.sweep.producer.CreatePatcherInstallerTx(ctx, tx, scope, appinstall.PatcherInstaller{
		Enrolment: state.enrolment, Generation: state.generation, Assignment: consent.assignment, Publication: consent.publication})
	if err != nil {
		return err
	}
	state.installerDelivery = &delivery
	return state.save(ctx, tx, now)
}

type definitionAttempt struct {
	id      uuid.UUID
	queue   string
	settled time.Time
	refused bool // the Mac's last answer to any attempt was an error
}

func loadDefinitionAttempts(ctx context.Context, tx pgx.Tx, state rolloutState, consent rolloutConsent) (uuid.UUID, int, definitionAttempt, error) {
	var binding uuid.UUID
	var latest definitionAttempt
	err := tx.QueryRow(ctx, `SELECT id FROM third_party_patcher_definition_deliveries
 WHERE enrolment_id=$1 AND patcher_generation=$2 AND patcher_assignment_id=$3 AND patcher_publication=$4`,
		state.enrolment, state.generation, consent.assignment, consent.publication).Scan(&binding)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, 0, latest, nil
	}
	if err != nil {
		return uuid.Nil, 0, latest, err
	}
	var attempts int
	// As in install, a command that never left spends no attempt. Files that
	// another assignment sent later replaced these, and the agent reads only the
	// latest send.
	err = tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE q.id IS NULL OR q.sent_at IS NOT NULL) OVER (),d.id,
 CASE WHEN q.state='acknowledged' AND EXISTS (SELECT 1 FROM mdm_enterprise_application_deliveries later
  JOIN mdm_commands lc ON lc.command_uuid=later.command_uuid JOIN mdm_enrolment_queue lq ON lq.command_id=lc.id AND lq.enrolment_id=later.enrolment_id
  WHERE later.enrolment_id=d.enrolment_id AND later.patcher_generation=d.patcher_generation AND later.definition_delivery_id<>d.definition_delivery_id
   AND lq.sent_at>q.sent_at) THEN 'superseded' ELSE COALESCE(q.state,'lost') END,GREATEST(d.requested_at,q.updated_at,q.parked_at,result.received_at),
 COALESCE((array_agg(q.state) FILTER (WHERE q.state IN ('acknowledged','failed')) OVER answers)[1]='failed',false)
 FROM mdm_enterprise_application_deliveries d
 LEFT JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 LEFT JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 LEFT JOIN mdm_command_results result ON result.queue_id=q.id AND result.command_id=q.command_id AND result.enrolment_id=q.enrolment_id
 WHERE d.definition_delivery_id=$1
 WINDOW answers AS (ORDER BY d.requested_at DESC,d.id DESC ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)
 ORDER BY d.requested_at DESC,d.id DESC LIMIT 1`, binding).Scan(&attempts, &latest.id, &latest.queue, &latest.settled, &latest.refused)
	if errors.Is(err, pgx.ErrNoRows) {
		return binding, 0, latest, nil
	}
	return binding, attempts, latest, err
}

// release takes back what the rollout gave, without claiming more than is known.
// A queued command is refused when the Mac next collects it. A patcher that this
// server sent must be gone before its ignore-all preferences are, because without
// them it would manage every title. The Mac is free for another manager only once
// its own profile list no longer shows the preferences.
func (w *DefinitionRollout) release(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, state rolloutState, proposed bool, now time.Time) error {
	if state.custody == "none" {
		if !proposed && !state.exists {
			return nil
		}
		if state.decision == "withdrawn" && !proposed {
			return nil
		}
		state.clearDesired()
		state.decision, state.refusal, state.stopRequested, state.withdrawn = "unassigned", nil, nil, nil
		if proposed {
			held := RolloutConsentNotCurrent
			state.decision, state.refusal = "held", &held
		}
		return state.save(ctx, tx, now)
	}
	if state.stopRequested == nil {
		state.stopRequested = &now
	}
	waiting, err := w.withdraw(ctx, tx, scope, &state, now)
	if err != nil {
		return err
	}
	if waiting != "" {
		state.custody, state.decision, state.refusal = "stopping", "withdrawal-pending", &waiting
		return state.save(ctx, tx, now)
	}
	state.custody, state.decision, state.refusal, state.withdrawn = "none", "withdrawn", nil, &now
	state.installerDelivery = nil
	state.clearDesired()
	return state.save(ctx, tx, now)
}

// withdraw takes the next safe step and returns what the Mac still waits for,
// or "" when nothing that the rollout sent is left to remove.
func (w *DefinitionRollout) withdraw(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, state *rolloutState, now time.Time) (string, error) {
	if waiting, err := w.stopTitles(ctx, tx, scope, state.enrolment, state.generation, now); err != nil || waiting != "" {
		return waiting, err
	}
	var open bool
	var installerSettled *time.Time
	if err := tx.QueryRow(ctx, `SELECT COALESCE(bool_or(q.state IN ('queued','in_flight') OR d.definition_delivery_id IS NULL AND d.verification_state='acknowledged'),false),
 max(GREATEST(q.sent_at,q.updated_at,q.parked_at,d.acknowledged_at,d.verified_at)) FILTER (WHERE d.definition_delivery_id IS NULL AND q.sent_at IS NOT NULL)
 FROM mdm_enterprise_application_deliveries d JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 LEFT JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 WHERE d.enrolment_id=$1 AND d.patcher_publication IS NOT NULL AND d.patcher_generation=$2`, state.enrolment, state.generation).Scan(&open, &installerSettled); err != nil {
		return "", err
	}
	if open {
		return RolloutDeliveryOpen, nil
	}
	if installerSettled != nil {
		current, err := w.observePatcher(ctx, tx, scope, state, now)
		if err != nil {
			return "", err
		}
		if state.observed == "managed" {
			// Someone removes the patcher on the Mac, so look again sooner than
			// the ordinary inventory cadence would.
			if state.seenAt.Before(now.Add(-withdrawalInventoryAge)) {
				if err := w.sweep.requestInventory(ctx, tx, scope, state.enrolment, state.generation, now); err != nil {
					return "", err
				}
			}
			return RolloutPatcherInstalled, nil
		}
		// An installer the Mac had already fetched may finish after its command
		// settled, so only a later inventory shows that nothing came of it.
		independent := current && state.observed == "independent"
		if !independent && (!current || state.observed != "absent" || !state.seenAt.After(*state.stopRequested) || state.seenAt.Before(installerSettled.Add(w.sweep.limits.SweepInventoryRetry))) {
			if err := w.sweep.requestInventory(ctx, tx, scope, state.enrolment, state.generation, now); err != nil {
				return "", err
			}
			return RolloutInventoryRequired, nil
		}
	}
	removed, refusal, err := w.profiles.RemovePatcherProfileTx(ctx, tx, scope, state.enrolment)
	switch {
	case err != nil:
		return "", err
	case removed:
		return "", nil
	case refusal != "":
		return refusal, nil
	}
	return RolloutRestrictionsRemain, nil
}

type rolloutState struct {
	enrolment, generation       uuid.UUID
	exists                      bool
	custody, decision, observed string
	refusal, release, version   *string
	publication                 *int64
	installer, preferences      []byte
	installerDelivery           *uuid.UUID
	stopRequested, withdrawn    *time.Time
	verified                    *time.Time // when inventory first showed version
	claim                       string     // whose patcher; observation.UpdatePatcherClaimTx writes it
	seenAt                      time.Time  // this visit's inventory; not stored
	unreadable                  bool       // this visit's inventory; not stored
}

func (s *rolloutState) clearDesired() {
	s.publication, s.release, s.installer, s.preferences = nil, nil, nil, nil
}

// loadRolloutState locks the Mac's decision. Enrolling again removes managed
// profiles, so a decision from an earlier generation carries nothing forward.
func loadRolloutState(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID) (rolloutState, error) {
	out := rolloutState{enrolment: enrolment, generation: generation, custody: "none", decision: "unassigned", observed: "unknown", claim: observation.PatcherUnclaimed}
	stored := out
	err := tx.QueryRow(ctx, `SELECT authentication_generation,custody,decision_state,refusal_code,observed_installation,desired_publication,desired_catalogue_release,
 desired_installer_sha256,desired_preferences_sha256,installer_delivery_id,observed_installer_version,installation_verified_at,stop_requested_at,withdrawn_at,patcher_claim
 FROM third_party_patcher_enrolment_states WHERE enrolment_id=$1 FOR UPDATE`, enrolment).Scan(&stored.generation, &stored.custody, &stored.decision, &stored.refusal, &stored.observed,
		&stored.publication, &stored.release, &stored.installer, &stored.preferences, &stored.installerDelivery, &stored.version, &stored.verified, &stored.stopRequested, &stored.withdrawn, &stored.claim)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return rolloutState{}, err
	}
	out.exists = true
	if stored.generation != generation {
		return out, nil
	}
	stored.exists = true
	return stored, nil
}

// save writes only a changed decision, so an idle visit leaves no trace.
func (s rolloutState) save(ctx context.Context, tx pgx.Tx, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO third_party_patcher_enrolment_states AS s (enrolment_id,authentication_generation,custody,decision_state,refusal_code,observed_installation,
 desired_publication,desired_catalogue_release,desired_installer_sha256,desired_preferences_sha256,stop_requested_at,withdrawn_at,installer_delivery_id,observed_installer_version,installation_verified_at,evaluated_at,updated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$16)
 ON CONFLICT (enrolment_id) DO UPDATE SET authentication_generation=EXCLUDED.authentication_generation,custody=EXCLUDED.custody,decision_state=EXCLUDED.decision_state,
 refusal_code=EXCLUDED.refusal_code,observed_installation=EXCLUDED.observed_installation,desired_publication=EXCLUDED.desired_publication,
 desired_catalogue_release=EXCLUDED.desired_catalogue_release,desired_installer_sha256=EXCLUDED.desired_installer_sha256,desired_preferences_sha256=EXCLUDED.desired_preferences_sha256,
 stop_requested_at=EXCLUDED.stop_requested_at,withdrawn_at=EXCLUDED.withdrawn_at,evaluated_at=EXCLUDED.evaluated_at,updated_at=EXCLUDED.updated_at,
 installer_delivery_id=EXCLUDED.installer_delivery_id,observed_installer_version=EXCLUDED.observed_installer_version,installation_verified_at=EXCLUDED.installation_verified_at,
 patcher_claim=CASE WHEN s.authentication_generation=EXCLUDED.authentication_generation THEN s.patcher_claim ELSE 'none' END,
 latest_status_receipt_id=CASE WHEN s.authentication_generation=EXCLUDED.authentication_generation THEN s.latest_status_receipt_id END
 WHERE (s.authentication_generation,s.custody,s.decision_state,s.refusal_code,s.observed_installation,s.desired_publication,s.stop_requested_at,s.withdrawn_at,
  s.installer_delivery_id,s.observed_installer_version)
  IS DISTINCT FROM (EXCLUDED.authentication_generation,EXCLUDED.custody,EXCLUDED.decision_state,EXCLUDED.refusal_code,EXCLUDED.observed_installation,
  EXCLUDED.desired_publication,EXCLUDED.stop_requested_at,EXCLUDED.withdrawn_at,EXCLUDED.installer_delivery_id,EXCLUDED.observed_installer_version)`,
		s.enrolment, s.generation, s.custody, s.decision, s.refusal, s.observed, s.publication, s.release, s.installer, s.preferences, s.stopRequested, s.withdrawn, s.installerDelivery, s.version, s.verified, now)
	return err
}
