package update

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

type verifiedManifest struct {
	ring     Ring
	value    endpointupdate.ManifestV1
	raw      SignedManifest
	digest   []byte
	manifest uuid.UUID
}

func (service *Service) CreateRelease(ctx context.Context, session auth.Session, variant Variant, manifests RingManifests) (Release, error) {
	if service == nil || service.pool == nil || service.appender == nil || service.verify == nil || ctx == nil {
		return Release{}, ErrUnavailable
	}
	if !variant.Valid() {
		return Release{}, ErrInvalidInput
	}
	verified, version, err := service.verifyManifests(variant, manifests)
	if err != nil {
		return Release{}, err
	}
	releaseID, err := uuid.NewRandom()
	if err != nil {
		return Release{}, ErrUnavailable
	}
	result := Release{ID: releaseID.String(), Version: version, Variant: variant, Rollout: NewRollout()}
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := databaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, err := authorizeFresh(ctx, tx, session, now, authz.EndpointUpdateManage)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('brewmdm.endpoint-update.release-create'))`); err != nil {
			return ErrUnavailable
		}
		var retained uint64
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM endpoint_update_releases`).Scan(&retained); err != nil {
			return ErrUnavailable
		}
		if retained >= endpointupdate.EndpointUpdateRolloutV1MaximumReleasesRetained {
			return store.ExpectedRollback(ErrConflict)
		}
		var unfinished bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1
			FROM endpoint_update_rollout_rings AS rollout
			JOIN endpoint_update_releases AS release ON release.id = rollout.release_id
			WHERE release.endpoint_update_variant = $1 AND rollout.state IN ('pending', 'active')
		)`, variant).Scan(&unfinished); err != nil {
			return ErrUnavailable
		}
		if unfinished {
			return store.ExpectedRollback(ErrConflict)
		}
		nowUnix := now.Unix()
		if nowUnix < 0 {
			return ErrUnavailable
		}
		nowSeconds := uint64(nowUnix) // #nosec G115 -- the negative range is rejected above.
		for _, item := range verified {
			if item.value.IssuedAt > nowSeconds || item.value.ExpiresAt <= nowSeconds {
				return store.ExpectedRollback(ErrInvalidInput)
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_update_releases (id, release_version, endpoint_update_variant, created_by_user_id, created_at) VALUES ($1, $2, $3, $4, $5)`, releaseID, version, variant, actor, now); err != nil {
			return ErrConflict
		}
		for _, item := range verified {
			if _, err := tx.Exec(ctx, `INSERT INTO endpoint_update_release_manifests (release_id, ring, endpoint_update_variant, manifest_id, manifest_digest, signed_manifest, verified_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`, releaseID, item.ring, variant, item.manifest, item.digest, []byte(item.raw), now); err != nil {
				return ErrConflict
			}
		}
		states := []struct {
			ring  Ring
			state State
		}{{RingCanary, result.Rollout.Rings.Canary}, {RingEarly, result.Rollout.Rings.Early}, {RingBroad, result.Rollout.Rings.Broad}}
		for _, item := range states {
			if _, err := tx.Exec(ctx, `INSERT INTO endpoint_update_rollout_rings (release_id, ring, state, updated_at) VALUES ($1, $2, $3, $4)`, releaseID, item.ring, item.state, now); err != nil {
				return ErrUnavailable
			}
		}
		if auth.RecordAgentResource(ctx, tx, releaseID.String()) != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Release{}, mapStoreError(err)
	}
	return result, nil
}

func (service *Service) verifyManifests(variant Variant, manifests RingManifests) ([]verifiedManifest, string, error) {
	if !variant.Valid() {
		return nil, "", ErrInvalidInput
	}
	inputs := []struct {
		ring Ring
		raw  SignedManifest
	}{{RingCanary, manifests.Canary}, {RingEarly, manifests.Early}, {RingBroad, manifests.Broad}}
	result := make([]verifiedManifest, 0, len(inputs))
	version := ""
	seen := map[uuid.UUID]struct{}{}
	for _, input := range inputs {
		value, err := endpointupdate.DecodeManifestV1(input.raw)
		if err != nil || value.RolloutRing != input.ring || !projectReleaseRootMatchesVariant(value.ProjectTrustRootID, variant) {
			return nil, "", ErrInvalidInput
		}
		ok, err := service.verify(value)
		if err != nil || !ok {
			return nil, "", ErrInvalidInput
		}
		if version == "" {
			version = value.ReleaseVersion
		} else if version != value.ReleaseVersion {
			return nil, "", ErrInvalidInput
		}
		manifestID, ok := canonicalid.Parse(value.ManifestID)
		if !ok {
			return nil, "", ErrInvalidInput
		}
		if _, duplicate := seen[manifestID]; duplicate {
			return nil, "", ErrInvalidInput
		}
		seen[manifestID] = struct{}{}
		digest, err := manifestDigestBytes(value)
		if err != nil {
			return nil, "", err
		}
		result = append(result, verifiedManifest{ring: input.ring, value: value, raw: append(SignedManifest(nil), input.raw...), digest: digest, manifest: manifestID})
	}
	return result, version, nil
}

func projectReleaseRootMatchesVariant(rootID string, variant Variant) bool {
	actual, ok := projectReleaseRootVariant(rootID)
	return ok && variant.Valid() && actual == variant
}

func projectReleaseRootVariant(rootID string) (updatevariant.Variant, bool) {
	if rootID == "" {
		return "", false
	}
	var result updatevariant.Variant
	matches := 0
	for _, root := range endpointupdate.ProjectReleaseTrustRootsV1() {
		if root.ID != rootID {
			continue
		}
		variant, ok := updatevariant.FromRootEligibility(root.Eligibility)
		if !ok {
			return "", false
		}
		result = variant
		matches++
	}
	return result, matches == 1
}

func rollbackRootVariant(rootID string) (updatevariant.Variant, bool) {
	if rootID == "" {
		return "", false
	}
	var result updatevariant.Variant
	matches := 0
	for _, root := range endpointupdate.RollbackTrustRootsV1() {
		if root.ID != rootID {
			continue
		}
		variant, ok := updatevariant.FromRootEligibility(root.Eligibility)
		if !ok {
			return "", false
		}
		result = variant
		matches++
	}
	return result, matches == 1
}

func (service *Service) Promote(ctx context.Context, session auth.Session, releaseID string) (Release, error) {
	return service.ownerTransition(ctx, session, releaseID, endpointupdate.RolloutPromotionReasonV1ManualPromotion, Promote)
}

func (service *Service) Halt(ctx context.Context, session auth.Session, releaseID string) (Release, error) {
	return service.ownerTransition(ctx, session, releaseID, endpointupdate.RolloutPromotionReasonV1ManualHalt, Halt)
}

func (service *Service) ownerTransition(ctx context.Context, session auth.Session, releaseID string, reason endpointupdate.RolloutPromotionReasonV1, transition func(Rollout) (Rollout, error)) (Release, error) {
	id, ok := canonicalid.Parse(releaseID)
	if service == nil || service.pool == nil || ctx == nil || !ok {
		return Release{}, ErrInvalidInput
	}
	var result Release
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := databaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, err := authorizeFresh(ctx, tx, session, now, authz.EndpointUpdateManage)
		if err != nil {
			return err
		}
		current, err := pgRollout(ctx, tx, id, true)
		if err != nil {
			return err
		}
		next, err := transition(current.Rollout)
		if errors.Is(err, ErrInvalidRollout) {
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		if err := persistTransition(ctx, tx, id, current.Rollout, next, reason, &actor, now); err != nil {
			return err
		}
		if auth.RecordAgentResource(ctx, tx, id.String()) != nil {
			return ErrUnavailable
		}
		current.Rollout = next
		result = current
		return nil
	})
	if err != nil {
		return Release{}, mapStoreError(err)
	}
	return result, nil
}

func (service *Service) EvaluateAutomaticHalt(ctx context.Context, releaseID string) (bool, error) {
	id, ok := canonicalid.Parse(releaseID)
	if service == nil || service.pool == nil || ctx == nil || !ok {
		return false, ErrInvalidInput
	}
	halted := false
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		now, err := databaseNow(ctx, tx)
		if err != nil {
			return err
		}
		var haltErr error
		halted, haltErr = service.evaluateAutomaticHalt(ctx, tx, id, now)
		return haltErr
	})
	if err != nil {
		return false, mapStoreError(err)
	}
	return halted, nil
}

// ReportTerminalOutcome records an enrolled device's final update result for
// its current assignment. A conflicting terminal replay is rejected; an
// identical replay is a no-op. The outcome write and automatic-halt decision
// share one serializable transaction so an observed failure cannot escape the
// rollout safety check.
func (service *Service) ReportTerminalOutcome(ctx context.Context, digest endpoint.SessionTokenDigest, report TerminalOutcomeReport) error {
	manifestID, manifestOK := canonicalid.Parse(report.ManifestID)
	failureOK := report.Failure != nil && endpointupdate.ValidFailureStageV1(report.Failure.Stage) && endpointupdate.ValidFailureCauseV1(report.Failure.Cause)
	if service == nil || service.pool == nil || ctx == nil || !validDigest(digest) || !manifestOK || (report.Outcome != TerminalOutcomeApplied && report.Outcome != TerminalOutcomeFailed) || (report.Outcome == TerminalOutcomeApplied && report.Failure != nil) || (report.Outcome == TerminalOutcomeFailed && !failureOK) {
		return ErrInvalidInput
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		authority, err := resolveUpdateAuthority(ctx, tx, digest)
		if err != nil {
			return err
		}
		deviceID, endpointVariant := authority.deviceID, authority.variant
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, deviceID.String()); err != nil {
			return ErrUnavailable
		}
		var assignedRelease, assignedManifest uuid.UUID
		var state, assignmentVariant string
		var storedFailureStage, storedFailureCause *string
		err = tx.QueryRow(ctx, `SELECT release_id, manifest_id, endpoint_update_variant, state, failure_stage, failure_cause
			FROM endpoint_update_assignments
			WHERE device_id = $1
			ORDER BY updated_at DESC, release_id DESC
			LIMIT 1
			FOR UPDATE`, deviceID).Scan(&assignedRelease, &assignedManifest, &assignmentVariant, &state, &storedFailureStage, &storedFailureCause)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		if assignedManifest != manifestID || assignmentVariant != endpointVariant {
			return ErrConflict
		}
		if state == string(report.Outcome) {
			if report.Outcome == TerminalOutcomeApplied || (storedFailureStage != nil && storedFailureCause != nil && *storedFailureStage == string(report.Failure.Stage) && *storedFailureCause == string(report.Failure.Cause)) {
				return nil
			}
			return ErrConflict
		}
		if state != "assigned" && state != "staged" {
			return ErrConflict
		}
		now, err := databaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if tag, err := tx.Exec(ctx, `UPDATE endpoint_update_assignments
			SET state = $4, failure_stage = $5, failure_cause = $6, updated_at = $7
			WHERE release_id = $1 AND device_id = $2 AND manifest_id = $3 AND state IN ('assigned', 'staged')`, assignedRelease, deviceID, manifestID, report.Outcome, nullableFailureStage(report.Failure), nullableFailureCause(report.Failure), now); err != nil || tag.RowsAffected() != 1 {
			return ErrConflict
		}
		_, err = service.evaluateAutomaticHalt(ctx, tx, assignedRelease, now)
		return err
	})
	if err != nil {
		return mapStoreError(err)
	}
	return nil
}

func nullableFailureStage(failure *endpointupdate.FailureV1) *string {
	if failure == nil {
		return nil
	}
	value := string(failure.Stage)
	return &value
}

func nullableFailureCause(failure *endpointupdate.FailureV1) *string {
	if failure == nil {
		return nil
	}
	value := string(failure.Cause)
	return &value
}

// ReportRefusal overwrites the current assignment's pre-terminal refusal
// state. It deliberately leaves assignment state and automatic-halt accounting
// unchanged: an admission refusal is neither an apply nor a terminal failure.
func (service *Service) ReportRefusal(ctx context.Context, digest endpoint.SessionTokenDigest, report RefusalReport) error {
	manifestID, manifestOK := canonicalid.Parse(report.ManifestID)
	if service == nil || service.pool == nil || ctx == nil || !validDigest(digest) || !manifestOK || !endpointupdate.ValidFailureStageV1(report.Stage) || !endpointupdate.ValidFailureCauseV1(report.Cause) {
		return ErrInvalidInput
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		authority, err := resolveUpdateAuthority(ctx, tx, digest)
		if err != nil {
			return err
		}
		deviceID, endpointVariant := authority.deviceID, authority.variant
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, deviceID.String()); err != nil {
			return ErrUnavailable
		}
		var releaseID, assignedManifest uuid.UUID
		var assignmentVariant, state string
		err = tx.QueryRow(ctx, `SELECT release_id, manifest_id, endpoint_update_variant, state
			FROM endpoint_update_assignments WHERE device_id = $1
			ORDER BY updated_at DESC, release_id DESC LIMIT 1 FOR UPDATE`, deviceID).Scan(&releaseID, &assignedManifest, &assignmentVariant, &state)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		if assignedManifest != manifestID || assignmentVariant != endpointVariant || (state != "assigned" && state != "staged") {
			return ErrConflict
		}
		now, err := databaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if tag, err := tx.Exec(ctx, `UPDATE endpoint_update_assignments
			SET last_refusal_stage = $4, last_refusal_cause = $5, refusal_count = refusal_count + 1,
				first_refused_at = COALESCE(first_refused_at, $6), last_refused_at = $6, updated_at = $6
			WHERE release_id = $1 AND device_id = $2 AND manifest_id = $3 AND state IN ('assigned', 'staged')`, releaseID, deviceID, manifestID, report.Stage, report.Cause, now); err != nil || tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return mapStoreError(err)
	}
	return nil
}

// ReportStaged records that the authenticated device durably staged its
// current exact manifest. An identical replay is a no-op; a stale manifest or
// any non-assigned state is rejected.
func (service *Service) ReportStaged(ctx context.Context, digest endpoint.SessionTokenDigest, report StageReport) error {
	manifestID, manifestOK := canonicalid.Parse(report.ManifestID)
	if service == nil || service.pool == nil || ctx == nil || !validDigest(digest) || !manifestOK {
		return ErrInvalidInput
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		authority, err := resolveUpdateAuthority(ctx, tx, digest)
		if err != nil {
			return err
		}
		deviceID, endpointVariant := authority.deviceID, authority.variant
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, deviceID.String()); err != nil {
			return ErrUnavailable
		}
		var releaseID, assignedManifest uuid.UUID
		var assignmentVariant, state string
		err = tx.QueryRow(ctx, `SELECT release_id, manifest_id, endpoint_update_variant, state
			FROM endpoint_update_assignments
			WHERE device_id = $1
			ORDER BY updated_at DESC, release_id DESC
			LIMIT 1
			FOR UPDATE`, deviceID).Scan(&releaseID, &assignedManifest, &assignmentVariant, &state)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		if assignedManifest != manifestID || assignmentVariant != endpointVariant {
			return ErrConflict
		}
		if state == "staged" {
			return nil
		}
		if state != "assigned" {
			return ErrConflict
		}
		now, err := databaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if tag, err := tx.Exec(ctx, `UPDATE endpoint_update_assignments SET state = 'staged', updated_at = $4 WHERE release_id = $1 AND device_id = $2 AND manifest_id = $3 AND state = 'assigned'`, releaseID, deviceID, manifestID, now); err != nil || tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return mapStoreError(err)
	}
	return nil
}

func (service *Service) evaluateAutomaticHalt(ctx context.Context, tx pgx.Tx, releaseID uuid.UUID, now time.Time) (bool, error) {
	current, err := pgRollout(ctx, tx, releaseID, true)
	if err != nil {
		return false, err
	}
	activeRing, ok := activeRing(current.Rollout)
	if !ok {
		return false, nil
	}
	var applied, failed uint64
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state = 'applied'), count(*) FILTER (WHERE state = 'failed') FROM endpoint_update_assignments WHERE release_id = $1 AND ring = $2`, releaseID, activeRing).Scan(&applied, &failed); err != nil {
		return false, ErrUnavailable
	}
	if !AutomaticHaltRequired(applied, failed, service.limits) {
		return false, nil
	}
	next, err := Halt(current.Rollout)
	if err != nil {
		return false, ErrConflict
	}
	if err := persistTransition(ctx, tx, releaseID, current.Rollout, next, endpointupdate.RolloutPromotionReasonV1AutomaticFailureThreshold, nil, now); err != nil {
		return false, err
	}
	return true, nil
}

func persistTransition(ctx context.Context, tx pgx.Tx, releaseID uuid.UUID, before, after Rollout, reason endpointupdate.RolloutPromotionReasonV1, actor *uuid.UUID, now time.Time) error {
	changes := []struct {
		ring Ring
		from State
		to   State
	}{{RingCanary, before.Rings.Canary, after.Rings.Canary}, {RingEarly, before.Rings.Early, after.Rings.Early}, {RingBroad, before.Rings.Broad, after.Rings.Broad}}
	changed := changes[:0]
	for _, item := range changes {
		if item.from != item.to {
			changed = append(changed, item)
		}
	}
	var historyCount uint64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM endpoint_update_promotion_history WHERE release_id = $1`, releaseID).Scan(&historyCount); err != nil || historyCount > math.MaxUint64-uint64(len(changed)) || historyCount+uint64(len(changed)) > endpointupdate.EndpointUpdateRolloutV1PromotionHistoryEntriesMaximum {
		return ErrConflict
	}
	for _, item := range changed {
		if tag, err := tx.Exec(ctx, `UPDATE endpoint_update_rollout_rings SET state = $3, updated_at = $4 WHERE release_id = $1 AND ring = $2 AND state = $5`, releaseID, item.ring, item.to, now, item.from); err != nil || tag.RowsAffected() != 1 {
			return ErrConflict
		}
		historyID, err := uuid.NewRandom()
		if err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_update_promotion_history (id, release_id, ring, from_state, to_state, reason, actor_user_id, occurred_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, historyID, releaseID, item.ring, item.from, item.to, reason, actor, now); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

func activeRing(rollout Rollout) (Ring, bool) {
	for _, item := range []struct {
		ring  Ring
		state State
	}{{RingCanary, rollout.Rings.Canary}, {RingEarly, rollout.Rings.Early}, {RingBroad, rollout.Rings.Broad}} {
		if item.state == StateActive {
			return item.ring, true
		}
	}
	return "", false
}
