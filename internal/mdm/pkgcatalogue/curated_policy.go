package pkgcatalogue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// CuratedPolicy applies to all consumers of an item's active revision. A nil
// change ID means the item has never left its manual default.
type CuratedPolicy struct {
	Policy   string     `json:"policy"`
	TitleID  *string    `json:"curatedTitleId"`
	ChangeID *uuid.UUID `json:"policyChangeId"`
}

type curatedState struct {
	title                        string
	change, active, authorisedBy pgtype.UUID
}

func (state curatedState) policy() CuratedPolicy {
	out := CuratedPolicy{Policy: "manual"}
	if state.title != "" {
		out.Policy = "follow-latest"
		out.TitleID = &state.title
	}
	if state.change.Valid {
		id := uuid.UUID(state.change.Bytes)
		out.ChangeID = &id
	}
	return out
}

func readCuratedState(ctx context.Context, tx pgx.Tx, item uuid.UUID) (curatedState, error) {
	var state curatedState
	err := tx.QueryRow(ctx, `SELECT COALESCE(curated_title_id,''),curated_policy_change_id,active_revision_id,curated_authorised_by_user_id
 FROM mdm_package_catalogue_items WHERE id=$1 AND delivery_route <> 'definitions'`, item).Scan(&state.title, &state.change, &state.active, &state.authorisedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return curatedState{}, ErrNotFound
	}
	return state, err
}

// ReadCuratedPolicy returns the current choice, including a withdrawn choice.
func (s *Service) ReadCuratedPolicy(ctx context.Context, session auth.Session, item uuid.UUID) (CuratedPolicy, error) {
	who, err := browserActor(session)
	if err != nil {
		return CuratedPolicy{}, err
	}
	var state curatedState
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := who.requireRead(ctx, tx); err != nil {
			return err
		}
		var err error
		state, err = readCuratedState(ctx, tx, item)
		return err
	})
	if err != nil {
		return CuratedPolicy{}, err
	}
	return state.policy(), nil
}

// A policy change needs the Owner's consent. An agent credential must still
// prove an active structural Owner issuer.
func (who actor) requirePolicyOwner(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	now, err := who.requireFresh(ctx, tx)
	if err != nil {
		return now, err
	}
	if who.agent != nil {
		if err := auth.RequireAgentGrant(ctx, tx, *who.agent, who.agent.AgentGrant.Capability, true); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return time.Time{}, ErrForbidden
			}
			return time.Time{}, err
		}
		return now, nil
	}
	err = auth.RequireFreshNativeAdministrativeSession(ctx, tx, who.user, who.session, now)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return time.Time{}, ErrForbidden
	}
	return now, err
}

// SetCuratedPolicy changes only the named title's policy. Withdrawal remains
// possible if a later definition set removes the feed. Neither action imports.
func (s *Service) SetCuratedPolicy(ctx context.Context, session auth.Session, item uuid.UUID, policy, title string, expected uuid.UUID) (CuratedPolicy, error) {
	who, err := browserActor(session)
	if err != nil {
		return CuratedPolicy{}, err
	}
	if item == uuid.Nil || title == "" || (policy != "follow-latest" && policy != "manual") {
		return CuratedPolicy{}, ErrInvalid
	}
	var state curatedState
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requirePolicyOwner(ctx, tx)
		if err != nil {
			return err
		}
		target, err := loadLiveTarget(ctx, tx, item, true)
		if err != nil {
			return err
		}
		state, err = readCuratedState(ctx, tx, item)
		if err != nil {
			return err
		}
		if state.change.Bytes != expected {
			return ErrConflict
		}
		if policy == "manual" {
			if state.title != title {
				return ErrConflict
			}
			state.title = ""
		} else {
			reviewed, err := reviewedTitle(target)
			if err != nil {
				return err
			}
			if reviewed.ID != title || reviewed.ReleaseSource == nil || !state.active.Valid || state.title != "" {
				return ErrConflict
			}
			state.title = title
		}
		change := uuid.New()
		state.change = pgtype.UUID{Bytes: change, Valid: true}
		if _, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_items SET curated_title_id=NULLIF($2,''),curated_policy_change_id=$3,
 curated_authorised_by_user_id=CASE WHEN $2='' THEN NULL ELSE $4::uuid END WHERE id=$1`, item, state.title, change, who.user); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, item.String()); err != nil {
			return err
		}
		return s.append(ctx, tx, audit.MDMPackageCatalogue{
			Event: audit.MDMPackageCatalogueCuratedPolicyChanged, Item: item, At: now,
			Actor: who.user, Session: who.session, AgentCredential: who.token, AgentUse: session.AgentUseID().UUID,
			Policy: policy, CuratedTitleID: title, PolicyChange: change,
		})
	})
	if err != nil {
		return CuratedPolicy{}, err
	}
	return state.policy(), nil
}

type curatedAdmission struct {
	before curatedState
	check  releaseAttempt
}

// Ordinary staging stays routine. An import that can approve and promote needs
// recent proof both before the network request and under the item lock.
func (who actor) requireAdvancement(ctx context.Context, tx pgx.Tx, now time.Time) error {
	var err error
	if who.agent != nil {
		err = auth.RequireAgentGrant(ctx, tx, *who.agent, authz.SoftwareManage, true)
	} else {
		err = auth.RequireFleetSessionCapability(ctx, tx, who.user, who.session, now, authz.SoftwareManage, true)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

// advanceCurated runs inside admission, after verification and while the item
// is locked. A changed choice (even off then on) or promotion invalidates the
// fetch. The release check and both ordinary catalogue facts commit with it.
func (s *Service) advanceCurated(ctx context.Context, tx pgx.Tx, who actor, target itemTarget, admission curatedAdmission, revision *Revision, created bool, digest [sha256.Size]byte) error {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err := who.requireAdvancement(ctx, tx, now); err != nil {
		return err
	}
	check := admission.check
	state, err := readCuratedState(ctx, tx, check.item)
	if err != nil {
		return err
	}
	reviewed, err := reviewedTitle(target)
	if err != nil {
		return err
	}
	if state != admission.before || !state.active.Valid || !state.change.Valid || state.title != check.title ||
		reviewed.ID != check.title || reviewed.ReleaseSource == nil || reviewed.ReleaseSource.DiscoveryURL != check.source {
		return ErrConflict
	}
	previous, err := readRevision(ctx, tx, check.item, "r.id = $2", state.active)
	if err != nil {
		return err
	}
	limits, err := observation.LimitsV1()
	if err != nil {
		return err
	}
	if !previous.Active || previous.Approval == nil || previous.RetiredAt != nil || revision.RetiredAt != nil ||
		revision.TargetVersion != check.version || revision.PackageSHA256 != hex.EncodeToString(digest[:]) ||
		observation.CompareVersions(revision.TargetVersion, previous.TargetVersion, limits) != 1 {
		return ErrConflict
	}
	id := uuid.MustParse(revision.ID)
	// New admissions already linked this use to this revision. Reverified
	// existing bytes need that same single link, not one per internal step.
	if !created {
		if err := auth.RecordAgentResource(ctx, tx, revision.ID); err != nil {
			return err
		}
	}
	if revision.Approval == nil {
		if err := s.approveLocked(ctx, tx, who, now, check.item, id, digest); err != nil {
			return err
		}
	}
	if err := s.promoteLocked(ctx, tx, who, now, check.item, id, digest, state.active); err != nil {
		return err
	}
	check.checkedAt, check.revisionID = now, revision.ID
	if err := s.recordManualRelease(ctx, tx, who, check); err != nil {
		return err
	}
	fact := audit.MDMPackageCatalogue{
		Event: audit.MDMPackageCatalogueCuratedPolicyApplied, Item: check.item, At: now,
		Actor: who.user, Session: who.session, AgentCredential: who.token,
		Policy: "follow-latest", CuratedTitleID: state.title, PolicyChange: state.change.Bytes,
		Revision: id, PreviousRevision: state.active.Bytes, PackageSHA256: digest[:],
	}
	if who.agent != nil {
		fact.AgentUse = who.agent.AgentUseID().UUID
	}
	if err := s.append(ctx, tx, fact); err != nil {
		return err
	}
	*revision, err = readRevision(ctx, tx, check.item, "r.id = $2", id)
	return err
}
