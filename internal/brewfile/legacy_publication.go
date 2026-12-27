package brewfile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var ErrLegacyReviewConflict = errors.New("brewfile legacy source review changed")

type LegacyPublicationReview struct {
	ID                           string `json:"id"`
	Name                         string `json:"name"`
	Source                       string `json:"source"`
	SourceDigest                 string `json:"sourceDigest"`
	Authoritative                bool   `json:"authoritative"`
	ConfigurationRevision        uint64 `json:"configurationRevision"`
	ObservedLegacyPolicyRevision uint64 `json:"observedLegacyPolicyRevision"`
	FleetSelectorWitness         string `json:"fleetSelectorWitness"`
}
type AdoptLegacyPublicationInput struct {
	ID                            string
	ExpectedConfigurationRevision uint64
	ObservedLegacyPolicyRevision  uint64
	SourceDigest                  string
	Reviewed                      bool
}
type LegacyPublicationAdoption struct {
	LegacyPublicationReview
	ReviewedByUserID  string    `json:"reviewedByUserId"`
	ReviewedSessionID string    `json:"reviewedSessionId"`
	ReviewedAt        time.Time `json:"reviewedAt"`
}

// ReviewLegacyPublication exposes exact current source, not historical source.
// Unsupported/unknown old selectors remain unqualified, even after human review.
func (s *Service) ReviewLegacyPublication(ctx context.Context, session auth.Session, id string) (LegacyPublicationReview, error) {
	if s == nil || s.pool == nil || ctx == nil || !canonicalid.Valid(id) {
		return LegacyPublicationReview{}, ErrInvalidInput
	}
	var result LegacyPublicationReview
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeOwnershipReadTx(ctx, tx, session); err != nil {
			return err
		}
		var err error
		result, err = legacyPublicationReviewTx(ctx, tx, id)
		return err
	})
	if err != nil {
		return LegacyPublicationReview{}, err
	}
	return result, nil
}

// AdoptLegacyPublication records prospective authority only. It never changes a
// draft, signs policy, fills historical contribution custody or replaces NULLs.
func (s *Service) AdoptLegacyPublication(ctx context.Context, session auth.Session, input AdoptLegacyPublicationInput) (LegacyPublicationAdoption, error) {
	if s == nil || s.pool == nil || ctx == nil || !canonicalid.Valid(input.ID) || !input.Reviewed || input.ExpectedConfigurationRevision == 0 || input.ExpectedConfigurationRevision > 1<<53-1 || input.ObservedLegacyPolicyRevision == 0 || input.ObservedLegacyPolicyRevision > 1<<53-1 {
		return LegacyPublicationAdoption{}, ErrInvalidInput
	}
	digest, err := hex.DecodeString(input.SourceDigest)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != input.SourceDigest {
		return LegacyPublicationAdoption{}, ErrInvalidInput
	}
	var result LegacyPublicationAdoption
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, err := authorizeDraft(ctx, tx, session, now)
		if err != nil {
			return err
		}
		// Only fleet targets are admitted, so no target/group lock is needed. The
		// locked re-read below rejects a concurrent move rather than following it.
		var id string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM brewfiles WHERE id=$1 FOR UPDATE`, input.ID).Scan(&id); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if err := codeownership.RequireBrowserMutableTx(ctx, tx, "brewfile", uuid.MustParse(id)); err != nil {
			return err
		}
		// Serialize accepted authority against both fleet and scoped compilers. All
		// those callers take Brewfile locks before policy_state, in this same order.
		if _, err := policy.LockStateForUpdate(ctx, tx); err != nil {
			return ErrUnavailable
		}
		review, err := legacyPublicationReviewTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if review.ConfigurationRevision != input.ExpectedConfigurationRevision || review.ObservedLegacyPolicyRevision != input.ObservedLegacyPolicyRevision || review.SourceDigest != input.SourceDigest {
			return ErrLegacyReviewConflict
		}
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err = authorizeDraft(ctx, tx, session, now); err != nil {
			return err
		}
		// A browser review records its session; an agent grant's review records
		// the exact credential use instead, and the use is linked to the Brewfile.
		var command pgconn.CommandTag
		if session.AgentGrant != nil {
			command, err = tx.Exec(ctx, `INSERT INTO brewfile_legacy_publication_adoptions
   (brewfile_id,configuration_revision,name,source,source_digest,authoritative,observed_legacy_policy_revision,fleet_selector_witness,reviewed_by_user_id,agent_use_id,reviewed_at)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT(brewfile_id) DO NOTHING`, id, review.ConfigurationRevision, review.Name, []byte(review.Source), digest, review.Authoritative, review.ObservedLegacyPolicyRevision, review.FleetSelectorWitness, actor, session.AgentGrant.UseID, now)
		} else {
			command, err = tx.Exec(ctx, `INSERT INTO brewfile_legacy_publication_adoptions
   (brewfile_id,configuration_revision,name,source,source_digest,authoritative,observed_legacy_policy_revision,fleet_selector_witness,reviewed_by_user_id,reviewed_session_id,reviewed_at)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT(brewfile_id) DO NOTHING`, id, review.ConfigurationRevision, review.Name, []byte(review.Source), digest, review.Authoritative, review.ObservedLegacyPolicyRevision, review.FleetSelectorWitness, actor, session.ID, now)
		}
		if err != nil {
			return ErrUnavailable
		}
		if command.RowsAffected() != 1 {
			return ErrLegacyReviewConflict
		}
		if auth.RecordAgentResource(ctx, tx, id) != nil {
			return ErrUnavailable
		}
		result = LegacyPublicationAdoption{LegacyPublicationReview: review, ReviewedByUserID: actor.String(), ReviewedSessionID: session.ID, ReviewedAt: now}
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		_, err = authorizeDraft(ctx, tx, session, now)
		return err
	})
	if err != nil {
		return LegacyPublicationAdoption{}, err
	}
	return result, nil
}

func legacyPublicationReviewTx(ctx context.Context, tx pgx.Tx, id string) (LegacyPublicationReview, error) {
	set, err := loadSet(ctx, tx, id)
	if err != nil {
		return LegacyPublicationReview{}, err
	}
	if set.TargetGroup != nil || set.TargetDeviceID != nil || set.CompiledPolicyRevision == nil {
		return LegacyPublicationReview{}, ErrUnqualifiedContribution
	}
	var configuration uint64
	var adopted bool
	if err := tx.QueryRow(ctx, `SELECT configuration_revision,EXISTS(SELECT 1 FROM brewfile_legacy_publication_adoptions WHERE brewfile_id=$1) FROM brewfiles WHERE id=$1`, id).Scan(&configuration, &adopted); err != nil {
		return LegacyPublicationReview{}, ErrUnavailable
	}
	if adopted {
		return LegacyPublicationReview{}, ErrLegacyReviewConflict
	}
	var witness string
	// A stored contribution can attest a fleet selector despite its NULL mode.
	// A missing contribution needs a positive CURRENT fleet-pointer witness. A
	// baseline's mere existence or the absence of scoped rows is not sufficient.
	err = tx.QueryRow(ctx, `SELECT CASE
  WHEN c.brewfile_id IS NOT NULL AND c.authoritative IS NULL AND c.policy_revision=b.compiled_policy_revision AND c.target_group_id IS NULL AND c.target_device_id IS NULL THEN 'stored-contribution'
  WHEN c.brewfile_id IS NULL AND b.compiled_policy_revision=p.current_baseline_revision THEN 'current-fleet-head'
  ELSE '' END
  FROM brewfiles b CROSS JOIN policy_state p LEFT JOIN brewfile_policy_contributions c ON c.brewfile_id=b.id
  WHERE b.id=$1 AND p.singleton=true`, id).Scan(&witness)
	if err != nil {
		return LegacyPublicationReview{}, ErrUnavailable
	}
	if witness == "" {
		return LegacyPublicationReview{}, ErrUnqualifiedContribution
	}
	if configuration == 0 || configuration > 1<<53-1 || *set.CompiledPolicyRevision > 1<<53-1 {
		return LegacyPublicationReview{}, ErrUnavailable
	}
	digest := sha256.Sum256([]byte(set.Source))
	return LegacyPublicationReview{ID: id, Name: set.Name, Source: set.Source, SourceDigest: hex.EncodeToString(digest[:]), Authoritative: set.Authoritative, ConfigurationRevision: configuration, ObservedLegacyPolicyRevision: *set.CompiledPolicyRevision, FleetSelectorWitness: witness}, nil
}
