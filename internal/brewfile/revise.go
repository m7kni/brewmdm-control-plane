package brewfile

import (
	"context"
	"crypto/sha256"
	"errors"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var ErrRevisionConflict = errors.New("brewfile configuration revision changed")

type ReviseInput struct {
	ID                            string
	ExpectedConfigurationRevision uint64
	CreateInput
}

// Revise saves authored configuration only. Publication and delivery remain
// untouched. Authority precedes ordered group locks, then the Brewfile lock.
func (s *Service) Revise(ctx context.Context, session auth.Session, input ReviseInput) (Set, error) {
	if s == nil || s.pool == nil || ctx == nil || !canonicalid.Valid(input.ID) || input.ExpectedConfigurationRevision == 0 || input.ExpectedConfigurationRevision >= 1<<53-1 {
		return Set{}, ErrInvalidInput
	}
	if s.appender == nil {
		return Set{}, ErrUnavailable
	}
	var result Set
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, err := authorizeDraft(ctx, tx, session, now)
		if err != nil {
			return err
		}
		if err := s.validApplyInput(ctx, tx, actor, input.CreateInput); err != nil {
			return err
		}
		locator, err := loadSet(ctx, tx, input.ID)
		if err != nil {
			return err
		}
		groups := []string{}
		if locator.TargetGroup != nil {
			groups = append(groups, locator.TargetGroup.GroupID)
		}
		if input.TargetGroup != nil && (locator.TargetGroup == nil || locator.TargetGroup.GroupID != input.TargetGroup.GroupID) {
			groups = append(groups, input.TargetGroup.GroupID)
		}
		sort.Strings(groups)
		for _, group := range groups {
			var id string
			err := tx.QueryRow(ctx, `SELECT id::text FROM device_groups WHERE id=$1 FOR UPDATE`, group).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrInvalidInput
			}
			if err != nil {
				return ErrUnavailable
			}
		}
		var id string
		err = tx.QueryRow(ctx, `SELECT id::text FROM brewfiles WHERE id=$1 FOR UPDATE`, input.ID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		if err := codeownership.RequireBrowserMutableTx(ctx, tx, "brewfile", uuid.MustParse(id)); err != nil {
			return err
		}
		current, err := loadSet(ctx, tx, id)
		if err != nil {
			return err
		}
		if !sameActivationTarget(locator, current) || current.ConfigurationRevision != input.ExpectedConfigurationRevision {
			return ErrRevisionConflict
		}
		// Locks and ownership waits must not extend the session proof's lifetime.
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := authorizeDraft(ctx, tx, session, now); err != nil {
			return err
		}
		result, err = s.UpdateTx(ctx, tx, actor, uuid.MustParse(id), input.CreateInput)
		if err != nil {
			return err
		}
		if result.ConfigurationRevision != current.ConfigurationRevision {
			var entry audit.Entry
			digest := sha256.Sum256([]byte(result.Source))
			if session.AgentGrant != nil {
				entry, err = audit.NewAgentBrewfileSourceRevised(actor, session.AgentGrant.TokenID, uuid.MustParse(id), current.ConfigurationRevision, result.ConfigurationRevision, digest)
			} else {
				entry, err = audit.NewBrewfileSourceRevised(actor.String(), session.ID, id, current.ConfigurationRevision, result.ConfigurationRevision, digest)
			}
			if err != nil || s.appender.Append(ctx, tx, entry) != nil {
				return ErrUnavailable
			}
		}
		result.CurrentPolicyRevision, err = currentPolicyRevisionTx(ctx, tx, result)
		if err != nil {
			return err
		}
		result.Ownership, err = setOwnership(ctx, tx, result)
		if err != nil {
			return err
		}
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		_, err = authorizeDraft(ctx, tx, session, now)
		return err
	})
	if err != nil {
		return Set{}, err
	}
	return result, nil
}
