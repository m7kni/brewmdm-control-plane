package aderead

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// BetaChoiceRequest is one Owner's device beta choice. The minimum fields are
// optional and apply only to a Mac require choice.
type BetaChoiceRequest struct {
	Serial, OS, Mode, Programme           string
	MinimumOSVersion, MinimumBuildVersion string
}

// SetBetaChoice requires the same live Owner authority as manual ADE sync.
// No client-supplied field other than the checked mode enters the audit; the
// audited choice ID names the immutable row that holds any minimum.
func (s *Service) SetBetaChoice(ctx context.Context, session auth.Session, input BetaChoiceRequest) error {
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := adesync.RequireManualSyncOwner(ctx, tx, session); err != nil {
			return err
		}
		actor, sid, err := auth.OperationIdentity(session)
		if err != nil {
			return auth.ErrOwnerSessionUnavailable
		}
		choice, err := declarative.SetBetaChoiceTx(ctx, tx, declarative.BetaChoice{Serial: input.Serial, OS: input.OS, Mode: betaprogramme.PolicyMode(input.Mode), Programme: input.Programme, MinimumOSVersion: input.MinimumOSVersion, MinimumBuildVersion: input.MinimumBuildVersion})
		if err != nil {
			return err
		}
		var credential, use uuid.UUID
		if grant := session.AgentGrant; grant != nil {
			credential, use = grant.TokenID, grant.UseID
			ctx = audit.WithAgentUse(ctx, use)
		}
		entry, err := audit.NewBetaChoiceSet(actor, sid, credential, use, choice, input.Mode)
		if err != nil {
			return err
		}
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, auth.ErrOwnerSessionForbidden):
		return auth.ErrOwnerSessionForbidden
	case errors.Is(err, auth.ErrOwnerSessionUnavailable):
		return auth.ErrOwnerSessionUnavailable
	case errors.Is(err, betaprogramme.ErrPolicyIneligible), errors.Is(err, betaprogramme.ErrProgrammeUnavailable), errors.Is(err, betaprogramme.ErrNotCurrent):
		return betaprogramme.ErrPolicyIneligible
	default:
		return ErrUnavailable
	}
}
