package policy

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

const SigningKeyDevicePageSize = 50

type SigningKeyDevice struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	HeldBy   string `json:"heldBy"`
}

type SigningKeyDevicePage struct {
	Epoch      int64              `json:"epoch"`
	Items      []SigningKeyDevice `json:"items"`
	NextCursor *string            `json:"nextCursor"`
}

// SigningKeyDevices names the devices counted by the retirement gate. This
// fleet-wide read needs the same capability as retiring the key.
func (service *Service) SigningKeyDevices(ctx context.Context, actor auth.Session, epoch int64, cursor string) (SigningKeyDevicePage, error) {
	var page SigningKeyDevicePage
	if service == nil || service.pool == nil || ctx == nil {
		return page, ErrPolicyUnavailable
	}
	params := policydb.ListPolicySigningKeyDevicesParams{Epoch: epoch, PageSize: SigningKeyDevicePageSize + 1}
	if cursor != "" {
		id, err := canonicalid.Read(cursor)
		if err != nil {
			return page, ErrPolicyNotFound
		}
		params.AfterID = pgtype.UUID{Bytes: id, Valid: true}
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, actor, now, authz.PolicyRead); err != nil {
			return err
		}
		principal, err := auth.ObserveActorPrincipal(ctx, tx, actor, now)
		if err != nil {
			return err
		}
		decision, err := auth.Decide(ctx, tx, auth.Actor{
			Principal: principal,
			TokenUse:  actor.AgentUseID(),
		}, auth.CapabilityOperation("policy.signing-key.devices", authz.PolicyRead, authz.PolicyActivate))
		if err != nil {
			return err
		}
		if decision.Result != auth.Permit {
			return auth.ErrSessionUnavailable
		}
		q := policydb.New(tx)
		retiring, err := q.IsRetiringPolicyKey(ctx, epoch)
		if err != nil {
			return err
		}
		if !retiring {
			return ErrPolicyNotFound
		}
		rows, err := q.ListPolicySigningKeyDevices(ctx, params)
		if err != nil {
			return err
		}
		page.Epoch = epoch
		page.Items = make([]SigningKeyDevice, 0, len(rows))
		for i, row := range rows {
			if i == SigningKeyDevicePageSize {
				page.NextCursor = &page.Items[i-1].ID
				break
			}
			heldBy := "agent"
			if row.RunnerHold {
				heldBy = "script-runner"
				if row.AgentHold {
					heldBy = "both"
				}
			}
			page.Items = append(page.Items, SigningKeyDevice{ID: uuid.UUID(row.ID.Bytes).String(), Name: row.Name, Platform: row.Platform, HeldBy: heldBy})
		}
		return ctx.Err()
	})
	switch {
	case errors.Is(err, auth.ErrSessionUnavailable):
		return SigningKeyDevicePage{}, ErrActivationForbidden
	case errors.Is(err, ErrPolicyNotFound):
		return SigningKeyDevicePage{}, ErrPolicyNotFound
	case err != nil:
		return SigningKeyDevicePage{}, ErrPolicyUnavailable
	}
	return page, nil
}
