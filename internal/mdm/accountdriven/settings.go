package accountdriven

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// SettingsOffer reads all three model families in one snapshot. A redirect
// without a model family must never combine offers from different revisions.
func SettingsOffer(pool *pgxpool.Pool) OfferSource {
	return func(ctx context.Context) (Offer, error) {
		return SettingsOfferTx(ctx, pool, nil)
	}
}

// SettingsOfferTx rechecks the offer in the profile reservation transaction.
// Discovery and challenge reads pass nil to read through the pool.
func SettingsOfferTx(ctx context.Context, pool *pgxpool.Pool, tx pgx.Tx) (Offer, error) {
	values, err := runtimesettings.NewStore(pool, runtimesettings.Shipped).AccountDrivenModes(ctx, tx)
	if err != nil {
		return Offer{}, err
	}
	mode := func(value string) Mode {
		if value == "off" {
			return ""
		}
		return Mode(value)
	}
	return Offer{Mac: mode(values.Mac), IPhone: mode(values.IPhone), IPad: mode(values.IPad)}, nil
}
