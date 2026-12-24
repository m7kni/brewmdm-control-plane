package ade

import (
	"context"
	"time"
)

// NewOnboardingAccountVerifier uses a fresh real ADE client for each validation
// or activation. bindGuard is root's composition-only setter for the accepted
// ClientConfig.BeforeExchange seam. A nil setter fails closed; there is no
// unguarded production fallback. Root must bind exactly the supplied guard to
// BeforeExchange, not invoke it once at phase entry or replace it with a cache.
func NewOnboardingAccountVerifier(config ClientConfig, bindGuard func(ClientConfig, func(context.Context) error) ClientConfig) CandidateAccountVerifier {
	if bindGuard == nil {
		return nil
	}
	return func(ctx context.Context, raw []byte, coordinates CredentialCoordinates, guard func(context.Context) error) (AccountIdentity, error) {
		if guard == nil {
			return AccountIdentity{}, ErrOnboardingForbidden
		}
		configured := bindGuard(config, guard)
		if configured.Now == nil {
			configured.Now = time.Now
		}
		client, err := NewClient(configured, importTokenSource{raw, configured.Now})
		if err != nil {
			return AccountIdentity{}, ErrOnboardingProviderUnavailable
		}
		defer client.ClearCredential()
		if err = client.BindCredential(ctx, coordinates); err != nil {
			return AccountIdentity{}, err
		}
		account, err := client.Account(ctx)
		return account, err
	}
}
