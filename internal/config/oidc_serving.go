package config

import (
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// RefuseRetiredHumanAuthentication rejects obsolete process inputs by name,
// even when an old deployment supplies an empty value. It is deliberately not
// the warning-only retirement path for ordinary feature settings.
func RefuseRetiredHumanAuthentication(lookup LookupEnv) error {
	if lookup == nil {
		return invalid("lookup", obs.CauseConfigRequired, errors.New("configuration lookup is required"))
	}
	for _, key := range [...]string{
		"BREWMDM_DEV_AUTH_ENABLED", "BREWMDM_DEV_AUTH_CREDENTIAL_PATH", "BREWMDM_DEV_AUTH_OWNER_USER_ID",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED", "BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER", "BREWMDM_NONPRODUCTION_OIDC_SEED_CLIENT_ID",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_REDIRECT_URI", "BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT",
		"BREWMDM_MAGIC_LINK_DELIVERY_DATABASE_URL", "BREWMDM_MAGIC_LINK_DELIVERY_KEY", "BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION",
		"BREWMDM_MAGIC_LINK_ROOT_KEY", "BREWMDM_MAGIC_LINK_KEY_VERSION",
	} {
		if _, present := lookup(key); present {
			return invalid(key, obs.CauseConfigEnablement, errors.New(key+" is retired and must be unset"))
		}
	}
	return nil
}

// LoadServingOIDCTrust binds the registered provider callback to the same
// origin and route that will consume it. Discovery cannot validate this part.
func LoadServingOIDCTrust(lookup LookupEnv, publicOrigin string) (OIDCStartupTrust, error) {
	trust, err := LoadOIDCStartupTrust(lookup)
	if err != nil {
		return OIDCStartupTrust{}, err
	}
	if trust.RedirectURI != publicOrigin+string(obs.RouteOIDCCallback) {
		return OIDCStartupTrust{}, invalid(OIDCRedirectURIKey, obs.CauseConfigOrigin, errors.New(OIDCRedirectURIKey+" must be the console's OIDC callback"))
	}
	return trust, nil
}
