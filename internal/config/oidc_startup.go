package config

import (
	"errors"
	"net/mail"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// OIDC startup trust keys (#1656). They are set in the environment, not in
// Settings, because the server cannot open any console route before its trust
// root, key custody and emergency selector work. The serving process and the
// deployment `brewmdmd oidc-config` commands read them.
const (
	OIDCIssuerKey               = "BREWMDM_OIDC_ISSUER"
	OIDCClientIDKey             = "BREWMDM_OIDC_CLIENT_ID"
	OIDCRedirectURIKey          = "BREWMDM_OIDC_REDIRECT_URI" // #nosec G101 -- an environment key name, not a credential.
	OIDCBreakGlassSubjectKey    = "BREWMDM_OIDC_BREAK_GLASS_SUBJECT"
	OIDCBreakGlassClaimKey      = "BREWMDM_OIDC_BREAK_GLASS_CLAIM"
	OIDCBreakGlassClaimValueKey = "BREWMDM_OIDC_BREAK_GLASS_CLAIM_VALUE"
	OIDCInitialOwnerEmailKey    = "BREWMDM_OIDC_FIRST_OWNER_EMAIL"
)

// OIDCStartupTrust is the validated, deployment-owned OIDC trust root: one
// issuer and client, the registered redirect, the five custody inputs, and the
// emergency Owner selector. The selector names the exact client-specific
// subject, a dedicated entitlement claim and an optional exact claim value.
// The two secret members are reachable only through owned-copy accessors.
type OIDCStartupTrust struct {
	Issuer                     string
	ClientID                   string
	RedirectURI                string
	ClientSecretReference      string
	ClientSecretVersionLocator string
	AttemptKeyReference        string
	BreakGlassSubject          string
	BreakGlassClaim            string
	breakGlassClaimValue       *string
	initialOwnerEmail          func() string
	clientSecretMaterial       func() []byte
	attemptKey                 func() []byte
}

// BreakGlassClaimValue returns the exact string, distinguishing omission from
// a configured empty string. Do not include it in diagnostics or output.
func (trust OIDCStartupTrust) BreakGlassClaimValue() (string, bool) {
	if trust.breakGlassClaimValue == nil {
		return "", false
	}
	return *trust.breakGlassClaimValue, true
}

// InitialOwnerEmail returns the optional install-only address. Never print it.
func (trust OIDCStartupTrust) InitialOwnerEmail() string {
	if trust.initialOwnerEmail == nil {
		return ""
	}
	return trust.initialOwnerEmail()
}

// ValidInitialOwnerEmail accepts one exact, bare email address without normalising it.
func ValidInitialOwnerEmail(value string) bool {
	if !exactNamedValue(value) {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Name == "" && parsed.Address == value
}

func (trust OIDCStartupTrust) ClientSecretMaterial() []byte {
	return ownedSecret(trust.clientSecretMaterial)
}

func (trust OIDCStartupTrust) AttemptKey() []byte { return ownedSecret(trust.attemptKey) }

// reservedOIDCClaimNames are claims whose meaning OpenID Connect, its common
// profile scopes or provider role conventions already fix. An emergency
// entitlement must be a dedicated claim, so none of these (in any letter case)
// can name it.
var reservedOIDCClaimNames = []string{
	"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "nonce", "azp", "auth_time", "acr", "amr",
	"at_hash", "c_hash", "s_hash", "sid", "cnf", "events", "typ",
	"name", "given_name", "family_name", "middle_name", "nickname", "preferred_username", "profile",
	"picture", "website", "email", "email_verified", "gender", "birthdate", "zoneinfo", "locale",
	"phone_number", "phone_number_verified", "address", "updated_at",
	"groups", "roles", "role", "scope", "scp", "entitlements", "client_id",
}

// LoadOIDCStartupTrust validates every OIDC startup input together. Omit the
// whole emergency selector when it has not yet been configured. The OIDC
// package checks whether that absence is allowed for the installed binding.
func LoadOIDCStartupTrust(lookup LookupEnv) (OIDCStartupTrust, error) {
	if lookup == nil {
		return OIDCStartupTrust{}, invalid("lookup", obs.CauseConfigRequired, errors.New("configuration lookup is required"))
	}
	for _, key := range oidcCustodyEnvironmentKeys {
		if _, present := lookup(key); !present {
			return OIDCStartupTrust{}, invalid(key, obs.CauseConfigRequired, errors.New(key+" is required for the OIDC startup binding"))
		}
	}
	custody, err := loadOIDCCustodyConfiguration(lookup)
	if err != nil {
		return OIDCStartupTrust{}, err
	}
	trust := OIDCStartupTrust{
		ClientSecretReference:      custody.oidcSecretReference,
		ClientSecretVersionLocator: custody.oidcSecretVersion,
		AttemptKeyReference:        custody.oidcAttemptReference,
		clientSecretMaterial:       secretAccessor(custody.oidcSecretMaterial),
		attemptKey:                 secretAccessor(custody.oidcAttemptKey),
	}
	clear(custody.oidcSecretMaterial)
	clear(custody.oidcAttemptKey)
	if trust.Issuer, err = required(lookup, OIDCIssuerKey); err != nil {
		return OIDCStartupTrust{}, err
	}
	if trust.ClientID, err = required(lookup, OIDCClientIDKey); err != nil {
		return OIDCStartupTrust{}, err
	}
	if trust.RedirectURI, err = required(lookup, OIDCRedirectURIKey); err != nil {
		return OIDCStartupTrust{}, err
	}
	subject, hasSubject := lookup(OIDCBreakGlassSubjectKey)
	claim, hasClaim := lookup(OIDCBreakGlassClaimKey)
	claimValue, hasClaimValue := lookup(OIDCBreakGlassClaimValueKey)
	if hasSubject || hasClaim || hasClaimValue {
		if trust.BreakGlassSubject, err = required(lookup, OIDCBreakGlassSubjectKey); err != nil {
			return OIDCStartupTrust{}, err
		}
		if trust.BreakGlassClaim, err = required(lookup, OIDCBreakGlassClaimKey); err != nil {
			return OIDCStartupTrust{}, err
		}
	}
	issuer, err := url.Parse(trust.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" || issuer.Port() == "443" || issuer.String() != trust.Issuer {
		return OIDCStartupTrust{}, invalid(OIDCIssuerKey, obs.CauseConfigOrigin, errors.New(OIDCIssuerKey+" must be an exact HTTPS issuer"))
	}
	redirect, err := url.Parse(trust.RedirectURI)
	if err != nil || redirect.Scheme != "https" || redirect.Host == "" || redirect.User != nil || redirect.Fragment != "" || redirect.String() != trust.RedirectURI {
		return OIDCStartupTrust{}, invalid(OIDCRedirectURIKey, obs.CauseConfigOrigin, errors.New(OIDCRedirectURIKey+" must be an exact HTTPS URI"))
	}
	if !exactNamedValue(trust.ClientID) {
		return OIDCStartupTrust{}, invalid(OIDCClientIDKey, obs.CauseConfigExact, errors.New(OIDCClientIDKey+" must be an exact named value"))
	}
	if hasSubject && !exactNamedValue(subject) {
		return OIDCStartupTrust{}, invalid(OIDCBreakGlassSubjectKey, obs.CauseConfigExact, errors.New(OIDCBreakGlassSubjectKey+" must be an exact provider subject"))
	}
	if hasClaim && !validBreakGlassClaimName(claim) {
		return OIDCStartupTrust{}, invalid(OIDCBreakGlassClaimKey, obs.CauseConfigExact, errors.New(OIDCBreakGlassClaimKey+" must name a dedicated top-level claim, not a standard or role claim"))
	}
	if hasClaimValue {
		if !ValidBreakGlassClaimValue(claimValue) {
			return OIDCStartupTrust{}, invalid(OIDCBreakGlassClaimValueKey, obs.CauseConfigExact, errors.New(OIDCBreakGlassClaimValueKey+" must be valid UTF-8 without NUL"))
		}
		trust.breakGlassClaimValue = &claimValue
	}
	if value, present := lookup(OIDCInitialOwnerEmailKey); present {
		if !ValidInitialOwnerEmail(value) {
			return OIDCStartupTrust{}, invalid(OIDCInitialOwnerEmailKey, obs.CauseConfigExact, errors.New(OIDCInitialOwnerEmailKey+" must be one bare email address"))
		}
		trust.initialOwnerEmail = func() string { return value }
	}
	return trust, nil
}

// exactNamedValue admits a value only when it is valid UTF-8 with no
// surrounding whitespace and no control character anywhere in it.
func exactNamedValue(value string) bool {
	return value != "" && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

// validBreakGlassClaimName admits a printable ASCII claim name with no space,
// quote or backslash (a collision-resistant URI name is allowed) that no
// reserved claim matches, ignoring letter case.
func validBreakGlassClaimName(name string) bool {
	if name == "" {
		return false
	}
	for index := 0; index < len(name); index++ {
		character := name[index]
		if character <= ' ' || character >= 0x7f || character == '"' || character == '\\' {
			return false
		}
	}
	for _, reserved := range reservedOIDCClaimNames {
		if strings.EqualFold(name, reserved) {
			return false
		}
	}
	return true
}

// ValidBreakGlassClaimName exposes the claim-name rule to the OIDC package,
// which applies it again to persisted and candidate selectors.
func ValidBreakGlassClaimName(name string) bool { return validBreakGlassClaimName(name) }

// ValidBreakGlassClaimValue reports whether an exact value is representable as
// PostgreSQL text. It accepts empty strings and does not normalise the value.
func ValidBreakGlassClaimValue(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00')
}
