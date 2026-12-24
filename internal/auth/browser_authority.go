package auth

import (
	"time"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// browserAuthorityLimits is the application projection of protocol-owned
// browser authority. All product bounds originate in browser-auth-limits.v1.
type browserAuthorityLimits struct {
	GeneralSessionTokenBytes       int
	GeneralSessionCSRFTokenBytes   int
	WebAuthnChallengeLifetime      time.Duration
	GeneralSessionIdleLifetime     time.Duration
	GeneralSessionAbsoluteLifetime time.Duration
	FreshAuthenticationLifetime    time.Duration
}

func browserAuthority() browserAuthorityLimits {
	return browserAuthorityLimits{
		GeneralSessionTokenBytes:       int(browserauth.BrowserAuthGeneralSessionTokenBytes),
		GeneralSessionCSRFTokenBytes:   int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes),
		WebAuthnChallengeLifetime:      time.Duration(browserauth.BrowserAuthWebauthnChallengeLifetimeSeconds) * time.Second,
		GeneralSessionIdleLifetime:     time.Duration(browserauth.BrowserAuthGeneralSessionIdleLifetimeSeconds) * time.Second,
		GeneralSessionAbsoluteLifetime: time.Duration(browserauth.BrowserAuthGeneralSessionAbsoluteLifetimeSeconds) * time.Second,
		FreshAuthenticationLifetime:    time.Duration(browserauth.BrowserAuthFreshAuthenticationLifetimeSeconds) * time.Second,
	}
}
