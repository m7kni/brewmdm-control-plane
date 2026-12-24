package auth

import (
	"testing"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func TestBrowserAuthorityMapsEveryPurposeSpecificProtocolLimit(t *testing.T) {
	t.Parallel()

	want := browserAuthorityLimits{
		GeneralSessionTokenBytes:       int(browserauth.BrowserAuthGeneralSessionTokenBytes),
		GeneralSessionCSRFTokenBytes:   int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes),
		WebAuthnChallengeLifetime:      time.Duration(browserauth.BrowserAuthWebauthnChallengeLifetimeSeconds) * time.Second,
		GeneralSessionIdleLifetime:     time.Duration(browserauth.BrowserAuthGeneralSessionIdleLifetimeSeconds) * time.Second,
		GeneralSessionAbsoluteLifetime: time.Duration(browserauth.BrowserAuthGeneralSessionAbsoluteLifetimeSeconds) * time.Second,
		FreshAuthenticationLifetime:    time.Duration(browserauth.BrowserAuthFreshAuthenticationLifetimeSeconds) * time.Second,
	}

	if got := browserAuthority(); got != want {
		t.Fatalf("browserAuthority() = %#v, want %#v", got, want)
	}
}
