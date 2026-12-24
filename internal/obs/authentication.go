package obs

import "context"

// AuthenticationSubsystem names the authentication surface a refusal came from.
// It is a closed vocabulary so the attribute stays usable as a metric label.
type AuthenticationSubsystem string

// AuthenticationCause identifies the exact branch that refused an
// authentication ceremony.
//
// Every value is a stable, low-cardinality, kebab-case identifier. Causes are
// greppable in the container log and safe to promote to a metric label, so the
// vocabulary is closed here and validated before it reaches slog. A cause must
// never be built from request data, provider output, or a wrapped error string:
// that would unbound the cardinality and could carry credential material into
// the log.
type AuthenticationCause string

// OAuthErrorCode is RFC 6749 section 5.2's closed `error` parameter. It is the
// only part of an identity provider's token-error response this gateway will
// record, because it is the only part with a specification-bounded value set.
// Everything else a provider returns - error_description, error_uri, the raw
// body - is arbitrary provider-controlled text and is never logged.
type OAuthErrorCode string

const (
	// EventAuthenticationFailed marks a refused authentication ceremony. It
	// carries the branch that refused, never why the client is wrong.
	EventAuthenticationFailed EventKind = "authentication.failed"

	AuthenticationSubsystemOIDC    AuthenticationSubsystem = "oidc"
	AuthenticationSubsystemDevAuth AuthenticationSubsystem = "devauth"
	// AuthenticationSubsystemSession is the browser session gate behind every
	// Owner route, not a sign-in ceremony of its own.
	AuthenticationSubsystemSession AuthenticationSubsystem = "session"

	OAuthErrorInvalidRequest       OAuthErrorCode = "invalid_request"
	OAuthErrorInvalidClient        OAuthErrorCode = "invalid_client"
	OAuthErrorInvalidGrant         OAuthErrorCode = "invalid_grant"
	OAuthErrorUnauthorizedClient   OAuthErrorCode = "unauthorized_client"
	OAuthErrorUnsupportedGrantType OAuthErrorCode = "unsupported_grant_type"
	OAuthErrorInvalidScope         OAuthErrorCode = "invalid_scope"
)

// OIDC authorization-start (BeginAuthorization) causes.
const (
	CauseInitiationDependenciesIncomplete    AuthenticationCause = "initiation-dependencies-incomplete"
	CauseAdmissionExhausted                  AuthenticationCause = "admission-exhausted"
	CauseAdmissionCheckFailed                AuthenticationCause = "admission-check-failed"
	CauseActiveConnectionUnreadable          AuthenticationCause = "active-connection-unreadable"
	CauseAuthorizationSecretGenerationFailed AuthenticationCause = "authorization-secret-generation-failed"
	CauseAttemptPersistFailed                AuthenticationCause = "attempt-persist-failed"
	CauseUnclassifiedInitiationFailure       AuthenticationCause = "unclassified-initiation-failure"
)

// OIDC causes reachable from either ceremony.
const (
	CauseAttemptKeyUnresolvable        AuthenticationCause = "attempt-key-unresolvable"
	CauseDatabaseClockUnreadable       AuthenticationCause = "database-clock-unreadable"
	CauseInstanceIdentityUnreadable    AuthenticationCause = "instance-identity-unreadable"
	CauseConnectionAuthorityUnreadable AuthenticationCause = "connection-authority-unreadable"
	CauseConnectionBindingMismatch     AuthenticationCause = "connection-binding-mismatch"
)

// OIDC authorization-completion (CompleteAuthorization) causes.
//
//nolint:gosec // These are failure-cause identifiers, not credential material.
const (
	CauseCompletionDependenciesIncomplete   AuthenticationCause = "completion-dependencies-incomplete"
	CauseAuthorizationCodeMissing           AuthenticationCause = "authorization-code-missing"
	CauseStateParameterMalformed            AuthenticationCause = "state-parameter-malformed"
	CauseBrowserCorrelationMalformed        AuthenticationCause = "browser-correlation-malformed"
	CauseAttemptNotFound                    AuthenticationCause = "attempt-not-found"
	CauseBrowserCorrelationMismatch         AuthenticationCause = "browser-correlation-mismatch"
	CauseAttemptConnectionConfigDrift       AuthenticationCause = "attempt-connection-config-drift"
	CauseAttemptConsumeFailed               AuthenticationCause = "attempt-consume-failed"
	CauseNonceUnsealFailed                  AuthenticationCause = "nonce-unseal-failed"
	CauseCodeVerifierUnsealFailed           AuthenticationCause = "code-verifier-unseal-failed"
	CauseCodeVerifierLengthInvalid          AuthenticationCause = "code-verifier-length-invalid"
	CauseClientSecretUnresolvable           AuthenticationCause = "client-secret-unresolvable"
	CauseTokenEndpointAuthMethodUnsupported AuthenticationCause = "token-endpoint-auth-method-unsupported"
	CauseProviderClientUnconfigured         AuthenticationCause = "provider-client-unconfigured"
	CauseProviderClientUnavailable          AuthenticationCause = "provider-client-unavailable"
	CauseTokenExchangeFailed                AuthenticationCause = "token-exchange-failed"
	CauseTokenResponseEmpty                 AuthenticationCause = "token-response-empty"
	CauseIDTokenMissing                     AuthenticationCause = "id-token-missing"
	CauseUnclassifiedCompletionFailure      AuthenticationCause = "unclassified-completion-failure"
)

// OIDC ID-token verification causes.
//
//nolint:gosec // These are failure-cause identifiers, not credential material.
const (
	CauseIDTokenVerificationInputsInvalid AuthenticationCause = "id-token-verification-inputs-invalid"
	CauseProviderKeySetUnavailable        AuthenticationCause = "provider-key-set-unavailable"
	CauseIDTokenVerificationFailed        AuthenticationCause = "id-token-verification-failed"
	CauseIDTokenIssuerMismatch            AuthenticationCause = "id-token-issuer-mismatch"
	CauseIDTokenSubjectMissing            AuthenticationCause = "id-token-subject-missing"
	CauseIDTokenClaimsUnreadable          AuthenticationCause = "id-token-claims-unreadable"
	CauseIDTokenNonceMismatch             AuthenticationCause = "id-token-nonce-mismatch"
	// Identity-provider step-up (#1550 AC6).
	CauseStepUpSessionNotSSO     AuthenticationCause = "step-up-session-not-sso"
	CauseStepUpAuthTimeMissing   AuthenticationCause = "step-up-auth-time-missing"
	CauseStepUpAuthTimeStale     AuthenticationCause = "step-up-auth-time-stale"
	CauseStepUpIdentityMismatch  AuthenticationCause = "step-up-identity-mismatch"
	CauseStepUpElevationEnded    AuthenticationCause = "step-up-elevation-ended"
	CauseStepUpProofUpdateFailed AuthenticationCause = "step-up-proof-update-failed"
	// Startup-bound OIDC and the configured emergency Owner (#1666).
	CauseStartupBindingStale            AuthenticationCause = "startup-binding-stale"
	CauseEmergencyCompositionAbsent     AuthenticationCause = "emergency-composition-absent"
	CauseEmergencyGenerationStale       AuthenticationCause = "emergency-generation-stale"
	CauseEmergencyEntitlementMissing    AuthenticationCause = "emergency-entitlement-missing"
	CauseEmergencyEntitlementAmbiguous  AuthenticationCause = "emergency-entitlement-ambiguous"
	CauseEmergencyBindingConflict       AuthenticationCause = "emergency-binding-conflict"
	CauseIDTokenIssuedAtInvalid         AuthenticationCause = "id-token-issued-at-invalid"
	CauseIDTokenAuthorizedPartyMismatch AuthenticationCause = "id-token-authorized-party-mismatch"
	CauseIDTokenAudienceUnresolved      AuthenticationCause = "id-token-audience-unresolved"
	CauseIDTokenExpired                 AuthenticationCause = "id-token-expired"
)

// OIDC identity-resolution and session-minting causes.
//
//nolint:gosec // These are failure-cause identifiers, not credential material.
const (
	CauseIdentityInputsInvalid      AuthenticationCause = "identity-inputs-invalid"
	CauseConnectionConfigDrift      AuthenticationCause = "connection-config-drift"
	CauseJITProvisioningDisabled    AuthenticationCause = "jit-provisioning-disabled"
	CauseUserProvisioningFailed     AuthenticationCause = "user-provisioning-failed"
	CauseIdentityProvisioningFailed AuthenticationCause = "identity-provisioning-failed"
	CauseIdentityLookupFailed       AuthenticationCause = "identity-lookup-failed"
	CauseUserInactive               AuthenticationCause = "user-inactive"
	CauseIDTokenExpiredAtMint       AuthenticationCause = "id-token-expired-at-mint"
	CauseSessionMintFailed          AuthenticationCause = "session-mint-failed"
	CauseAuditEntryInvalid          AuthenticationCause = "audit-entry-invalid"
	CauseAuditAppendFailed          AuthenticationCause = "audit-append-failed"
)

// OIDC HTTP-surface causes. These are the rejections the handlers make before
// or around the domain ceremony.
const (
	CauseNavigationHeadersRejected         AuthenticationCause = "navigation-headers-rejected"
	CauseStartQueryUnexpected              AuthenticationCause = "start-query-unexpected"
	CauseCallbackNavigationRejected        AuthenticationCause = "callback-navigation-rejected"
	CauseCallbackRequestTooLarge           AuthenticationCause = "callback-request-too-large"
	CauseCallbackStateParameterAbsent      AuthenticationCause = "callback-state-parameter-absent"
	CauseCallbackCodeParameterAbsent       AuthenticationCause = "callback-code-parameter-absent"
	CauseCallbackQueryUnexpected           AuthenticationCause = "callback-query-unexpected"
	CauseCorrelationCookieAbsent           AuthenticationCause = "correlation-cookie-absent"
	CauseActiveAuthenticationUnavailable   AuthenticationCause = "active-authentication-unavailable"
	CauseAuthorizationRequestIncomplete    AuthenticationCause = "authorization-request-incomplete"
	CauseProcessCustodyConfigurationAbsent AuthenticationCause = "process-custody-configuration-absent"
	CauseGeneralSessionInvalid             AuthenticationCause = "general-session-invalid"
)

// OIDC Owner configuration-surface causes.
//
//nolint:gosec // These are failure-cause identifiers, not credential material.
const (
	CauseOwnerRequestHeadersRejected  AuthenticationCause = "owner-request-headers-rejected"
	CauseOwnerMutationHeadersRejected AuthenticationCause = "owner-mutation-headers-rejected"
	CauseOwnerMutationBodyRejected    AuthenticationCause = "owner-mutation-body-rejected"
	CauseOwnerMutationPayloadRejected AuthenticationCause = "owner-mutation-payload-rejected"
	CauseOwnerCredentialsAbsent       AuthenticationCause = "owner-credentials-absent"
	CauseOwnerSessionUnauthorized     AuthenticationCause = "owner-session-unauthorized"
	CauseConfigurationReadFailed      AuthenticationCause = "configuration-read-failed"
	CauseConfigurationMutationFailed  AuthenticationCause = "configuration-mutation-failed"
)

// Development-authentication causes.
//
//nolint:gosec // These are failure-cause identifiers, not credential material.
const (
	CauseDevAuthDisabled           AuthenticationCause = "devauth-disabled"
	CauseDevAuthOriginRefused      AuthenticationCause = "devauth-origin-refused"
	CauseDevAuthCredentialMismatch AuthenticationCause = "devauth-credential-mismatch"
	CauseDevAuthAuditFailed        AuthenticationCause = "devauth-audit-failed"
)

// Browser session-gate causes. AuthorizeSession refuses malformed, unknown,
// revoked, expired and scope-substituted credentials with one public outcome;
// these name which of those it was.
//
//nolint:gosec // These are failure-cause identifiers, not credential material.
const (
	CauseSessionStoreUnavailable        AuthenticationCause = "session-store-unavailable"
	CauseSessionScopeUnknown            AuthenticationCause = "session-scope-unknown"
	CauseSessionCredentialLengthInvalid AuthenticationCause = "session-credential-length-invalid"
	CauseSessionClockUnreadable         AuthenticationCause = "session-clock-unreadable"
	CauseSessionLookupFailed            AuthenticationCause = "session-lookup-failed"
	CauseSessionNotFound                AuthenticationCause = "session-not-found"
	CauseSessionRowIncomplete           AuthenticationCause = "session-row-incomplete"
	CauseSessionTouchFailed             AuthenticationCause = "session-touch-failed"
	CauseSessionUnclassifiedRefusal     AuthenticationCause = "session-unclassified-refusal"
	// The session lifetimes set in Settings (#1567): a live row past the idle timeout or the
	// absolute lifetime in force, or lifetimes the gate could not read.
	CauseSessionIdleTimeout        AuthenticationCause = "session-idle-timeout"
	CauseSessionAbsoluteLifetime   AuthenticationCause = "session-absolute-lifetime"
	CauseSessionLifetimeUnreadable AuthenticationCause = "session-lifetime-unreadable"
)

// Session-freshness causes. The Owner and general-session freshness predicates
// refuse every unmet condition with the one public ErrSessionUnavailable; these
// name which condition it was. They are recorded on the session surface's
// freshness step, never the gate's authentication step, so a gate refusal and a
// freshness refusal stay apart.
//
//nolint:gosec // These are failure-cause identifiers, not credential material.
const (
	CauseSessionFreshnessInputInvalid        AuthenticationCause = "session-freshness-input-invalid"
	CauseSessionFreshnessPrincipalUnresolved AuthenticationCause = "session-freshness-principal-unresolved"
	CauseSessionFreshnessRoleNotOwner        AuthenticationCause = "session-freshness-role-not-owner"
	CauseSessionFreshnessOutsideWindow       AuthenticationCause = "session-freshness-outside-window"
	CauseSessionFreshnessUnclassifiedRefusal AuthenticationCause = "session-freshness-unclassified-refusal"
)

// AuthenticationFailure is the complete, secret-free description of one
// refused authentication ceremony.
//
// It carries no state, code, nonce, PKCE verifier, correlation value, token,
// credential, subject, or provider message. Adding a field that could carry any
// of those defeats the reason this type is closed.
type AuthenticationFailure struct {
	Subsystem AuthenticationSubsystem
	// Route is optional. When set it must be a known gateway route.
	Route Route
	Cause AuthenticationCause
	// ProviderStatusCode is the HTTP status an identity provider returned on a
	// failed token exchange. Zero omits it.
	ProviderStatusCode int
	// ProviderErrorCode is the RFC 6749 token-error code, admitted only when it
	// is one of the specification's six values. Empty omits it.
	ProviderErrorCode OAuthErrorCode
}

// RecordAuthenticationFailure emits the single structured record that names
// which authentication branch refused. It reports whether a record was emitted.
//
// The public HTTP response stays deliberately indistinguishable; this is the
// server-side counterpart that makes the same failure diagnosable. It is
// emitted at warn level so it survives the default info threshold - a failure
// nobody can see is the defect this exists to fix.
func RecordAuthenticationFailure(ctx context.Context, failure AuthenticationFailure) bool {
	if !validAuthenticationSubsystem(failure.Subsystem) || !ValidAuthenticationCause(failure.Cause) || ValidSessionFreshnessCause(failure.Cause) {
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	refusal := Refusal{Surface: Surface(failure.Subsystem), Step: StepAuthentication, Cause: Cause(failure.Cause)}
	if failure.ProviderStatusCode >= 100 && failure.ProviderStatusCode <= 599 {
		refusal.Status = StatusCode(failure.ProviderStatusCode)
	}
	if ValidOAuthErrorCode(failure.ProviderErrorCode) {
		refusal.Code = RefusalCode(failure.ProviderErrorCode)
	}
	ctx, end := beginRefusal(ctx, refusal)
	defer end()
	attributes := []any{
		"event.kind", string(EventAuthenticationFailed),
		"error.type", string(failure.Cause),
		"error.subsystem", string(failure.Subsystem),
	}
	if validRoute(failure.Route) {
		attributes = append(attributes, "http.route", string(failure.Route))
	}
	if failure.ProviderStatusCode >= 100 && failure.ProviderStatusCode <= 599 {
		attributes = append(attributes, "http.response.status_code", failure.ProviderStatusCode)
	}
	if ValidOAuthErrorCode(failure.ProviderErrorCode) {
		attributes = append(attributes, "brewmdm.oauth.error_code", string(failure.ProviderErrorCode))
	}
	logger.WarnContext(ctx, "brewmdm.authentication.failed", requestAttributes(ctx, attributes)...)
	return true
}

// ValidOAuthErrorCode admits only RFC 6749 section 5.2 token-error codes. A
// provider that returns anything else has its code dropped rather than logged,
// because an unbounded provider-controlled string is neither low-cardinality
// nor provably free of credential material.
func ValidOAuthErrorCode(code OAuthErrorCode) bool {
	switch code {
	case OAuthErrorInvalidRequest, OAuthErrorInvalidClient, OAuthErrorInvalidGrant,
		OAuthErrorUnauthorizedClient, OAuthErrorUnsupportedGrantType, OAuthErrorInvalidScope:
		return true
	}
	return false
}

func validAuthenticationSubsystem(subsystem AuthenticationSubsystem) bool {
	switch subsystem {
	case AuthenticationSubsystemOIDC, AuthenticationSubsystemDevAuth,
		AuthenticationSubsystemSession:
		return true
	}
	return false
}

// ValidAuthenticationCause reports whether a cause belongs to the closed
// vocabulary. Callers outside obs use it to prove a taxonomy stays bounded.
func ValidAuthenticationCause(cause AuthenticationCause) bool {
	switch cause {
	case CauseInitiationDependenciesIncomplete, CauseAdmissionExhausted, CauseAdmissionCheckFailed,
		CauseActiveConnectionUnreadable, CauseAuthorizationSecretGenerationFailed,
		CauseAttemptPersistFailed, CauseUnclassifiedInitiationFailure,
		CauseAttemptKeyUnresolvable, CauseDatabaseClockUnreadable, CauseInstanceIdentityUnreadable,
		CauseConnectionAuthorityUnreadable, CauseConnectionBindingMismatch,
		CauseCompletionDependenciesIncomplete, CauseAuthorizationCodeMissing,
		CauseStateParameterMalformed, CauseBrowserCorrelationMalformed,
		CauseAttemptNotFound, CauseBrowserCorrelationMismatch,
		CauseAttemptConnectionConfigDrift, CauseAttemptConsumeFailed,
		CauseNonceUnsealFailed, CauseCodeVerifierUnsealFailed, CauseCodeVerifierLengthInvalid,
		CauseClientSecretUnresolvable, CauseTokenEndpointAuthMethodUnsupported,
		CauseProviderClientUnconfigured, CauseProviderClientUnavailable,
		CauseTokenExchangeFailed, CauseTokenResponseEmpty, CauseIDTokenMissing,
		CauseUnclassifiedCompletionFailure,
		CauseIDTokenVerificationInputsInvalid, CauseProviderKeySetUnavailable,
		CauseIDTokenVerificationFailed, CauseIDTokenIssuerMismatch, CauseIDTokenSubjectMissing,
		CauseIDTokenClaimsUnreadable, CauseIDTokenNonceMismatch, CauseIDTokenIssuedAtInvalid,
		CauseStepUpSessionNotSSO, CauseStepUpAuthTimeMissing, CauseStepUpAuthTimeStale,
		CauseStepUpIdentityMismatch, CauseStepUpElevationEnded, CauseStepUpProofUpdateFailed,
		CauseStartupBindingStale, CauseEmergencyCompositionAbsent, CauseEmergencyGenerationStale,
		CauseEmergencyEntitlementMissing, CauseEmergencyEntitlementAmbiguous, CauseEmergencyBindingConflict,
		CauseIDTokenAuthorizedPartyMismatch, CauseIDTokenAudienceUnresolved, CauseIDTokenExpired,
		CauseIdentityInputsInvalid, CauseConnectionConfigDrift, CauseJITProvisioningDisabled,
		CauseUserProvisioningFailed, CauseIdentityProvisioningFailed, CauseIdentityLookupFailed,
		CauseUserInactive, CauseIDTokenExpiredAtMint, CauseSessionMintFailed,
		CauseAuditEntryInvalid, CauseAuditAppendFailed,
		CauseNavigationHeadersRejected, CauseStartQueryUnexpected,
		CauseCallbackNavigationRejected, CauseCallbackRequestTooLarge,
		CauseCallbackStateParameterAbsent, CauseCallbackCodeParameterAbsent,
		CauseCallbackQueryUnexpected, CauseCorrelationCookieAbsent,
		CauseActiveAuthenticationUnavailable, CauseAuthorizationRequestIncomplete,
		CauseProcessCustodyConfigurationAbsent,
		CauseGeneralSessionInvalid,
		CauseOwnerRequestHeadersRejected, CauseOwnerMutationHeadersRejected,
		CauseOwnerMutationBodyRejected, CauseOwnerMutationPayloadRejected,
		CauseOwnerCredentialsAbsent, CauseOwnerSessionUnauthorized,
		CauseConfigurationReadFailed, CauseConfigurationMutationFailed,
		CauseDevAuthDisabled, CauseDevAuthOriginRefused,
		CauseDevAuthCredentialMismatch, CauseDevAuthAuditFailed:
		return true
	}
	return validSessionCause(cause) || ValidSessionFreshnessCause(cause)
}

func validSessionCause(cause AuthenticationCause) bool {
	switch cause {
	case CauseSessionStoreUnavailable, CauseSessionScopeUnknown,
		CauseSessionCredentialLengthInvalid, CauseSessionClockUnreadable,
		CauseSessionLookupFailed, CauseSessionNotFound, CauseSessionRowIncomplete,
		CauseSessionTouchFailed, CauseSessionUnclassifiedRefusal,
		CauseSessionIdleTimeout, CauseSessionAbsoluteLifetime, CauseSessionLifetimeUnreadable:
		return true
	}
	return false
}

// ValidSessionFreshnessCause reports whether a cause names one session-freshness
// condition. It is the only vocabulary the freshness step admits.
func ValidSessionFreshnessCause(cause AuthenticationCause) bool {
	switch cause {
	case CauseSessionFreshnessInputInvalid, CauseSessionFreshnessPrincipalUnresolved,
		CauseSessionFreshnessRoleNotOwner, CauseSessionFreshnessOutsideWindow,
		CauseSessionFreshnessUnclassifiedRefusal:
		return true
	}
	return false
}
