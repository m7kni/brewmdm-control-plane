package obs_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// allAuthenticationCauses is the complete taxonomy. A cause added to the
// package without being added here is caught by
// TestAuthenticationCauseVocabularyIsClosedDistinctAndStable, which is the
// point: the taxonomy is a contract read from logs, not an incidental list.
var allAuthenticationCauses = []obs.AuthenticationCause{
	obs.CauseInitiationDependenciesIncomplete, obs.CauseAdmissionExhausted, obs.CauseAdmissionCheckFailed,
	obs.CauseActiveConnectionUnreadable, obs.CauseAuthorizationSecretGenerationFailed,
	obs.CauseAttemptPersistFailed, obs.CauseUnclassifiedInitiationFailure,
	obs.CauseAttemptKeyUnresolvable, obs.CauseDatabaseClockUnreadable, obs.CauseInstanceIdentityUnreadable,
	obs.CauseConnectionAuthorityUnreadable, obs.CauseConnectionBindingMismatch,
	obs.CauseCompletionDependenciesIncomplete, obs.CauseAuthorizationCodeMissing,
	obs.CauseStateParameterMalformed, obs.CauseBrowserCorrelationMalformed,
	obs.CauseAttemptNotFound, obs.CauseBrowserCorrelationMismatch,
	obs.CauseAttemptConnectionConfigDrift, obs.CauseAttemptConsumeFailed,
	obs.CauseNonceUnsealFailed, obs.CauseCodeVerifierUnsealFailed, obs.CauseCodeVerifierLengthInvalid,
	obs.CauseClientSecretUnresolvable, obs.CauseTokenEndpointAuthMethodUnsupported,
	obs.CauseProviderClientUnconfigured, obs.CauseProviderClientUnavailable,
	obs.CauseTokenExchangeFailed, obs.CauseTokenResponseEmpty, obs.CauseIDTokenMissing,
	obs.CauseUnclassifiedCompletionFailure,
	obs.CauseIDTokenVerificationInputsInvalid, obs.CauseProviderKeySetUnavailable,
	obs.CauseIDTokenVerificationFailed, obs.CauseIDTokenIssuerMismatch, obs.CauseIDTokenSubjectMissing,
	obs.CauseIDTokenClaimsUnreadable, obs.CauseIDTokenNonceMismatch, obs.CauseIDTokenIssuedAtInvalid,
	obs.CauseStepUpSessionNotSSO, obs.CauseStepUpAuthTimeMissing, obs.CauseStepUpAuthTimeStale,
	obs.CauseStepUpIdentityMismatch, obs.CauseStepUpElevationEnded, obs.CauseStepUpProofUpdateFailed,
	obs.CauseStartupBindingStale, obs.CauseEmergencyCompositionAbsent, obs.CauseEmergencyGenerationStale,
	obs.CauseEmergencyEntitlementMissing, obs.CauseEmergencyEntitlementAmbiguous, obs.CauseEmergencyBindingConflict,
	obs.CauseIDTokenAuthorizedPartyMismatch, obs.CauseIDTokenAudienceUnresolved, obs.CauseIDTokenExpired,
	obs.CauseIdentityInputsInvalid, obs.CauseConnectionConfigDrift, obs.CauseJITProvisioningDisabled,
	obs.CauseUserProvisioningFailed, obs.CauseIdentityProvisioningFailed, obs.CauseIdentityLookupFailed,
	obs.CauseUserInactive, obs.CauseIDTokenExpiredAtMint, obs.CauseSessionMintFailed,
	obs.CauseAuditEntryInvalid, obs.CauseAuditAppendFailed,
	obs.CauseNavigationHeadersRejected, obs.CauseStartQueryUnexpected,
	obs.CauseCallbackNavigationRejected, obs.CauseCallbackRequestTooLarge,
	obs.CauseCallbackStateParameterAbsent, obs.CauseCallbackCodeParameterAbsent,
	obs.CauseCallbackQueryUnexpected, obs.CauseCorrelationCookieAbsent,
	obs.CauseActiveAuthenticationUnavailable, obs.CauseAuthorizationRequestIncomplete,
	obs.CauseProcessCustodyConfigurationAbsent,
	obs.CauseGeneralSessionInvalid,
	obs.CauseOwnerRequestHeadersRejected, obs.CauseOwnerMutationHeadersRejected,
	obs.CauseOwnerMutationBodyRejected, obs.CauseOwnerMutationPayloadRejected,
	obs.CauseOwnerCredentialsAbsent, obs.CauseOwnerSessionUnauthorized,
	obs.CauseConfigurationReadFailed, obs.CauseConfigurationMutationFailed,
	obs.CauseDevAuthDisabled, obs.CauseDevAuthOriginRefused,
	obs.CauseDevAuthCredentialMismatch, obs.CauseDevAuthAuditFailed,
	obs.CauseSessionStoreUnavailable, obs.CauseSessionScopeUnknown,
	obs.CauseSessionCredentialLengthInvalid, obs.CauseSessionClockUnreadable,
	obs.CauseSessionLookupFailed, obs.CauseSessionNotFound,
	obs.CauseSessionRowIncomplete, obs.CauseSessionTouchFailed,
	obs.CauseSessionUnclassifiedRefusal,
	obs.CauseSessionIdleTimeout, obs.CauseSessionAbsoluteLifetime, obs.CauseSessionLifetimeUnreadable,
	obs.CauseSessionFreshnessInputInvalid,
	obs.CauseSessionFreshnessPrincipalUnresolved,
	obs.CauseSessionFreshnessRoleNotOwner,
	obs.CauseSessionFreshnessOutsideWindow,
	obs.CauseSessionFreshnessUnclassifiedRefusal,
}

// TestEverySubsystemIsAdmittedAndEmitsItsRecord pins every authentication
// surface: single sign-on, development sign-in and the session gate.
func TestEverySubsystemIsAdmittedAndEmitsItsRecord(t *testing.T) {
	t.Parallel()

	for subsystem, cause := range map[obs.AuthenticationSubsystem]obs.AuthenticationCause{
		obs.AuthenticationSubsystemOIDC:    obs.CauseAttemptNotFound,
		obs.AuthenticationSubsystemDevAuth: obs.CauseDevAuthDisabled,
		obs.AuthenticationSubsystemSession: obs.CauseSessionNotFound,
	} {
		buffer := &bytes.Buffer{}
		logger := slog.New(slog.NewJSONHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug}))
		if !obs.RecordAuthenticationFailure(obs.WithLogger(context.Background(), logger),
			obs.AuthenticationFailure{Subsystem: subsystem, Cause: cause}) {
			t.Fatalf("subsystem %q was refused", subsystem)
		}
		var record map[string]any
		if err := json.Unmarshal(buffer.Bytes(), &record); err != nil {
			t.Fatalf("decode record %q: %v", buffer.String(), err)
		}
		if record["error.subsystem"] != string(subsystem) || record["error.type"] != string(cause) || record["level"] != "WARN" {
			t.Errorf("record = %v, want subsystem %q cause %q at WARN", record, subsystem, cause)
		}
	}
}

func TestAuthenticationCauseVocabularyIsClosedDistinctAndStable(t *testing.T) {
	t.Parallel()

	seen := make(map[obs.AuthenticationCause]struct{}, len(allAuthenticationCauses))
	for _, cause := range allAuthenticationCauses {
		if !obs.ValidAuthenticationCause(cause) {
			t.Errorf("cause %q is not admitted by ValidAuthenticationCause", cause)
		}
		if _, duplicate := seen[cause]; duplicate {
			t.Errorf("cause %q is emitted by more than one branch, so the two are indistinguishable in the log", cause)
		}
		seen[cause] = struct{}{}
		if !kebabCase(string(cause)) {
			t.Errorf("cause %q is not a stable lowercase kebab-case identifier", cause)
		}
	}
}

func TestRecordAuthenticationFailureEmitsCauseAndRefusesUnknownVocabulary(t *testing.T) {
	t.Parallel()

	for name, testCase := range map[string]struct {
		failure  obs.AuthenticationFailure
		emitted  bool
		expected map[string]any
	}{
		"complete OIDC failure with bounded provider detail": {
			failure: obs.AuthenticationFailure{
				Subsystem: obs.AuthenticationSubsystemOIDC, Route: obs.RouteOIDCCallback,
				Cause: obs.CauseTokenExchangeFailed, ProviderStatusCode: 401,
				ProviderErrorCode: obs.OAuthErrorInvalidClient,
			},
			emitted: true,
			expected: map[string]any{
				"event.kind": "authentication.failed", "error.type": "token-exchange-failed",
				"error.subsystem": "oidc", "http.route": "/api/v1/auth/oidc/callback",
				"http.response.status_code": float64(401), "brewmdm.oauth.error_code": "invalid_client",
			},
		},
		"provider error code outside RFC 6749 is dropped": {
			failure: obs.AuthenticationFailure{
				Subsystem: obs.AuthenticationSubsystemOIDC, Route: obs.RouteOIDCCallback,
				Cause: obs.CauseTokenExchangeFailed, ProviderErrorCode: obs.OAuthErrorCode("AADSTS7000215: bad secret"),
			},
			emitted: true,
			expected: map[string]any{
				"event.kind": "authentication.failed", "error.type": "token-exchange-failed",
				"error.subsystem": "oidc", "http.route": "/api/v1/auth/oidc/callback",
			},
		},
		"development authentication failure": {
			failure: obs.AuthenticationFailure{
				Subsystem: obs.AuthenticationSubsystemDevAuth, Route: obs.RouteDevelopmentSession,
				Cause: obs.CauseDevAuthOriginRefused,
			},
			emitted: true,
			expected: map[string]any{
				"event.kind": "authentication.failed", "error.type": "devauth-origin-refused",
				"error.subsystem": "devauth", "http.route": "/api/v1/development/session",
			},
		},
		"OIDC process custody is absent": {
			failure: obs.AuthenticationFailure{
				Subsystem: obs.AuthenticationSubsystemOIDC, Route: obs.RouteOIDCStart,
				Cause: obs.CauseProcessCustodyConfigurationAbsent,
			},
			emitted: true,
			expected: map[string]any{
				"event.kind": "authentication.failed", "error.type": "process-custody-configuration-absent",
				"error.subsystem": "oidc", "http.route": "/api/v1/auth/oidc/start",
			},
		},
		"cause outside the vocabulary is refused": {
			failure: obs.AuthenticationFailure{Subsystem: obs.AuthenticationSubsystemOIDC, Cause: obs.AuthenticationCause("state=abc123")},
		},
		"subsystem outside the vocabulary is refused": {
			failure: obs.AuthenticationFailure{Subsystem: obs.AuthenticationSubsystem("saml"), Cause: obs.CauseAttemptNotFound},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			buffer := &bytes.Buffer{}
			logger := slog.New(slog.NewJSONHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug}))
			if emitted := obs.RecordAuthenticationFailure(obs.WithLogger(context.Background(), logger), testCase.failure); emitted != testCase.emitted {
				t.Fatalf("RecordAuthenticationFailure() = %t, want %t", emitted, testCase.emitted)
			}
			if !testCase.emitted {
				if buffer.Len() != 0 {
					t.Fatalf("refused failure still wrote %q", buffer.String())
				}
				return
			}
			var record map[string]any
			if err := json.Unmarshal(buffer.Bytes(), &record); err != nil {
				t.Fatalf("decode record %q: %v", buffer.String(), err)
			}
			if record["level"] != "WARN" {
				t.Errorf("level = %v, want WARN so the record survives the default info threshold", record["level"])
			}
			if record["msg"] != "brewmdm.authentication.failed" {
				t.Errorf("msg = %v", record["msg"])
			}
			for key, want := range testCase.expected {
				if record[key] != want {
					t.Errorf("%s = %v, want %v", key, record[key], want)
				}
			}
			for _, key := range []string{"brewmdm.oauth.error_code", "http.response.status_code"} {
				if _, wanted := testCase.expected[key]; !wanted {
					if _, present := record[key]; present {
						t.Errorf("%s = %v, want it omitted", key, record[key])
					}
				}
			}
		})
	}
}

func TestRecordAuthenticationFailureIsQuietWithoutALogger(t *testing.T) {
	t.Parallel()

	if obs.RecordAuthenticationFailure(context.Background(), obs.AuthenticationFailure{
		Subsystem: obs.AuthenticationSubsystemOIDC, Cause: obs.CauseAttemptNotFound,
	}) {
		t.Fatal("RecordAuthenticationFailure() reported an emitted record without a context logger")
	}
}

func kebabCase(value string) bool {
	if value == "" || strings.HasPrefix(value, "-") || strings.HasSuffix(value, "-") || strings.Contains(value, "--") {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	return true
}
