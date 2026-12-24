package oidc

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

type verifiedIdentityClaims struct {
	Nonce           string          `json:"nonce"`
	AuthorizedParty string          `json:"azp"`
	IssuedAt        json.RawMessage `json:"iat"`
	AuthTime        json.RawMessage `json:"auth_time"`
}

type verifiedIdentity struct {
	identity  Identity
	expiresAt time.Time
	display   *oidcDisplayPayload
	// contact carries the true-verified address for the existing display and
	// preassignment paths. Report delivery classifies the raw payload separately.
	contact *oidcDisplayPayload
	// authTime is the provider's auth_time claim: when the user last actively
	// authenticated. Zero when the claim is absent or not a valid NumericDate.
	// Sign-in ignores it; identity-provider step-up requires it (#1550 AC6).
	authTime time.Time
	// payload is the verified token's claim set. It is read for emergency
	// entitlement and report-contact projection, never logged or stored.
	payload json.RawMessage
}

// verifyIDToken is the only constructor for an authenticated OIDC identity.
// Signature, issuer, audience, expiry, and nbf are verified by go-oidc with
// every skip option left false; the remaining caller-owned claims are then
// checked against the exact ceremony and PostgreSQL-supplied time.
func (service *Service) verifyIDToken(ctx context.Context, connection Connection, expectedNonce, rawIDToken string, now time.Time) (verifiedIdentity, error) {
	if ctx == nil || !validVerificationConnection(connection) || expectedNonce == "" || rawIDToken == "" || now.IsZero() {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenVerificationInputsInvalid)
	}
	keySet, err := service.cachedRemoteKeySet(connection)
	if err != nil {
		return verifiedIdentity{}, err
	}
	verifier := coreoidc.NewVerifier(connection.Issuer, keySet, &coreoidc.Config{
		ClientID: connection.ClientID,
		Now:      func() time.Time { return now },
	})
	// go-oidc's error text can quote issuer, audience and claim values, so the
	// error itself is never logged - only which of these branches refused.
	token, err := verifier.Verify(ctx, rawIDToken)
	if err != nil || token == nil {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenVerificationFailed)
	}
	if token.Issuer != connection.Issuer {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenIssuerMismatch)
	}
	if token.Subject == "" {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenSubjectMissing)
	}
	var claims verifiedIdentityClaims
	if err := token.Claims(&claims); err != nil {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenClaimsUnreadable)
	}
	if !sameSecretString(claims.Nonce, expectedNonce) {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenNonceMismatch)
	}
	issuedAt, ok := parseNumericDate(claims.IssuedAt)
	if !ok || issuedAt.After(now) {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenIssuedAtInvalid)
	}
	if claims.AuthorizedParty != "" && !sameSecretString(claims.AuthorizedParty, connection.ClientID) {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenAuthorizedPartyMismatch)
	}
	if len(token.Audience) > 1 && !sameSecretString(claims.AuthorizedParty, connection.ClientID) {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenAudienceUnresolved)
	}
	if !strictlyBeforeTokenExpiry(now, token.Expiry) {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenExpired)
	}
	var payload json.RawMessage
	if err := token.Claims(&payload); err != nil {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenClaimsUnreadable)
	}
	verified := verifiedIdentity{
		identity:  Identity{Issuer: token.Issuer, Subject: token.Subject},
		expiresAt: token.Expiry.UTC(),
		payload:   payload,
	}
	if authTime, ok := parseNumericDate(claims.AuthTime); ok {
		verified.authTime = authTime
	}
	if service.fixtureDisplayCipher != nil {
		// Parse optional data only after verification, and never let it decide
		// whether the authentication claims are valid.
		verified.display = &oidcDisplayPayload{}
		if err := token.Claims(verified.display); err != nil {
			*verified.display = oidcDisplayPayload{}
		}
	}
	if service.startupBinding != nil && service.contactCipher != nil {
		verified.contact = &oidcDisplayPayload{}
		if err := token.Claims(verified.contact); err != nil {
			*verified.contact = oidcDisplayPayload{}
		}
	}
	return verified, nil
}

func strictlyBeforeTokenExpiry(now, expiresAt time.Time) bool {
	return !now.IsZero() && !expiresAt.IsZero() && now.Before(expiresAt)
}

func validVerificationConnection(connection Connection) bool {
	return validPersistedConnectionConfig(connection)
}

func parseNumericDate(raw json.RawMessage) (time.Time, bool) {
	if len(raw) == 0 || bytes.HasPrefix(bytes.TrimSpace(raw), []byte{'"'}) {
		return time.Time{}, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return time.Time{}, false
	}
	number, ok := value.(json.Number)
	if !ok {
		return time.Time{}, false
	}
	seconds, err := number.Int64()
	if err != nil || seconds < 1 {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0).UTC(), true
}

func sameSecretString(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
