package accessread

import (
	"context"
	strictjson "encoding/json/v2"
	"time"

	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// SSOProfile is provider-supplied presentation data, not account authority.
type SSOProfile struct {
	Name       *string   `json:"name"`
	Email      *string   `json:"email"`
	RecordedAt time.Time `json:"recordedAt"`
}

// SetSSOProfileCustody attaches the existing instance custody at startup.
func (service *Service) SetSSOProfileCustody(cipher *brewcrypto.TxCipherFactory) error {
	if service == nil || cipher == nil || service.ssoProfiles != nil {
		return ErrUnavailable
	}
	service.ssoProfiles = cipher
	return nil
}

// ssoProfile runs inside the already authorised People read. A missing or
// unreadable snapshot leaves the optional field null, not the page unavailable.
func (service *Service) ssoProfile(ctx context.Context, tx pgx.Tx, userID string) *SSOProfile {
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		return nil
	}
	defer func() { _ = savepoint.Rollback(ctx) }()
	binding := brewcrypto.OIDCDisplayContext{UserID: userID}
	var sealed brewcrypto.SealedOIDCDisplay
	var recordedAt time.Time
	err = savepoint.QueryRow(ctx, `
SELECT i.id::text, i.connection_id::text, i.issuer, i.subject, s.nonce, s.ciphertext, s.tag, s.recorded_at
FROM oidc_display_snapshots s
JOIN oidc_identities i ON i.id=s.oidc_identity_id AND i.user_id=s.user_id AND i.state='active'
JOIN oidc_connections c ON c.id=i.connection_id AND c.issuer=i.issuer AND c.state='active'
WHERE s.user_id=$1
ORDER BY s.recorded_at DESC, i.id DESC
LIMIT 1`, userID).Scan(&binding.IdentityID, &binding.ConnectionID, &binding.Issuer, &binding.Subject, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag, &recordedAt)
	if err != nil {
		return nil
	}
	plain, err := service.ssoProfiles.OpenOIDCDisplayInTx(ctx, savepoint, binding, sealed)
	if err != nil {
		return nil
	}
	defer clear(plain)
	var claims struct {
		Name          *string `json:"name"`
		Email         *string `json:"email"`
		EmailVerified *bool   `json:"emailVerified"`
	}
	if strictjson.Unmarshal(plain, &claims) != nil || recordedAt.IsZero() {
		return nil
	}
	if claims.EmailVerified == nil || !*claims.EmailVerified {
		claims.Email = nil
	}
	if savepoint.Commit(ctx) != nil || (claims.Name == nil && claims.Email == nil) {
		return nil
	}
	return &SSOProfile{Name: claims.Name, Email: claims.Email, RecordedAt: recordedAt.UTC()}
}
