package accessread

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// A verified OIDC report contact is never the user's login address: Access
// neither fails on it nor advertises email sign-in for it (#1667).
func TestAccessReadIgnoresVerifiedOIDCContacts(t *testing.T) {
	t.Parallel()
	harness := startAccessReadSchema(t)
	ctx := context.Background()
	owner := seedAccessReadSession(ctx, t, harness, "owner", time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC))
	user := seedAccessReadUser(ctx, t, harness, "operator", "active", time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC), nil)
	pool := harness.ApplicationPool()
	var identity uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id) SELECT id, issuer, 'access-subject', $1::uuid FROM oidc_connections WHERE state='active' RETURNING id`, user).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	index := sha256.Sum256([]byte("access-contact"))
	if _, err := pool.Exec(ctx, `INSERT INTO user_email_identities (id, user_id, blind_index_version, blind_index, nonce, ciphertext, tag, state, source, oidc_identity_id) VALUES (gen_random_uuid(), $1, 1, $2, $3, $4, $5, 'verified', 'oidc', $6)`, user, index[:], make([]byte, 12), []byte("ciphertext"), make([]byte, 16), identity); err != nil {
		t.Fatal(err)
	}
	page, err := NewService(pool, 10).ListUsers(ctx, owner, "")
	if err != nil {
		t.Fatalf("ListUsers with a verified contact: %v", err)
	}
	for _, item := range page.Items {
		if item.ID == user && (item.Email != nil || slices.Contains(item.SignInMethods, "email")) {
			t.Fatalf("a verified contact was projected as a login address: %#v", item)
		}
	}

	// An older active login address stays the one Access shows: a verified or
	// retired contact is newer, and neither hides nor replaces it.
	local := sha256.Sum256([]byte("access-login"))
	if _, err := pool.Exec(ctx, `INSERT INTO user_email_identities (id, user_id, blind_index_version, blind_index, nonce, ciphertext, tag, state, created_at) VALUES (gen_random_uuid(), $1, 1, $2, $3, $4, $5, 'active', clock_timestamp() - interval '1 year')`, user, local[:], make([]byte, 12), []byte("login"), make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"verified", "disabled"} {
		if _, err := pool.Exec(ctx, `UPDATE user_email_identities SET state=$2, disabled_at=CASE WHEN $2='disabled' THEN clock_timestamp() END WHERE user_id=$1 AND source='oidc'`, user, state); err != nil {
			t.Fatal(err)
		}
		service := NewService(pool, 10)
		if err := service.SetEmailIdentityCustody(loginAddressCustody{}); err != nil {
			t.Fatal(err)
		}
		page, err := service.ListUsers(ctx, owner, "")
		if err != nil {
			t.Fatalf("ListUsers with a %s contact: %v", state, err)
		}
		found := false
		for _, item := range page.Items {
			if item.ID != user {
				continue
			}
			found = true
			if !slices.Contains(item.SignInMethods, "email") || item.Email == nil || *item.Email != "login@example.test" {
				t.Fatalf("a %s contact hid the active login address: methods %v email %v", state, item.SignInMethods, item.Email)
			}
		}
		if !found {
			t.Fatal("the user is missing")
		}
	}
}

// loginAddressCustody opens only the login address's ciphertext.
type loginAddressCustody struct{}

func (loginAddressCustody) OpenEmailIdentity(_ context.Context, _ string, sealed brewcrypto.SealedEmailIdentity) ([]byte, error) {
	if string(sealed.Ciphertext) != "login" {
		return nil, errors.New("a contact was opened as a login address")
	}
	return []byte("login@example.test"), nil
}
