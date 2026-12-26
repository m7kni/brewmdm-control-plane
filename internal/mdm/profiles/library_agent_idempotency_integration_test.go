package profiles

import (
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

// TestLibraryIdempotencyKeysAreScopedToTheAgentCredential gives two credentials
// of one issuer the same Idempotency-Key for different files. Each import must
// store its own file, and a retry by the same credential must land on the row
// it already stored.
func TestLibraryIdempotencyKeysAreScopedToTheAgentCredential(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := t.Context()
	pool := harness.ApplicationPool()
	issuer := uuid.New()
	if _, err := rolefixture.Create(ctx, pool, rolefixture.RoleSpec{UserID: issuer, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	testdb.EnsureIdentity(ctx, t, pool, issuer)
	credential := func() uuid.UUID {
		id := uuid.New()
		digest := sha256.Sum256(id[:])
		for _, step := range []string{
			`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'library key fixture',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`,
			`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`,
		} {
			args := []any{id, digest[:], issuer}
			if strings.Contains(step, "api_token_scopes") {
				args = args[:1]
			}
			if _, err := pool.Exec(ctx, step, args...); err != nil {
				t.Fatalf("seed credential: %v", err)
			}
		}
		return id
	}
	session := func(credential uuid.UUID) auth.Session {
		use := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'profile-upload',clock_timestamp())`, use, issuer, credential); err != nil {
			t.Fatalf("seed use: %v", err)
		}
		return auth.Session{UserID: issuer.String(), AgentGrant: &auth.AgentGrant{TokenID: credential, UseID: use, Capability: authz.OperationsCreate}}
	}
	service, err := NewService(NewPostgresStore(pool, audit.NewPostgresAppender(), RoutingConfig{}), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	other := strings.NewReplacer("com.example.profile", "com.example.other-profile", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc").Replace(validProfileXML())
	const key = "shared-library-key-0001"
	first, second := credential(), credential()
	stored, err := service.Import(ctx, session(first), []byte(validProfileXML()), key)
	if err != nil {
		t.Fatalf("first credential import: %v", err)
	}
	foreign, err := service.Import(ctx, session(second), []byte(other), key)
	if err != nil {
		t.Fatalf("second credential reusing the key: %v", err)
	}
	if foreign.ProfileID == stored.ProfileID {
		t.Fatalf("two credentials shared one stored profile %s through the same key", stored.ProfileID)
	}
	retried, err := service.Import(ctx, session(first), []byte(validProfileXML()), key)
	if err != nil || retried.ProfileID != stored.ProfileID {
		t.Fatalf("retry by the same credential = %+v, %v; want %s", retried, err, stored.ProfileID)
	}
}
