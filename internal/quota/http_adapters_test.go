package quota

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestPostgresOwnerAuthorizerReestablishesGovernanceReadCapability(t *testing.T) {
	t.Parallel()
	harness := startQuotaHTTPAdapterSchema(t)
	ctx := context.Background()

	authorizer := NewPostgresOwnerAuthorizer(harness.ApplicationPool())
	for _, candidate := range []struct {
		role    string
		allowed bool
	}{
		{role: "owner", allowed: true},
		{role: "admin", allowed: true},
		{role: "operator", allowed: false},
		{role: "auditor", allowed: true},
	} {
		session := seedQuotaHTTPAdapterAuthority(ctx, t, harness, candidate.role)
		allowed, err := authorizer.AuthorizeOwner(ctx, session)
		if err != nil || allowed != candidate.allowed {
			t.Fatalf("%s GovernanceRead authorization = allowed %t err %v, want %t", candidate.role, allowed, err, candidate.allowed)
		}
	}

	session := seedQuotaHTTPAdapterAuthority(ctx, t, harness, "owner")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, session.ID); err != nil {
		t.Fatalf("revoke session: %v", err)
	}
	allowed, err := authorizer.AuthorizeOwner(ctx, session)
	if err != nil || allowed {
		t.Fatalf("revoked session authorization = allowed %t err %v", allowed, err)
	}
}

func TestPostgresOwnerAuthorizerFailsClosedForInvalidOrUnavailableAuthority(t *testing.T) {
	t.Parallel()

	if allowed, err := NewPostgresOwnerAuthorizer(nil).AuthorizeOwner(context.Background(), quotaHTTPTestSession()); err == nil || allowed {
		t.Fatalf("nil pool authorization = allowed %t err %v", allowed, err)
	}
	if allowed, err := (&PostgresOwnerAuthorizer{}).AuthorizeOwner(context.Background(), auth.Session{}); err == nil || allowed {
		t.Fatalf("unavailable authorizer = allowed %t err %v", allowed, err)
	}
}

func TestPostgresAdmissionQuotaStatusReaderProjectsOnlyMountedNonNumericSurfaces(t *testing.T) {
	t.Parallel()
	harness := startQuotaHTTPAdapterSchema(t)
	ctx := context.Background()
	session := seedQuotaHTTPAdapterOwner(ctx, t, harness)

	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO admission_global_quota_buckets (
    bucket_name, available_tokens, refilled_at, cooldown_until
) VALUES ($1, 0, clock_timestamp(), clock_timestamp() + interval '1 hour')`, string(BucketOIDCAuthorizationStartGlobal)); err != nil {
		t.Fatalf("seed start cooldown quota: %v", err)
	}
	reader, err := NewPostgresAdmissionQuotaStatusReader(harness.ApplicationPool())
	if err != nil {
		t.Fatalf("new quota status reader: %v", err)
	}
	view, err := reader.AdmissionQuotaStatus(ctx, session)
	if err != nil {
		t.Fatalf("read quota status: %v", err)
	}
	if !validAdmissionQuotaStatusView(view) {
		t.Fatalf("status view was not a closed UI projection: %#v", view)
	}
	if item := view.Items[0]; item.Surface != AdmissionQuotaSurfaceOIDCAuthorization || item.State != AdmissionQuotaStateCooldown || item.RetryAt == nil {
		t.Fatalf("OIDC status = %#v", item)
	}
}

func TestPostgresAdmissionQuotaStatusReaderRejectsUnavailableDependencies(t *testing.T) {
	t.Parallel()

	if reader, err := NewPostgresAdmissionQuotaStatusReader(nil); err == nil || reader != nil {
		t.Fatalf("nil pool reader = %#v err %v", reader, err)
	}
	reader := &PostgresAdmissionQuotaStatusReader{}
	if _, err := reader.AdmissionQuotaStatus(context.Background(), quotaHTTPTestSession()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable reader error = %v", err)
	}
}

func seedQuotaHTTPAdapterOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	return seedQuotaHTTPAdapterAuthority(ctx, t, harness, "owner")
}

func seedQuotaHTTPAdapterAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	tokenDigest := sha256.Sum256([]byte("quota-http-session-token-" + sessionID.String()))
	csrfDigest := sha256.Sum256([]byte("quota-http-session-csrf-" + sessionID.String()))
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed %s user: %v", role, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (
    id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at,
    last_seen_at, idle_expires_at, absolute_expires_at
) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(),
    clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed Owner session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: auth.GeneralSession}
}

func startQuotaHTTPAdapterSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}
