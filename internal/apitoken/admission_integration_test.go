package apitoken_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type admissionEntry struct {
	use   func(context.Context, *apitoken.Service, *pgxpool.Pool, string) error
	name  string
	scope apitoken.Scope
}

func admissionEntries() []admissionEntry {
	return []admissionEntry{
		{name: "Authorize", scope: apitoken.FleetConfigExport, use: func(ctx context.Context, service *apitoken.Service, _ *pgxpool.Pool, secret string) error {
			_, err := service.Authorize(ctx, secret, apitoken.FleetConfigExport)
			return err
		}},
		{name: "AdmitFleetReadExport", scope: apitoken.FleetConfigExport, use: func(ctx context.Context, service *apitoken.Service, _ *pgxpool.Pool, secret string) error {
			_, err := service.AdmitFleetRead(ctx, secret, apitoken.FleetConfigExport)
			return err
		}},
		{name: "AdmitFleetReadPlan", scope: apitoken.FleetConfigPlan, use: func(ctx context.Context, service *apitoken.Service, _ *pgxpool.Pool, secret string) error {
			_, err := service.AdmitFleetRead(ctx, secret, apitoken.FleetConfigPlan)
			return err
		}},
		{name: "AdmitAgent", scope: apitoken.AgentOperations, use: func(ctx context.Context, service *apitoken.Service, _ *pgxpool.Pool, secret string) error {
			_, err := service.AdmitAgent(ctx, secret, "GET /api/v1/dashboard")
			return err
		}},
		{name: "PreflightApply", scope: apitoken.FleetConfigApply, use: func(ctx context.Context, service *apitoken.Service, _ *pgxpool.Pool, secret string) error {
			return service.PreflightApply(ctx, secret)
		}},
		{name: "AdmitApply", scope: apitoken.FleetConfigApply, use: func(ctx context.Context, service *apitoken.Service, _ *pgxpool.Pool, secret string) error {
			_, err := service.AdmitApply(ctx, secret)
			return err
		}},
		{name: "AuthorizeInTx", scope: apitoken.FleetConfigApply, use: func(ctx context.Context, service *apitoken.Service, pool *pgxpool.Pool, secret string) error {
			tx, err := pool.Begin(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = service.AuthorizeInTx(ctx, tx, secret, apitoken.FleetConfigApply)
			return err
		}},
	}
}

func startAdmissionHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	names, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range names {
		if !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + entry.Name()) // #nosec G304 -- committed schema fragment names.
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedAdmissionOwner(ctx context.Context, t *testing.T, pool *pgxpool.Pool) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, string(authz.Owner)); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("admission-session:"+sessionID.String())), sha256.Sum256([]byte("admission-csrf:"+sessionID.String()))
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,$5,$6,$7)`, sessionID, userID, token[:], csrf[:], now, now.Add(time.Hour), now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

func unknownPresentation(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return "bmdm_" + base64.RawURLEncoding.EncodeToString(raw)
}

func mintAdmission(ctx context.Context, t *testing.T, service *apitoken.Service, session auth.Session, scope apitoken.Scope) apitoken.Minted {
	t.Helper()
	minted, err := service.Mint(ctx, session, apitoken.MintInput{Name: "admission-" + uuid.NewString(), Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatalf("mint %s: %v", scope, err)
	}
	return minted
}

func newAdmissionService(t *testing.T, pool *pgxpool.Pool, boundary int) *apitoken.Service {
	t.Helper()
	service, err := apitoken.NewServiceWithLimits(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute}, apitoken.RateLimit{Requests: boundary, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func exhaustBoundary(ctx context.Context, t *testing.T, service *apitoken.Service, requests int) {
	t.Helper()
	for range requests {
		if _, err := service.Authorize(ctx, unknownPresentation(t), apitoken.FleetConfigExport); !errors.Is(err, apitoken.ErrUnauthorized) {
			t.Fatalf("unknown presentation inside window: %v", err)
		}
	}
	if _, err := service.Authorize(ctx, unknownPresentation(t), apitoken.FleetConfigExport); !errors.As(err, new(*apitoken.RateLimitedError)) {
		t.Fatalf("unknown presentation past window: %v", err)
	}
}

func TestAuthorisedUseDoesNotSpendTheBoundaryWindow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAdmissionHarness(t)
	pool := harness.ApplicationPool()
	session := seedAdmissionOwner(ctx, t, pool)
	for _, entry := range admissionEntries() {
		t.Run(entry.name, func(t *testing.T) {
			service := newAdmissionService(t, pool, 2)
			minted := mintAdmission(ctx, t, service, session, entry.scope)
			for range 5 {
				if err := entry.use(ctx, service, pool, minted.Secret); err != nil {
					t.Fatalf("authorised use: %v", err)
				}
			}
			exhaustBoundary(ctx, t, service, 2)
		})
	}
}

func TestRecentlyResolvedTokenStaysAdmittedWhileWindowIsExhausted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAdmissionHarness(t)
	pool := harness.ApplicationPool()
	session := seedAdmissionOwner(ctx, t, pool)
	for _, entry := range admissionEntries() {
		t.Run(entry.name, func(t *testing.T) {
			service := newAdmissionService(t, pool, 2)
			recent := mintAdmission(ctx, t, service, session, entry.scope)
			cold := mintAdmission(ctx, t, service, session, entry.scope)
			if err := entry.use(ctx, service, pool, recent.Secret); err != nil {
				t.Fatal(err)
			}
			exhaustBoundary(ctx, t, service, 2)
			if err := entry.use(ctx, service, pool, recent.Secret); err != nil {
				t.Fatalf("recent token while exhausted: %v", err)
			}
			if err := entry.use(ctx, service, pool, cold.Secret); !errors.As(err, new(*apitoken.RateLimitedError)) {
				t.Fatalf("cold token while exhausted: %v, want the accepted one-window refusal", err)
			}
		})
	}
}

func TestDurableAuthorisationStillRefusesARecentToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAdmissionHarness(t)
	pool := harness.ApplicationPool()
	session := seedAdmissionOwner(ctx, t, pool)
	for _, entry := range admissionEntries() {
		t.Run(entry.name+"/revoked", func(t *testing.T) {
			service := newAdmissionService(t, pool, 2)
			minted := mintAdmission(ctx, t, service, session, entry.scope)
			if err := entry.use(ctx, service, pool, minted.Secret); err != nil {
				t.Fatal(err)
			}
			exhaustBoundary(ctx, t, service, 2)
			if err := service.Revoke(ctx, session, minted.Token.ID); err != nil {
				t.Fatal(err)
			}
			if err := entry.use(ctx, service, pool, minted.Secret); !errors.Is(err, apitoken.ErrUnauthorized) {
				t.Fatalf("revoked recent token: %v, want the durable refusal", err)
			}
			if err := entry.use(ctx, service, pool, minted.Secret); !errors.As(err, new(*apitoken.RateLimitedError)) {
				t.Fatalf("revoked token after leaving the set: %v, want limited before lookup", err)
			}
		})
	}
	t.Run("AdmitFleetRead/scope", func(t *testing.T) {
		service := newAdmissionService(t, pool, 2)
		minted := mintAdmission(ctx, t, service, session, apitoken.FleetConfigExport)
		if _, err := service.AdmitFleetRead(ctx, minted.Secret, apitoken.FleetConfigExport); err != nil {
			t.Fatal(err)
		}
		if _, err := service.AdmitFleetRead(ctx, minted.Secret, apitoken.FleetConfigPlan); !errors.Is(err, apitoken.ErrForbidden) {
			t.Fatalf("recent token without the scope: %v", err)
		}
		if _, err := service.Authorize(ctx, unknownPresentation(t), apitoken.FleetConfigExport); !errors.Is(err, apitoken.ErrUnauthorized) {
			t.Fatalf("second unit: %v", err)
		}
		if _, err := service.AdmitFleetRead(ctx, minted.Secret, apitoken.FleetConfigExport); !errors.As(err, new(*apitoken.RateLimitedError)) {
			t.Fatalf("refused token kept its admission: %v", err)
		}
	})
	t.Run("AdmitAgent/scope", func(t *testing.T) {
		service := newAdmissionService(t, pool, 1)
		minted := mintAdmission(ctx, t, service, session, apitoken.FleetConfigExport)
		if _, err := service.AdmitAgent(ctx, minted.Secret, "GET /api/v1/dashboard"); !errors.Is(err, apitoken.ErrForbidden) {
			t.Fatalf("token without the agent scope: %v", err)
		}
		if _, err := service.AdmitAgent(ctx, minted.Secret, "GET /api/v1/dashboard"); !errors.As(err, new(*apitoken.RateLimitedError)) {
			t.Fatalf("forbidden token was not charged: %v", err)
		}
	})
}

func TestJunkIsLimitedPerSourceOnFleetReadAndAgentAdmission(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAdmissionHarness(t)
	pool := harness.ApplicationPool()
	session := seedAdmissionOwner(ctx, t, pool)
	flooding := apitoken.WithTrustedSource(ctx, netip.MustParseAddr("203.0.113.10"))
	other := apitoken.WithTrustedSource(ctx, netip.MustParseAddr("203.0.113.11"))
	for _, entry := range admissionEntries() {
		if entry.name != "AdmitFleetReadExport" && entry.name != "AdmitAgent" {
			continue
		}
		t.Run(entry.name, func(t *testing.T) {
			service := newAdmissionService(t, pool, 10) // Each source holds two units.
			cold := mintAdmission(ctx, t, service, session, entry.scope)
			for range 2 {
				if err := entry.use(flooding, service, pool, unknownPresentation(t)); !errors.Is(err, apitoken.ErrUnauthorized) {
					t.Fatalf("junk inside the source share: %v", err)
				}
			}
			for range 20 {
				if err := entry.use(flooding, service, pool, unknownPresentation(t)); !errors.As(err, new(*apitoken.RateLimitedError)) {
					t.Fatalf("junk past the source share: %v", err)
				}
			}
			if err := entry.use(other, service, pool, cold.Secret); err != nil {
				t.Fatalf("valid token from another source during the flood: %v", err)
			}
		})
	}
}
