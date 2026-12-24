package mdmreadsuite

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
)

func TestDashboardAuthorityRecheckDistinguishesDenialFromDependencyFailure(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	pool := f.h.ApplicationPool()
	sessions := auth.NewStore(pool)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	mount := func(sessions httpapi.OwnerEnrollmentSessions, readPool *pgxpool.Pool) http.Handler {
		t.Helper()
		router := chi.NewRouter()
		if err := httpapi.MountOwnerDashboardRoutes(router, httpapi.OwnerDashboardRoutesConfig{
			Sessions: sessions, Reads: ownerread.NewService(readPool, limits.PageItems, limits.ResponseBytes),
			ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: limits.ResponseBytes,
		}); err != nil {
			t.Fatal(err)
		}
		return router
	}
	const dashboard = "/api/v1/dashboard"
	f.router = mount(sessions, pool)
	if response := f.get(dashboard, nil); response.Code != http.StatusOK {
		t.Fatalf("healthy admitted Dashboard read = %d %s", response.Code, response.Body)
	}

	// Only the read pool loses sight of application tables. It can still
	// begin a read transaction and read the database clock; browser admission
	// and CSRF still use the healthy store and the same live session.
	trace := &dashboardRecheckTrace{}
	config := pool.Config()
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog"
	config.ConnConfig.Tracer = trace
	readPool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readPool.Close)
	f.router = mount(sessions, readPool)
	response := f.get(dashboard, nil)
	if !trace.failed {
		t.Fatal("fixture did not witness a PostgreSQL principal lookup failure inside the read transaction")
	}
	var failure struct {
		Error, Cause string
		Retryable    bool
	}
	if response.Code != http.StatusServiceUnavailable || json.Unmarshal(response.Body.Bytes(), &failure) != nil ||
		failure.Error != "unavailable" || !failure.Retryable || failure.Cause != "A required service is unavailable." {
		t.Errorf("Dashboard authority dependency = %d %s; want retryable 503 unavailable", response.Code, response.Body)
	}

	for _, test := range []struct{ name, change string }{
		{"expired after admission", `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`},
		{"revoked after admission", `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`},
	} {
		t.Run(test.name, func(t *testing.T) {
			afterAdmission := ownerEnrollmentSessionAuthorizerFunc(func(ctx context.Context, token, csrf []byte, scope authz.SessionScope) (auth.Session, error) {
				session, err := sessions.AuthorizeSession(ctx, token, csrf, scope)
				if err != nil {
					t.Fatalf("browser admission failed before the fixture change: %v", err)
				}
				if _, err := f.h.MigrationPool().Exec(f.ctx, test.change, session.ID); err != nil {
					t.Fatal(err)
				}
				return session, nil
			})
			f.router = mount(afterAdmission, pool)
			response := f.get(dashboard, nil)
			var denial struct {
				Error     string
				Retryable bool
			}
			if response.Code != http.StatusForbidden || json.Unmarshal(response.Body.Bytes(), &denial) != nil || denial.Error != "forbidden" || denial.Retryable {
				t.Fatalf("Dashboard authority lost = %d %s; want non-retryable 403 forbidden", response.Code, response.Body)
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET idle_expires_at=absolute_expires_at, revoked_at=NULL WHERE id=$1`, f.session.ID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type dashboardRecheckTrace struct{ failed bool }
type dashboardPrincipalQueryKey struct{}

func (*dashboardRecheckTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if conn.PgConn().TxStatus() == 'T' && strings.Contains(data.SQL, "FROM sessions AS session") {
		return context.WithValue(ctx, dashboardPrincipalQueryKey{}, true)
	}
	return ctx
}

func (trace *dashboardRecheckTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if ctx.Value(dashboardPrincipalQueryKey{}) == true {
		var pgErr *pgconn.PgError
		trace.failed = errors.As(data.Err, &pgErr) && pgErr.Code == "42P01" // undefined_table
	}
}
