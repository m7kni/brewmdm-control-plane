package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type acceptingBrowserSessions struct{}

func (acceptingBrowserSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{ID: "760bc28a-74c1-44ae-98c0-5b345fa8c56e", UserID: "7fa55824-4251-4bd9-99a8-e087c293e474", Scope: auth.GeneralSession}, nil
}

// The session itself is good, but reading its authority fails: that is not a
// sign-out.
func TestReportSessionsReportADatabaseFailureAsAnOutage(t *testing.T) {
	t.Parallel()
	pool, err := pgxpool.New(t.Context(), "postgres://unused@127.0.0.1:1/unused")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	sessions, err := NewReportBrowserSessions(acceptingBrowserSessions{}, pool)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	addOwnerWaveTwoCredentials(request)
	if _, err := sessions.AuthorizeReportRequest(request, authz.AuditRead); !auth.SessionOutage(err) {
		t.Fatalf("err = %v, want an outage", err)
	}
}

func TestReportSessionRoutesAnswerUnavailableDuringAnOutage(t *testing.T) {
	t.Parallel()
	for want, sessionErr := range map[int]error{
		http.StatusUnauthorized:       auth.ErrSessionUnavailable,
		http.StatusServiceUnavailable: errors.New("session backend"),
	} {
		router := commandAnalyticsReadTestRouter(t, &commandAnalyticsReadSessionStub{err: sessionErr}, &commandAnalyticsReadStub{})
		if response := serveAnalyticsRead(router, "/api/v1/command-analytics/fleet"); response.Code != want {
			t.Errorf("session error %v answered %d, want %d", sessionErr, response.Code, want)
		}
		elevation := httptest.NewRecorder()
		writeBrowserSessionFailure(elevation, sessionErr)
		if elevation.Code != want {
			t.Errorf("session elevation answered %d for %v, want %d", elevation.Code, sessionErr, want)
		}
	}
}
