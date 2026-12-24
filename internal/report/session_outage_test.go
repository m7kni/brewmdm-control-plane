package report

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type failingReportSessions struct{ err error }

func (sessions failingReportSessions) AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error) {
	return auth.Session{}, sessions.err
}

func TestReportRoutesKeepASessionWhenTheCheckCannotBeMade(t *testing.T) {
	t.Parallel()
	for want, sessionErr := range map[int]error{
		http.StatusUnauthorized:       auth.ErrSessionUnavailable,
		http.StatusServiceUnavailable: errors.New("session backend"),
	} {
		router := chi.NewRouter()
		if err := MountHTTPRoutes(router, HTTPConfig{
			Sessions: failingReportSessions{sessionErr}, Generator: contactTestGenerator{}, Limits: scheduleTestLimits(),
			Schedules: &ScheduleService{}, ExpectedOrigin: "https://control.example.test",
			GeneratedAt: func(*http.Request) (time.Time, error) { return time.Now(), nil },
		}); err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/report-schedules", nil))
		if response.Code != want {
			t.Errorf("session error %v answered %d, want %d", sessionErr, response.Code, want)
		}
	}
}
