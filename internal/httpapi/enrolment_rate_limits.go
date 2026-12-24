package httpapi

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/clientaddr"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/accountdriven"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

// newACMEAdmission bounds how often a client may make the ACME requests that
// write a row before anything about their sender is known. One admission
// covers both issuers, which share their nonce and account tables.
func newACMEAdmission() func(http.Handler) http.Handler {
	limits := clientaddr.EnrolmentLimits
	requests := clientaddr.NewBudget(limits.ACMERequests)
	accounts := clientaddr.NewBudget(limits.ACMEAccounts)
	orders := clientaddr.NewBudget(limits.ACMEOrders)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The directory is a fixed document.
			if r.Method == http.MethodGet && (r.URL.Path == "/mdm/v1/acme/directory" || r.URL.Path == enrol.ServiceACMEPath+"directory") {
				next.ServeHTTP(w, r)
				return
			}
			now := time.Now()
			wait, admitted := requests.Take(r.RemoteAddr, now)
			switch {
			case !admitted:
			case strings.HasSuffix(r.URL.Path, "/new-account"):
				wait, admitted = accounts.Take(r.RemoteAddr, now)
			case strings.HasSuffix(r.URL.Path, "/new-order"):
				wait, admitted = orders.Take(r.RemoteAddr, now)
			}
			if !admitted {
				enrol.ACMERateLimited(w, wait)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// newAccountDrivenAdmission bounds how often a client may start or continue an
// account-driven enrolment. It answers before the request is read, so that a
// refusal costs no signature check, no row and no audit event.
func newAccountDrivenAdmission(next http.Handler) http.Handler {
	limits := clientaddr.EnrolmentLimits
	requests := clientaddr.NewBudget(limits.AccountDrivenRequests)
	starts := clientaddr.NewBudget(limits.AccountDrivenStarts)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		wait, admitted := requests.Take(r.RemoteAddr, now)
		// A device returns with a bearer. Without one it asks for a new start.
		if admitted && r.URL.Path == accountdriven.EnrollmentPath && len(r.Header.Values("Authorization")) == 0 {
			wait, admitted = starts.Take(r.RemoteAddr, now)
		}
		if !admitted {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
