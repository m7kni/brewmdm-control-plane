package httpapi

import (
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// BackgroundPollHeader marks a timer-driven console read. Sent as exactly one
// value of "1" on a GET, it stops that request sliding the idle session expiry.
const BackgroundPollHeader = "X-BrewMDM-Background"

// backgroundPollMiddleware applies at the router so every session authority on
// every route honours the mark. The header can only reduce renewal: any other
// method, value or repetition is an ordinary renewing request, and every
// authorization check still runs.
func backgroundPollMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet && exactSingletonHeader(request, BackgroundPollHeader, "1") {
			request = request.WithContext(auth.WithoutSessionRenewal(request.Context()))
		}
		next.ServeHTTP(writer, request)
	})
}
