package enrol

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// The cookie name selects a tab. The provider still checks both the state
// and browser correlation in the domain of this exact attempt.
func webCookieName(state string) string {
	key := sha256.Sum256([]byte(state))
	return adeWebCookie + "-" + base64.RawURLEncoding.EncodeToString(key[:])
}

func (h *adeHTTPHandler) webAttemptRefusal(w http.ResponseWriter, r *http.Request, id uuid.UUID, reason string) {
	var ended string
	err := h.config.Pool.QueryRow(r.Context(), `SELECT CASE WHEN state IN ('started','authenticated') AND expires_at<=clock_timestamp() THEN 'expired'
 WHEN state='issued' THEN 'issued' ELSE coalesce(closed_reason,'') END FROM mdm_ade_sign_in_attempts WHERE id=$1`, id).Scan(&ended)
	if err == nil && ended != "" {
		reason = ended
	}
	webRefusal(w, r, http.StatusForbidden, reason)
}

func webRefusal(w http.ResponseWriter, r *http.Request, status int, reason string) {
	text := "Sign-in could not be verified. Restart enrolment and sign in again."
	switch reason {
	case "device-info":
		text = "Setup Assistant could not verify this device. Restart enrolment."
	case "assignment", "profile-changed":
		text = "The enrolment profile is unavailable or has changed. Ask your administrator to check its assignment."
	case "rate":
		text = "Too many sign-in attempts. Wait a minute and restart enrolment."
	case "capacity":
		text = "Other sign-ins are finishing. Try again shortly."
	case "binding":
		text = "This sign-in link does not match this browser. Restart enrolment."
	case "provider-cancelled":
		text = "Sign-in was cancelled. Restart enrolment to try again."
	case "another-issued":
		text = "Another sign-in completed enrolment on this device. Close this page."
	case "issued":
		text = "This sign-in has already completed. Close this page."
	case "newer-start":
		text = "A newer sign-in replaced this page. Continue on the newest page."
	case "expired":
		text = "This sign-in has expired. Restart enrolment."
	case "unavailable", "interrupted", "issuance-failed":
		text = "The server could not finish enrolment. Restart enrolment to try again."
	}
	obs.Logger(r.Context()).WarnContext(r.Context(), "ADE web sign-in refused", "reason", reason, "status", status)
	http.Error(w, text, status)
}
