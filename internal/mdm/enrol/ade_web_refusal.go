package enrol

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"time"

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
	var deadline *time.Time
	err := h.config.Pool.QueryRow(r.Context(), `SELECT CASE WHEN state IN ('started','authenticated') AND expires_at<=clock_timestamp() THEN 'expired'
 WHEN state='issued' THEN 'issued' ELSE coalesce(closed_reason,'') END,
 (SELECT max(p.pending_deadline) FROM mdm_ade_enrolment_bridges b
 JOIN mdm_ade_profile_provenance p USING(challenge_sha256)
 WHERE b.server_id=a.server_id AND b.serial_number=a.serial_number AND b.claimed_udid=a.claimed_udid
 AND b.state IN ('reserved','authenticated') AND p.pending_deadline>clock_timestamp())
 FROM mdm_ade_sign_in_attempts a WHERE a.id=$1`, id).Scan(&ended, &deadline)
	if err == nil && ended != "" {
		reason = ended
	}
	if err == nil && deadline != nil && (reason == "issuance-failed" || reason == "issued" || reason == "another-issued") {
		// Round up to avoid sending a person back before expiry.
		when := deadline.UTC().Add(time.Second - time.Nanosecond).Format("2006-01-02 15:04:05 UTC")
		text := "A profile has already been issued for this device. "
		if reason == "another-issued" {
			text = "Another sign-in was issued the profile for this device. "
		}
		writeWebRefusal(w, r, http.StatusForbidden, reason, text+"If the download was lost, restart enrolment after "+when+". Your administrator can check the pending enrolment and profile assignment now.")
		return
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
	writeWebRefusal(w, r, status, reason, text)
}

func writeWebRefusal(w http.ResponseWriter, r *http.Request, status int, reason, text string) {
	obs.Logger(r.Context()).WarnContext(r.Context(), "ADE web sign-in refused", "reason", reason, "status", status)
	http.Error(w, text, status)
}
