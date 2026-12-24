package mdm

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"sync/atomic"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

type checkInKey struct{}

// The handler records only proof obtained on this request. A claimed channel,
// the CMS certificate before verification and forwarded headers prove nothing.
type checkInProof struct {
	signer *x509.Certificate
	reason string
}

func checkInObservation(r *http.Request) *checkInProof {
	proof, _ := r.Context().Value(checkInKey{}).(*checkInProof)
	return proof
}

// CertificateRefused distinguishes an issuance refusal from a later 4xx.
// It cannot supply a signer or change the authentication verdict.
func CertificateRefused(r *http.Request) {
	if proof := checkInObservation(r); proof != nil {
		proof.reason = "certificate"
	}
}

// IgnoreCheckInOutcome leaves existing evidence unchanged for expected
// protocol replies and failures acknowledged to prevent device retries.
func IgnoreCheckInOutcome(r *http.Request) {
	if proof := checkInObservation(r); proof != nil {
		proof.signer = nil
	}
}

// WatchCheckIns observes the final status of CheckIn and Connect. A failed
// health write must not cause the device to repeat an accepted operation.
func WatchCheckIns(pool *pgxpool.Pool, next http.Handler) http.Handler {
	var storageFault atomic.Bool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof := &checkInProof{reason: "request"}
		response := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(response, r.WithContext(context.WithValue(r.Context(), checkInKey{}, proof)))
		status := response.Status()
		accepted := status == 0 || status >= 200 && status < 300
		if !accepted && (status < 400 || status >= 500) {
			return
		}
		cert := proof.signer
		if cert == nil || len(cert.Raw) == 0 {
			return
		}
		digest := sha256.Sum256(cert.Raw)
		ctx, cancel := context.WithTimeout(r.Context(), checkinlimits.MaximumWarningWriteDuration())
		defer cancel()
		var err error
		if accepted {
			_, err = pool.Exec(ctx, clearCheckInRefusal, digest[:])
		} else {
			_, err = pool.Exec(ctx, recordCheckInRefusal, digest[:], proof.reason)
		}
		if err == nil {
			storageFault.Store(false)
		} else if r.Context().Err() == nil && !storageFault.Swap(true) {
			obs.Logger(ctx).WarnContext(ctx, "Could not update device check-in health. Check database availability.")
		}
	})
}

// Match the current device-channel association by the exact proven leaf.
// Expiry is a reason to warn. Revocation, retirement and supersession
// disqualify an identity from attributing a request to the active device.
const checkInSender = `SELECT e.id, d.authentication_generation
FROM mdm_scep_identities i
JOIN mdm_certificate_auth_associations a USING (certificate_sha256,device_channel_id)
JOIN mdm_devices d USING (device_channel_id)
JOIN mdm_enrolments e ON e.normalised_id=i.device_channel_id AND e.device_channel_id=i.device_channel_id
WHERE i.certificate_sha256=$1 AND i.revoked_at IS NULL
AND e.enabled AND NOT e.checked_out AND d.authentication_generation IS NOT NULL
AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=i.device_channel_id)
AND NOT EXISTS (SELECT 1 FROM mdm_issued_profile_identities p JOIN mdm_retired_profile_lineages r USING(challenge_sha256)
                WHERE p.certificate_sha256=i.certificate_sha256)`

const recordCheckInRefusal = `INSERT INTO mdm_enrolment_refusals AS old(enrolment_id,authentication_generation,reason)
SELECT id, authentication_generation, $2 FROM (` + checkInSender + `) sender WHERE true
ON CONFLICT (enrolment_id) DO UPDATE SET
    repeated = old.authentication_generation=excluded.authentication_generation,
    authentication_generation=excluded.authentication_generation,
    reason=excluded.reason, observed_at=excluded.observed_at`

const clearCheckInRefusal = `DELETE FROM mdm_enrolment_refusals
WHERE enrolment_id = (SELECT id FROM (` + checkInSender + `) sender)`
