package enrol

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// WatchEnrollmentPath is the EnrollmentProfileURL path in the phone declaration.
const WatchEnrollmentPath = "/mdm/v1/watch/enrol"

const modeWatch Mode = "paired-watch"

//go:embed watch-pairing-limits.v1.json
var watchLimits []byte

var errWatchRefused = errors.New("watch pairing refused")

type watchHandler struct {
	config   ADEHTTPConfig
	url      string
	eligible func(context.Context, pgx.Tx, uuid.UUID, string) (bool, error)
}

// WatchEnrollmentHandler uses the deployment's MachineInfo verifier, push custody
// and profile signer. The authority for issuance is the paired phone, never ADE.
func WatchEnrollmentHandler(config ADEHTTPConfig, url string, eligible func(context.Context, pgx.Tx, uuid.UUID, string) (bool, error)) http.Handler {
	return &watchHandler{config: config, url: url, eligible: eligible}
}

func (h *watchHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	if r.Method != http.MethodPost || r.URL.Path != WatchEnrollmentPath || r.URL.RawQuery != "" || r.URL.ForceQuery {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	maximum, err := h.config.Verifier.MaximumBodyBytes()
	if err != nil || !boundedIdentityContext(ctx) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(maximum)+1))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > maximum {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	claims, err := h.config.Verifier.Verify(ctx, raw)
	if errors.Is(err, machineinfo.ErrUnavailable) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	family, _, _, ok := platform.ClassifyProduct(claims.Metadata().Product, "")
	if err != nil || !ok || family != platform.WatchOS {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !claims.SetupObservations().WatchPairingTokenPresent {
		h.challenge(ctx, w, claims)
		return
	}
	signed, err := h.redeem(ctx, claims)
	defer clear(signed)
	switch {
	case errors.Is(err, errWatchRefused):
		w.WriteHeader(http.StatusBadRequest)
	case err != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		_, _ = w.Write(signed)
	}
}

func (h *watchHandler) challenge(ctx context.Context, w http.ResponseWriter, claims machineinfo.VerifiedClaims) {
	var limits struct {
		Lifetime int32 `json:"lifetimeSeconds"`
	}
	id, err := uuid.NewRandom()
	if err != nil || json.Unmarshal(watchLimits, &limits) != nil || limits.Lifetime <= 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	security := sha256.Sum256([]byte(id.String()))
	signer := claims.Evidence().SignerDigest
	_, err = h.config.Pool.Exec(ctx, `WITH expired AS (
 DELETE FROM mdm_watch_pairings WHERE expires_at<=clock_timestamp() AND challenge_sha256 IS NULL
 )
 INSERT INTO mdm_watch_pairings(security_sha256,watch_udid,signer_sha256,expires_at)
 VALUES($1,$2,$3,clock_timestamp()+make_interval(secs=>$4))`, security[:], claims.UDID(), signer[:], float64(limits.Lifetime))
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(schema.ErrorWatchPairingTokenMissing{
		Code:    "com.apple.watch.pairing.token.missing",
		Details: schema.ErrorWatchPairingTokenMissingDetails{SecurityToken: id.String()},
	})
}

func (h *watchHandler) redeem(ctx context.Context, claims machineinfo.VerifiedClaims) ([]byte, error) {
	token := claims.SetupObservations().WatchPairingTokenDigest
	signer := claims.Evidence().SignerDigest
	var phone uuid.UUID
	err := h.config.Pool.QueryRow(ctx, `SELECT phone_id FROM mdm_watch_pairings
 WHERE pairing_sha256=$1 AND watch_udid=$2 AND signer_sha256=$3 AND challenge_sha256 IS NULL AND expires_at>clock_timestamp()`, token[:], claims.UDID(), signer[:]).Scan(&phone)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errWatchRefused
	}
	if err != nil {
		return nil, err
	}
	push, err := prepareCurrentADEPushInputs(ctx, h.config.Pool, h.config.Manager, h.config.Topic)
	if err != nil {
		return nil, err
	}
	profile := h.config.Profile
	profile.Variant = Variant{Mode: modeWatch, Platform: "watchOS"}
	profile.PushCertificate = push.PublicCertificate()
	for _, field := range []*string{&profile.ProfileUUID, &profile.MDMUUID, &profile.SCEPUUID} {
		id, err := uuid.NewRandom()
		if err != nil {
			return nil, err
		}
		*field = id.String()
	}
	if h.config.Organization != nil {
		profile.Organization = h.config.Organization(ctx)
	}
	var issued Profile
	err = pgx.BeginFunc(ctx, h.config.Pool, func(tx pgx.Tx) error {
		if _, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{phone}}); err != nil {
			return err
		}
		allowed, err := h.eligible(ctx, tx, phone, h.url)
		if err != nil {
			return err
		}
		if !allowed {
			return errWatchRefused
		}
		if err := push.compare(ctx, tx, true); err != nil {
			return err
		}
		var now time.Time
		err = tx.QueryRow(ctx, `SELECT clock_timestamp() FROM mdm_watch_pairings p
 JOIN mdm_enrolments e ON e.id=p.phone_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=p.phone_generation
 WHERE p.pairing_sha256=$1 AND p.watch_udid=$2 AND p.signer_sha256=$3 AND p.phone_id=$4
 AND e.enabled AND NOT e.checked_out AND p.challenge_sha256 IS NULL AND p.expires_at>clock_timestamp()
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=d.device_channel_id)
 AND EXISTS(SELECT 1 FROM mdm_certificate_auth_associations a
 JOIN mdm_scep_identities i USING(certificate_sha256)
 JOIN mdm_issued_profile_identities issued USING(certificate_sha256)
 WHERE a.device_channel_id=d.device_channel_id AND i.device_channel_id=a.device_channel_id
 AND i.revoked_at IS NULL AND i.expires_at>clock_timestamp()
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=issued.challenge_sha256))
 FOR UPDATE OF p`, token[:], claims.UDID(), signer[:], phone).Scan(&now)
		if errors.Is(err, pgx.ErrNoRows) {
			return errWatchRefused
		}
		if err != nil {
			return err
		}
		if err := h.config.Verifier.Recheck(ctx, claims); err != nil {
			return errWatchRefused
		}
		issuance, lineage, err := ReserveProfileIssuance(ctx, tx, AccessRights, now)
		if err != nil {
			return err
		}
		profile.Issuance = issuance
		issued, err = Generate(ctx, profile, h.config.Signer)
		if err != nil {
			return err
		}
		if !VerifyProfile(issued, profile.SigningChain, now) {
			return ErrReplacementRefused
		}
		if err := RetainRenewalProfile(ctx, tx, lineage, profile); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE mdm_watch_pairings SET challenge_sha256=$2
 WHERE pairing_sha256=$1 AND challenge_sha256 IS NULL AND expires_at>clock_timestamp()`, token[:], lineage[:])
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return errWatchRefused
		}
		return nil
	})
	clear(issued.Payload)
	if err != nil {
		clear(issued.Signed)
		return nil, err
	}
	return issued.Signed, nil
}
