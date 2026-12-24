package enrol

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

const ADEWebPath = "/mdm/v1/ade/auth"
const adeWebCookie = "__Host-brewmdm-ade-auth-binding"

// Each start gets independent browser proof. Bound starts per serial on
// this node as well as the number of live attempts shared by all nodes.
const (
	adeWebStartsPerSerial    = 5
	adeWebStartWindowSeconds = 60
	adeWebStartSerials       = 4096
)

var errSignInRequired = errors.New("ADE sign-in required")

// ADEWebHandler serves the initial signed device request and its OIDC callback.
func ADEWebHandler(handler http.Handler, provider oidc.ADEProvider) http.Handler {
	return adeWebRoutes(handler, provider.Host, provider)
}

type adeWebProvider interface {
	Begin(context.Context, uuid.UUID) (oidc.AuthorizationRequest, error)
	Complete(*http.Request, uuid.UUID, string, func(pgx.Tx, oidc.EnrolmentIdentity) error) error
	MatchesLegacyCallback(context.Context, uuid.UUID, string, string) bool
}

func adeWebRoutes(handler http.Handler, host string, provider adeWebProvider) http.Handler {
	h, ok := handler.(*adeHTTPHandler)
	if !ok || h == nil || h.config.Profile.ServerURL == nil || h.config.Profile.ServerURL.Host != host {
		return http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !strings.EqualFold(r.Host, host) || r.URL.RawPath != "" || r.Method != http.MethodGet || !boundedIdentityContext(r.Context()) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.URL.Path {
		case ADEWebPath:
			h.webStart(w, r, provider)
		case oidc.ADECallbackPath:
			h.webCallback(w, r, provider)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func (h *adeHTTPHandler) webAssignment(ctx context.Context, c machineinfo.VerifiedClaims) (string, string, error) {
	device, ok := adeDevicePlatform(c.Metadata().Product)
	if !ok {
		return "", "", ErrIdentityRefused
	}
	prep, err := h.config.Preparation.Prepare(ctx)
	if err != nil {
		return "", "", err
	}
	defer prep.Close()
	server := prep.Facts().ServerID
	profile, err := assignedADEProfile(ctx, h.config.Pool, server, c.Serial(), device)
	if err != nil {
		return "", "", err
	}
	if gate := h.config.PlatformSSO; gate != nil {
		if _, conflict := gate.profiles[profile]; conflict {
			return "", "", ErrIdentityRefused
		}
	}
	if h.config.PlatformSSOSource != nil {
		gate, err := h.config.PlatformSSOSource(ctx)
		if err != nil {
			return "", "", err
		}
		if gate != nil {
			if _, conflict := gate.profiles[profile]; conflict {
				return "", "", ErrIdentityRefused
			}
		}
	}
	return server, profile, nil
}

func (h *adeHTTPHandler) settleWebFailure(ctx context.Context, id uuid.UUID, reason string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if reason == "" {
		// A server outage interrupts the attempt, but is not a sign-in or OS
		// refusal. A fresh web start can retry without reusing browser proof.
		_, err := h.config.Pool.Exec(ctx, `UPDATE mdm_ade_sign_in_attempts SET state='abandoned',closed_reason='interrupted',abandoned_at=clock_timestamp(),machineinfo_cms=NULL,browser_binding_sha256=NULL WHERE id=$1 AND state IN ('started','authenticated')`, id)
		return err
	}
	return pgx.BeginFunc(ctx, h.config.Pool, func(tx pgx.Tx) error {
		var actor *uuid.UUID
		var at time.Time
		err := tx.QueryRow(ctx, `UPDATE mdm_ade_sign_in_attempts SET state='failed',failure_reason=$2,failed_at=clock_timestamp(),machineinfo_cms=NULL,browser_binding_sha256=NULL WHERE id=$1 AND (state='started' OR (state='authenticated' AND $2 NOT IN ('provider-cancelled','verification-failed'))) RETURNING user_id,failed_at`, id, reason).Scan(&actor, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		user := uuid.Nil
		if actor != nil && (reason == "issuance-failed" || reason == "profile-changed") {
			user = *actor
		}
		return audit.NewPostgresAppender().Append(ctx, tx, audit.ADEWebResult(user, id, reason, at))
	})
}

func (h *adeHTTPHandler) failWeb(w http.ResponseWriter, r *http.Request, id uuid.UUID, reason string) {
	if err := h.settleWebFailure(r.Context(), id, reason); err != nil {
		webRefusal(w, r, http.StatusServiceUnavailable, "unavailable")
		return
	}
	h.webAttemptRefusal(w, r, id, reason)
}

func (h *adeHTTPHandler) admitWebFloor(w http.ResponseWriter, r *http.Request, id uuid.UUID, claims machineinfo.VerifiedClaims) bool {
	ctx := r.Context()
	minimum := h.config.Minimum
	observation, err := minimum.observe(ctx, claims)
	var outcome adeMinimumOutcome
	if err == nil {
		outcome, err = minimum.decide(ctx, observation)
	}
	if err == nil && outcome.admit {
		return true
	}
	reason := ""
	if err == nil && outcome.status == http.StatusForbidden {
		reason = "minimum-os-unmet"
	}
	if settleErr := h.settleWebFailure(ctx, id, reason); settleErr != nil {
		webRefusal(w, r, http.StatusServiceUnavailable, "unavailable")
		return false
	}
	// Setup Assistant consumes the native update directive unchanged.
	if !outcome.required {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	minimum.refuse(ctx, w, outcome, err)
	if !outcome.required {
		message := "The server could not check the required software version. Please try again."
		if reason != "" {
			message = "This device does not meet the software requirement. Ask your administrator for help."
		}
		_, _ = w.Write([]byte(message))
	}
	return false
}

// A previous server can lock a waiting browser before the serial lock.
// Retry a browser transaction once only if PostgreSQL rolled it back.
// A direct request, ambiguous commit or cancellation must never issue twice.
func runADETransaction(ctx context.Context, attempt uuid.UUID, run func() error) error {
	err := run()
	var dbErr *pgconn.PgError
	if attempt != uuid.Nil && ctx.Err() == nil && errors.As(err, &dbErr) && (dbErr.Code == "40P01" || dbErr.Code == "40001") {
		return run()
	}
	return err
}

func (h *adeHTTPHandler) webStart(w http.ResponseWriter, r *http.Request, p adeWebProvider) {
	ctx := r.Context()
	values := r.Header.Values("X-Apple-Aspen-Deviceinfo")
	if len(values) != 1 || len(values[0]) > base64.StdEncoding.EncodedLen(h.maximum) || r.URL.RawQuery != "" {
		webRefusal(w, r, http.StatusBadRequest, "device-info")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(values[0])
	defer clear(raw)
	if err != nil {
		webRefusal(w, r, http.StatusBadRequest, "device-info")
		return
	}
	claims, err := h.config.Verifier.Verify(ctx, raw)
	if err != nil {
		webRefusal(w, r, http.StatusForbidden, "device-info")
		return
	}
	server, profile, err := h.webAssignment(ctx, claims)
	if err != nil {
		webRefusal(w, r, http.StatusForbidden, "assignment")
		return
	}
	if wait, admitted := h.webStarts.Take(server+" "+claims.Serial(), time.Now()); !admitted {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		webRefusal(w, r, http.StatusTooManyRequests, "rate")
		return
	}
	id := uuid.New()
	binding := uuid.NewString()
	digest := sha256.Sum256([]byte(binding))
	evidence := claims.Evidence()
	lifetime := oidc.DefaultLimits().AuthorizationAttemptLifetime
	start := func(tx pgx.Tx) error {
		var locked string
		if err := tx.QueryRow(ctx, `SELECT profile_uuid FROM mdm_ade_sign_in_policies WHERE server_id=$1 AND profile_uuid=$2 FOR SHARE`, server, profile).Scan(&locked); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO mdm_ade_sign_in_attempts(id,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,machineinfo_cms,browser_binding_sha256,state,started_at,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,'started',clock_timestamp(),clock_timestamp()+$9 * interval '1 second')`, id, server, claims.Serial(), claims.UDID(), profile, evidence.CMSDigest[:], raw, digest[:], lifetime.Seconds())
		return err
	}
	err = runADETransaction(ctx, id, func() error { return pgx.BeginFunc(ctx, h.config.Pool, start) })
	if err != nil {
		var dbErr *pgconn.PgError
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			webRefusal(w, r, http.StatusForbidden, "assignment")
		case errors.As(err, &dbErr) && dbErr.ConstraintName == "mdm_ade_sign_in_capacity":
			webRefusal(w, r, http.StatusTooManyRequests, "capacity")
		default:
			webRefusal(w, r, http.StatusServiceUnavailable, "unavailable")
		}
		return
	}
	if !h.admitWebFloor(w, r, id, claims) {
		return
	}
	request, err := p.Begin(ctx, id)
	location, parseErr := url.Parse(request.URL)
	if err != nil || parseErr != nil || len(location.Query()["state"]) != 1 || location.Query().Get("state") == "" || request.BrowserCorrelation == "" {
		h.failWeb(w, r, id, "verification-failed")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: webCookieName(location.Query().Get("state")), Value: id.String() + "." + binding + "." + request.BrowserCorrelation, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(lifetime / time.Second)})
	w.Header().Set("Location", request.URL)
	w.WriteHeader(http.StatusSeeOther)
}

func (h *adeHTTPHandler) webCallback(w http.ResponseWriter, r *http.Request, p adeWebProvider) {
	ctx := r.Context()
	query, parseErr := url.ParseQuery(r.URL.RawQuery)
	state := query.Get("state")
	if parseErr != nil || state == "" || len(query["state"]) != 1 {
		webRefusal(w, r, http.StatusForbidden, "binding")
		return
	}
	name := webCookieName(state)
	cookies := r.CookiesNamed(name)
	if len(cookies) == 0 {
		// A browser redirected by the previous server carries a fixed cookie.
		// Never cancel that browser because a different callback lost its cookie.
		name = adeWebCookie
		cookies = r.CookiesNamed(name)
	}
	if len(cookies) != 1 {
		webRefusal(w, r, http.StatusForbidden, "binding")
		return
	}
	parts := strings.SplitN(cookies[0].Value, ".", 3)
	id, err := canonicalid.Read(parts[0])
	if err != nil || len(parts) != 3 || (name == adeWebCookie && !p.MatchesLegacyCallback(ctx, id, state, parts[2])) {
		webRefusal(w, r, http.StatusForbidden, "binding")
		return
	}
	digest := sha256.Sum256([]byte(parts[1]))
	var raw []byte
	var server, profile string
	err = h.config.Pool.QueryRow(ctx, `SELECT machineinfo_cms,server_id,profile_uuid FROM mdm_ade_sign_in_attempts WHERE id=$1 AND browser_binding_sha256=$2 AND state='started' AND expires_at>clock_timestamp()`, id, digest[:]).Scan(&raw, &server, &profile)
	if errors.Is(err, pgx.ErrNoRows) {
		h.webAttemptRefusal(w, r, id, "binding")
		return
	}
	if err != nil {
		webRefusal(w, r, http.StatusServiceUnavailable, "unavailable")
		return
	}
	defer clear(raw)
	http.SetCookie(w, &http.Cookie{Name: name, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	fail := func(reason string) { h.failWeb(w, r, id, reason) }
	if query.Has("error") {
		fail("provider-cancelled")
		return
	}
	err = p.Complete(r, id, parts[2], func(tx pgx.Tx, user oidc.EnrolmentIdentity) error {
		tag, err := tx.Exec(ctx, `UPDATE mdm_ade_sign_in_attempts SET state='authenticated',authenticated_at=clock_timestamp(),user_id=$3,oidc_identity_id=$4,authority_digest=$5,browser_binding_sha256=NULL WHERE id=$1 AND browser_binding_sha256=$2 AND state='started' AND expires_at>clock_timestamp()`, id, digest[:], user.UserID, user.IdentityID, user.AuthorityDigest[:])
		if err != nil || tag.RowsAffected() != 1 {
			return ErrIdentityRefused
		}
		return nil
	})
	if err != nil {
		fail("verification-failed")
		return
	}
	claims, err := h.config.Verifier.Verify(ctx, raw)
	if err != nil {
		fail("issuance-failed")
		return
	}
	current, assigned, err := h.webAssignment(ctx, claims)
	if err != nil || current != server || assigned != profile {
		fail("profile-changed")
		return
	}
	if !h.admitWebFloor(w, r, id, claims) {
		return
	}
	h.issue(w, r, claims, platformSSOAdmission{evaluated: true, server: server, profile: profile}, id, func(obs.Step, obs.Cause, int) { fail("issuance-failed") }, func(obs.Step, error, int) { fail("issuance-failed") })
}
