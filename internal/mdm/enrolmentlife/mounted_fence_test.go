package enrolmentlife_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
)

func TestMountedOwnerLifecycleEndpointFence(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"enrolment-channel-releases", "enrolment-retirements"} {
		t.Run(path, func(t *testing.T) {
			service, pool, owner, target, channel := enrolmentlife.MountedFenceFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			const origin = "https://console.example.test"
			router := chi.NewRouter()
			if err := httpapi.MountMDMEnrolmentLifecycleRoutes(router, httpapi.MDMEnrolmentLifecycleRoutesConfig{ExpectedOrigin: origin, Service: service, Sessions: auth.NewStore(pool)}); err != nil {
				t.Fatal(err)
			}
			credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			session := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), credentials.SessionToken...))
			csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), credentials.CSRFToken...))
			if _, err := pool.Exec(ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, owner.SessionID, session[:], csrf[:]); err != nil {
				t.Fatal(err)
			}
			endpoint := uuid.New()
			if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner.OwnerUserID); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, make([]byte, 32)); err != nil {
				t.Fatal(err)
			}
			key := uuid.NewString()
			send := func(want int) {
				t.Helper()
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mdm/"+path, strings.NewReader(`{"enrolmentId":"`+target.String()+`"}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", origin)
				req.Header.Set("Sec-Fetch-Site", "same-origin")
				req.Header.Set("Sec-Fetch-Mode", "cors")
				req.Header.Set("Idempotency-Key", key)
				req.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(credentials.CSRFToken))
				req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(credentials.SessionToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: req.Header.Get("X-CSRF-Token"), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				res := httptest.NewRecorder()
				router.ServeHTTP(res, req)
				if res.Code != want {
					t.Fatalf("owner mutation HTTP %d, want %d", res.Code, want)
				}
				var active bool
				if err := pool.QueryRow(ctx, `SELECT enabled AND NOT checked_out FROM mdm_enrolments WHERE id=$1`, target).Scan(&active); err != nil || active != (want == 503) {
					t.Fatalf("active=%v: %v", active, err)
				}
			}
			holder, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = holder.Rollback(context.Background()) }()
			if _, err := holder.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint); err != nil {
				t.Fatal(err)
			}
			send(503)
			if err := holder.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			send(200)
		})
	}
}
